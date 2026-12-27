//! TCP loss witnesses: headers whose payload was not retained, kept until
//! the owning generation is known.
use super::generation::{Arrival, Flow, FlowKey, SequenceWindow, TcpTracker};
use crate::provenance::PacketId;
use crate::wire::{Scope, TcpHeader};
use crate::{Error, Result};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum HeaderDisposition {
    AwaitingReassembly,
    /// The current prefix fails policy, but its containing fragment set is open.
    RejectedPrefix,
    Omitted,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum HeaderCandidate {
    Open,
    Closed,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum MissingExtent {
    PossiblePayload,
    UnknownLength { fin: bool },
    Empty { fin: bool },
}

pub(super) struct UnretainedHeader {
    pub(super) disposition: HeaderDisposition,
    pub(super) existing: Vec<usize>,
    pub(super) simultaneous_open: Option<usize>,
    pub(super) packet: PacketId,
    pub(super) time: Option<i128>,
    pub(super) direction: usize,
    pub(super) sequence: u32,
    pub(super) extent: MissingExtent,
    pub(super) ack: Option<u32>,
    pub(super) syn_isn: Option<u32>,
    pub(super) arrival: Arrival,
}
impl UnretainedHeader {
    pub(super) fn new(
        direction: usize,
        packet: PacketId,
        when: Option<i128>,
        segment: TcpHeader,
        disposition: HeaderDisposition,
        arrival: Arrival,
    ) -> Self {
        Self {
            packet,
            time: when,
            direction,
            extent: match (segment.flags & 1 != 0, segment.payload_len) {
                (fin, None) => MissingExtent::UnknownLength { fin },
                (fin, Some(0)) => MissingExtent::Empty { fin },
                _ => MissingExtent::PossiblePayload,
            },
            sequence: segment
                .sequence
                .wrapping_add(u32::from(segment.flags & 2 != 0)),
            ack: (segment.flags & 0x10 != 0).then_some(segment.acknowledgement),
            syn_isn: (segment.flags & 2 != 0).then_some(segment.sequence),
            arrival,
            existing: Vec::new(),
            simultaneous_open: None,
            disposition,
        }
    }

    fn refine_empty_extent(&mut self, direction: usize, header: TcpHeader) {
        let sequence = header
            .sequence
            .wrapping_add(u32::from(header.flags & 2 != 0));
        let fin = header.flags & 1 != 0;
        if self.disposition == HeaderDisposition::AwaitingReassembly
            && self.extent == (MissingExtent::UnknownLength { fin })
            && self.direction == direction
            && self.sequence == sequence
            && header.payload_len == Some(0)
            && self.syn_isn == (header.flags & 2 != 0).then_some(header.sequence)
            && self.ack == (header.flags & 0x10 != 0).then_some(header.acknowledgement)
        {
            self.extent = MissingExtent::Empty { fin };
        }
    }

    pub(super) fn apply_existing(
        &mut self,
        flows: &mut [Flow],
        max_span: i64,
        idle_ns: i128,
    ) -> bool {
        if self.syn_isn.is_some() && self.ack.is_none() {
            // Prefer the newest matching retransmission. A simultaneous open is
            // possible only if no payload had been admitted by its arrival.
            let simultaneous = self.simultaneous_open.filter(|&id| {
                flows[id]
                    .state
                    .first_payload_at
                    .is_none_or(|at| at >= self.arrival.ordinal)
            });
            let owner = self
                .existing
                .iter()
                .rev()
                .copied()
                .chain(simultaneous)
                .find(|&id| {
                    let flow = &flows[id];
                    self.within_final_idle(flow, max_span, idle_ns)
                        && self.candidate(flow, max_span) == Some(HeaderCandidate::Open)
                });
            if let Some(id) = owner {
                flows[id].note_uncertain(self);
            }
            return owner.is_some();
        }
        let mut candidates = std::mem::take(&mut self.existing);
        let mut open = false;
        candidates.retain(|candidate| {
            let flow = &flows[*candidate];
            if !self.within_final_idle(flow, max_span, idle_ns) {
                return false;
            }
            let candidate = self.candidate(flow, max_span);
            open |= candidate == Some(HeaderCandidate::Open);
            candidate.is_some()
        });
        if open {
            for candidate in &candidates {
                flows[*candidate].note_uncertain(self);
            }
        }
        open
    }

    fn goes_on(&self, flow: &Flow, max_span: i64) -> bool {
        let state = &flow.state;
        self.syn_isn.is_none() && state.goes_on(self.direction, self.sequence, self.ack, max_span)
    }

    pub(super) fn within_final_idle(&self, flow: &Flow, max_span: i64, idle_ns: i128) -> bool {
        self.disposition == HeaderDisposition::Omitted
            || self
                .time
                .zip(flow.state.last_ns)
                .is_none_or(|(seen, last)| seen.saturating_sub(last) <= idle_ns)
            || self.goes_on(flow, max_span)
    }

    fn handshake_allows(&self, flow: &Flow) -> bool {
        self.syn_isn
            .zip(flow.state.syn[self.direction])
            .is_none_or(|(seen, assigned)| seen == assigned)
            && self.syn_isn.zip(self.ack).is_none_or(|(_, ack)| {
                flow.state.acknowledges_syn(1 - self.direction, ack) != Some(false)
            })
            && flow.state.admits_stream_start(
                self.direction,
                self.sequence,
                SequenceWindow::Anchor,
                0,
            )
    }

    pub(super) fn candidate(&self, flow: &Flow, max_span: i64) -> Option<HeaderCandidate> {
        let packet = flow.inputs.first()?.packets.first()?;
        if packet.capture != self.packet.capture || !self.handshake_allows(flow) {
            return None;
        }
        if self.syn_isn.zip(self.ack).is_some_and(|(isn, ack)| {
            flow.state
                .completes_handshake(self.direction, isn, ack, self.arrival.ordinal, max_span)
        }) {
            // The observed header could invalidate the provisional close just
            // as a retained SYN-ACK would. Its missing bytes remain uncertain.
            return Some(HeaderCandidate::Open);
        }
        if !flow.state.sequence_plausible(
            self.direction,
            self.sequence,
            self.ack,
            max_span,
            SequenceWindow::Anchor,
        ) {
            return None;
        }
        Some(if flow.state.open_at(self.arrival.ordinal) {
            HeaderCandidate::Open
        } else {
            HeaderCandidate::Closed
        })
    }
}

impl Flow {
    pub(super) fn note_uncertain(&mut self, header: &UnretainedHeader) {
        if let MissingExtent::Empty { fin } = header.extent {
            if !fin {
                return;
            }
            let direction = header.direction;
            let state = &self.state;
            let end = state.payload_end[direction]
                .or_else(|| state.syn[direction].map(|s| s.wrapping_add(1)));
            let fin = state.fin_next[direction].map(|n| n.wrapping_sub(1));
            if end.is_none_or(|n| n == header.sequence) && fin.is_none_or(|n| n == header.sequence)
            {
                return;
            }
        }
        let packet = header.packet;
        self.uncertain_payload = Some(self.uncertain_payload.map_or(packet, |p| p.min(packet)));
    }
}

impl TcpTracker {
    /// Keep header evidence until the owning generation is known. Reassembled
    /// segments replace provisional payload evidence with their known extent.
    pub fn observe_header(
        &mut self,
        scope: Scope,
        packet: PacketId,
        when: Option<i128>,
        segment: TcpHeader,
        disposition: HeaderDisposition,
    ) -> Result<()> {
        let (key, direction) = FlowKey::new(scope, segment.source, segment.destination);
        let previous = self
            .unretained
            .get_mut(&key)
            .and_then(|set| set.get_mut(&packet));
        let replacing = previous.is_some();
        if let Some(seen) = previous {
            if seen.disposition == HeaderDisposition::Omitted {
                return Ok(());
            }
            if disposition != HeaderDisposition::Omitted {
                seen.disposition = disposition;
                seen.refine_empty_extent(direction, segment);
                return Ok(());
            }
        }
        self.check_header_capacity(&key, usize::from(!replacing))?;
        let header = self.match_header(
            &key,
            UnretainedHeader::new(
                direction,
                packet,
                when,
                segment,
                disposition,
                self.arrival(),
            ),
        )?;
        let headers = self.unretained.entry(key).or_default();
        headers.insert(packet, header);
        self.loss_count += usize::from(!replacing);
        Ok(())
    }
    fn check_header_capacity(&self, key: &FlowKey, additional: usize) -> Result<()> {
        if additional > self.limits.max_records - self.loss_count {
            return Err(Error::limit("unretained_tcp_headers"));
        }
        let existing = self.unretained.get(key);
        if additional > 0 && existing.is_none() && self.unretained.len() >= self.limits.max_flows {
            return Err(Error::limit("unretained_tcp_keys"));
        }
        if additional > self.limits.max_segments_per_flow - existing.map_or(0, BTreeMap::len) {
            return Err(Error::limit("unretained_tcp_headers"));
        }
        Ok(())
    }
    fn match_header(
        &mut self,
        key: &FlowKey,
        mut header: UnretainedHeader,
    ) -> Result<UnretainedHeader> {
        let direction = header.direction;
        let max_span = self.limits.max_stream_span as i64;
        let ids = self.keys.get(key).map_or(&[][..], Vec::as_slice);
        let ids = &ids[..ids.partition_point(|&id| id < header.arrival.first_future_id)];
        self.remaining_loss_checks = self
            .remaining_loss_checks
            .checked_sub(ids.len())
            .ok_or_else(|| Error::limit("unretained_tcp_generation_checks"))?;
        // Fragment timestamps remain provisional until completion. Compare them
        // with admitted activity at finalization, including any later response.
        let admission_time = match header.disposition {
            HeaderDisposition::AwaitingReassembly | HeaderDisposition::RejectedPrefix => None,
            HeaderDisposition::Omitted => header.time,
        };
        if let Some(isn) = header.syn_isn.filter(|_| header.ack.is_none()) {
            // A missing handshake can later disprove a FIN and change the
            // close ordinal. Retain the structural candidates until then.
            for &id in ids {
                let flow = &self.flows[id];
                if !self.active_at(flow, admission_time) {
                    continue;
                }
                if flow.state.syn[direction] == Some(isn) {
                    header.existing.push(id);
                } else if Some(&id) == ids.last() && flow.state.can_accept_opposite_syn(direction) {
                    header.simultaneous_open = Some(id);
                }
            }
            return Ok(header);
        }
        let lasting = self.lasting(ids).first().copied();
        for &id in ids {
            let flow = &self.flows[id];
            // Both the sequence origin and the peer SYN's observed data extent
            // can change. Apply the sequence tests once, at finalization.
            let goes_on = || Some(id) >= lasting && header.goes_on(flow, max_span);
            if self.active_at(flow, admission_time) || goes_on() {
                header.existing.push(id);
            }
        }
        Ok(header)
    }
    /// Apply an arriving loss to matching generations before closing a window.
    /// No header is retained here: the new window owns any future generations.
    pub fn observe_at_cut(
        &mut self,
        scope: Scope,
        packet: PacketId,
        when: Option<i128>,
        segment: TcpHeader,
    ) -> Result<()> {
        let (key, direction) = FlowKey::new(scope, segment.source, segment.destination);
        let mut header = self.match_header(
            &key,
            UnretainedHeader::new(
                direction,
                packet,
                when,
                segment,
                HeaderDisposition::Omitted,
                self.arrival(),
            ),
        )?;
        header.apply_existing(
            &mut self.flows,
            self.limits.max_stream_span as i64,
            self.idle_ns,
        );
        Ok(())
    }
    /// Count contributor references already charged while waiting for reassembly.
    pub fn provisional_count(
        &self,
        scope: Scope,
        header: TcpHeader,
        packets: &[PacketId],
    ) -> usize {
        let (key, _) = FlowKey::new(scope, header.source, header.destination);
        self.unretained.get(&key).map_or(0, |set| {
            packets
                .iter()
                .filter(|id| {
                    set.get(id)
                        .is_some_and(|h| h.disposition != HeaderDisposition::Omitted)
                })
                .count()
        })
    }
    /// A pending fragment set can change its verdict. Update the existing
    /// witnesses in place so their original generation candidates survive.
    pub fn set_reassembly_prefix_rejected(
        &mut self,
        scope: &Scope,
        header: TcpHeader,
        packets: &[PacketId],
        rejected: bool,
    ) {
        self.update_pending_extents(scope, header, packets, |seen, direction| {
            seen.disposition = if rejected {
                HeaderDisposition::RejectedPrefix
            } else {
                HeaderDisposition::AwaitingReassembly
            };
            if !rejected {
                seen.refine_empty_extent(direction, header);
            }
        });
    }
    /// A disputed prefix establishes neither a rejection nor an empty payload.
    pub fn invalidate_reassembly_extent(
        &mut self,
        scope: &Scope,
        header: TcpHeader,
        packets: &[PacketId],
    ) {
        self.update_pending_extents(scope, header, packets, |seen, _| {
            seen.disposition = HeaderDisposition::AwaitingReassembly;
            seen.extent = MissingExtent::PossiblePayload;
        });
    }
    fn update_pending_extents(
        &mut self,
        scope: &Scope,
        header: TcpHeader,
        packets: &[PacketId],
        mut update: impl FnMut(&mut UnretainedHeader, usize),
    ) {
        let (key, direction) = FlowKey::new(scope.clone(), header.source, header.destination);
        if let Some(headers) = self.unretained.get_mut(&key) {
            for packet in packets {
                if let Some(seen) = headers.get_mut(packet) {
                    if seen.disposition != HeaderDisposition::Omitted && seen.direction == direction
                    {
                        update(seen, direction);
                    }
                }
            }
        }
    }
    /// A completed reassembly with a definitive transport disposition resolves
    /// its provisional observations. Omitted data remains a loss witness.
    pub fn resolve_reassembly(
        &mut self,
        scope: Scope,
        header: TcpHeader,
        packets: &[PacketId],
    ) -> usize {
        let (key, _) = FlowKey::new(scope, header.source, header.destination);
        self.resolve_packets(&key, packets)
    }
    pub(super) fn resolve_packets(&mut self, key: &FlowKey, packets: &[PacketId]) -> usize {
        let before = self.loss_count;
        if let Some(headers) = self.unretained.get_mut(key) {
            for id in packets {
                if headers
                    .get(id)
                    .is_some_and(|h| h.disposition != HeaderDisposition::Omitted)
                {
                    headers.remove(id);
                    self.loss_count -= 1;
                }
            }
            if headers.is_empty() {
                self.unretained.remove(key);
            }
        }
        before - self.loss_count
    }
    /// Prepare the loss observations before changing the generation that held
    /// these bytes. A work or retention limit leaves its inputs intact.
    pub(super) fn displaced_headers(
        &mut self,
        key: &FlowKey,
        selected: usize,
        direction: usize,
        first: u32,
    ) -> Result<Vec<UnretainedHeader>> {
        let existing = self.unretained.get(key);
        let mut displaced = BTreeMap::new();
        for input in &self.flows[selected].inputs {
            if !input.segment.payload.is_empty()
                && input.outside_span(direction, first, self.limits.max_stream_span)
            {
                let packet = input.packets[0];
                if !existing
                    .and_then(|set| set.get(&packet))
                    .is_some_and(|h| h.disposition == HeaderDisposition::Omitted)
                {
                    displaced.entry(packet).or_insert((
                        input.when,
                        input.segment.header(),
                        input.arrival,
                    ));
                }
            }
        }
        let additional = displaced
            .keys()
            .filter(|packet| existing.is_none_or(|set| !set.contains_key(*packet)))
            .count();
        self.check_header_capacity(key, additional)?;
        displaced
            .into_iter()
            .map(|(packet, (when, header, arrival))| {
                self.match_header(
                    key,
                    UnretainedHeader::new(
                        direction,
                        packet,
                        when,
                        header,
                        HeaderDisposition::Omitted,
                        arrival,
                    ),
                )
            })
            .collect()
    }
}
