//! TCP generation ownership: which connection instance owns each segment.
use super::assembler::{sequence_delta, OverlapPolicy, StreamAssembler, StreamResult};
use super::loss::{HeaderDisposition, UnretainedHeader};
use crate::provenance::PacketId;
use crate::wire::{Endpoint, Scope, TcpSegment};
use crate::{Error, ErrorCode, Limits, Result};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct FlowKey {
    pub scope: Scope,
    pub a: Endpoint,
    pub b: Endpoint,
}
impl FlowKey {
    pub fn new(scope: Scope, source: Endpoint, destination: Endpoint) -> (Self, usize) {
        if source <= destination {
            (
                Self {
                    scope,
                    a: source,
                    b: destination,
                },
                0,
            )
        } else {
            (
                Self {
                    scope,
                    a: destination,
                    b: source,
                },
                1,
            )
        }
    }
}
// Capture order within this tracker. A later handshake can displace an input
// after another generation has opened or closed.
#[derive(Clone, Copy)]
pub(super) struct Arrival {
    pub(super) ordinal: usize,
    pub(super) first_future_id: usize,
}
pub(super) struct Input {
    pub(super) arrival: Arrival,
    pub(super) packets: Vec<PacketId>,
    pub(super) when: Option<i128>,
    pub(super) direction: usize,
    pub(super) segment: TcpSegment,
}
impl Input {
    pub(super) fn outside_span(&self, direction: usize, first: u32, max_span: usize) -> bool {
        self.direction == direction
            && self.segment.contributes_stream_extent()
            && !within_syn_span(self.segment.data_sequence(), first, max_span as i64)
    }
}
pub(super) struct Flow {
    pub(super) id: usize,
    pub(super) generation: usize,
    pub(super) key: FlowKey,
    pub(super) syn: [Option<u32>; 2],
    pub(super) syn_sequence_len: [usize; 2],
    pub(super) anchors: [Option<u32>; 2],
    // FIN data positions in directions whose SYN has not yet supplied an origin.
    pub(super) provisional_fin_starts: [BTreeSet<u32>; 2],
    pub(super) fin_next: [Option<u32>; 2],
    // Furthest retained payload end per direction, in TCP sequence space.
    pub(super) payload_end: [Option<u32>; 2],
    pub(super) closed_at: Option<usize>,
    pub(super) rst_seen: bool,
    pub(super) first_payload_at: Option<usize>,
    pub(super) midstream: bool,
    pub(super) first_ns: Option<i128>,
    pub(super) last_ns: Option<i128>,
    pub(super) inputs: Vec<Input>,
    pub(super) outside_syn_span: Vec<PacketId>,
    pub(super) anomalies: Vec<&'static str>,
    pub(super) uncertain_payload: Option<PacketId>,
}
#[derive(Clone, Debug)]
pub struct FlowResult {
    pub id: usize,
    pub generation: usize,
    pub key: FlowKey,
    pub syn: [Option<u32>; 2],
    pub closed: bool,
    pub midstream: bool,
    pub first_ns: Option<i128>,
    pub last_ns: Option<i128>,
    pub packets: Vec<PacketId>,
    pub streams: [Option<StreamResult>; 2],
    pub reconstruction_errors: Vec<Error>,
    pub anomalies: Vec<&'static str>,
    /// Earliest observed packet indicating possible missing data or a conflicting stream end.
    pub uncertain_payload: Option<PacketId>,
    /// Previously assigned segments excluded when a later SYN established the sequence range.
    pub outside_syn_span: Vec<PacketId>,
}
impl FlowResult {
    /// True when any direction has a gap, a conflict, a reconstruction error or an
    /// unattributed payload.
    pub fn has_transport_loss(&self) -> bool {
        self.uncertain_payload.is_some()
            || !self.reconstruction_errors.is_empty()
            || self
                .streams
                .iter()
                .flatten()
                .any(|s| !s.gaps.is_empty() || !s.conflicts.is_empty())
    }
}
#[derive(Clone, Debug)]
pub enum Assignment {
    Assigned { flow_id: usize, direction: usize },
    Ambiguous { candidate_flow_ids: Vec<usize> },
    Unassigned { reason: &'static str },
}
enum Owner {
    Existing(usize),
    New { midstream: bool },
    Unresolved(Assignment),
}

fn within_syn_span(sequence: u32, first: u32, max_span: i64) -> bool {
    sequence_delta(sequence, first).is_ok_and(|delta| (0..=max_span).contains(&delta))
}

impl Flow {
    pub(super) fn open_at(&self, ordinal: usize) -> bool {
        self.closed_at.is_none_or(|at| at >= ordinal)
    }

    pub(super) fn can_accept_opposite_syn(&self, direction: usize) -> bool {
        !self.midstream && self.syn[direction].is_none() && self.syn[1 - direction].is_some()
    }

    fn reset_observations(&mut self) {
        self.syn = [None; 2];
        self.syn_sequence_len = [0; 2];
        self.anchors = [None; 2];
        self.provisional_fin_starts = Default::default();
        self.fin_next = [None; 2];
        self.payload_end = [None; 2];
        self.closed_at = None;
        self.rst_seen = false;
        self.first_payload_at = None;
        self.first_ns = None;
        self.last_ns = None;
        self.anomalies.clear();
    }
    fn record(&mut self, input: &Input) {
        let direction = input.direction;
        let segment = &input.segment;
        let when = input.when;
        if segment.syn() {
            self.syn[direction] = Some(segment.sequence);
            self.provisional_fin_starts[direction].clear();
            self.syn_sequence_len[direction] = self.syn_sequence_len[direction]
                .max(1 + segment.payload.len() + usize::from(segment.fin()));
            self.anchors[direction] = Some(segment.data_sequence());
        } else {
            self.anchors[direction].get_or_insert(segment.data_sequence());
        }
        if let Some(now) = when {
            if self.last_ns.is_some_and(|last| now < last) {
                self.anomalies.push("capture_clock_reversal");
            }
            self.first_ns = Some(self.first_ns.map_or(now, |first| first.min(now)));
            self.last_ns = Some(self.last_ns.map_or(now, |last| last.max(now)));
        } else {
            self.anomalies.push("packet_time_unavailable");
        }
        if !segment.payload.is_empty() {
            self.first_payload_at.get_or_insert(input.arrival.ordinal);
            let end = segment
                .data_sequence()
                .wrapping_add(segment.payload.len() as u32);
            if self.payload_end[direction]
                .is_none_or(|last| sequence_delta(end, last).is_ok_and(|n| n > 0))
            {
                self.payload_end[direction] = Some(end);
            }
        }
        if segment.fin() {
            if self.syn[direction].is_none() {
                self.provisional_fin_starts[direction].insert(segment.data_sequence());
            }
            self.fin_next[direction].get_or_insert(
                segment
                    .data_sequence()
                    .wrapping_add(segment.payload.len() as u32)
                    .wrapping_add(1),
            );
        }
        self.rst_seen |= segment.rst();
        if self.rst_seen || self.fin_next.iter().all(Option::is_some) {
            self.closed_at.get_or_insert(input.arrival.ordinal);
        }
    }

    // A SYN consumes one sequence number. The ACK may cover any prefix of
    // the data on it, including none (RFC 9293, section 3.10.7.3).
    pub(super) fn acknowledges_syn(&self, peer: usize, ack: u32) -> Option<bool> {
        let acknowledged = ack.wrapping_sub(self.syn[peer]?) as usize;
        Some((1..=self.syn_sequence_len[peer]).contains(&acknowledged))
    }

    /// A SYN-ACK that identifies the peer SYN can establish the missing sequence
    /// origin. A reset or a FIN consistent with that origin still closes the flow.
    pub(super) fn completes_handshake(
        &self,
        direction: usize,
        isn: u32,
        ack: u32,
        ordinal: usize,
        max_span: i64,
    ) -> bool {
        if self.syn[direction].is_some() || self.acknowledges_syn(1 - direction, ack) != Some(true)
        {
            return false;
        }
        if self.open_at(ordinal) {
            return true;
        }
        if self.rst_seen {
            return false;
        }
        // The first FIN at or after the proposed origin in sequence space
        // decides whether any FIN survives, including across u32 wraparound.
        let first = isn.wrapping_add(1);
        let starts = &self.provisional_fin_starts[direction];
        let nearest = starts.range(first..).next().or_else(|| starts.first());
        nearest.is_none_or(|&fin| !within_syn_span(fin, first, max_span))
    }

    pub(super) fn admits_stream_start(&self, direction: usize, sequence: u32) -> bool {
        self.syn[direction].is_none_or(|isn| {
            sequence_delta(sequence, isn.wrapping_add(1)).is_ok_and(|delta| delta >= 0)
        })
    }

    pub(super) fn sequence_plausible(
        &self,
        direction: usize,
        seq: u32,
        ack: Option<u32>,
        max_span: i64,
    ) -> bool {
        let pair = self.anchors[direction]
            .map(|base| (seq, base))
            .or_else(|| ack.zip(self.anchors[1 - direction]));
        pair.is_none_or(|(seq, base)| sequence_delta(seq, base).is_ok_and(|d| d.abs() <= max_span))
    }
}

pub struct TcpTracker {
    pub(super) next_input: usize,
    pub(super) unretained: BTreeMap<FlowKey, BTreeMap<PacketId, UnretainedHeader>>,
    pub(super) loss_count: usize,
    pub(super) remaining_loss_checks: usize,
    pub(super) keys: BTreeMap<FlowKey, Vec<usize>>,
    pub(super) flows: Vec<Flow>,
    pub(super) retained: usize,
    pub(super) limits: Limits,
    pub(super) idle_ns: i128,
}
impl TcpTracker {
    pub fn new(limits: Limits, idle_ns: i128) -> Result<Self> {
        limits.validate()?;
        if idle_ns <= 0 {
            return Err(Error::new(
                ErrorCode::Usage,
                0,
                "idle_timeout",
                "must be positive",
            ));
        }
        Ok(Self {
            keys: BTreeMap::new(),
            flows: Vec::new(),
            unretained: BTreeMap::new(),
            loss_count: 0,
            next_input: 0,
            remaining_loss_checks: limits.max_correlation_checks,
            retained: 0,
            limits,
            idle_ns,
        })
    }
    fn create(&mut self, key: FlowKey, midstream: bool) -> Result<usize> {
        if self.flows.len() >= self.limits.max_flows {
            return Err(Error::limit("flows"));
        }
        let id = self.flows.len();
        let generation = self.keys.get(&key).map_or(1, |ids| ids.len() + 1);
        self.keys.entry(key.clone()).or_default().push(id);
        self.flows.push(Flow {
            id,
            generation,
            key,
            syn: [None, None],
            syn_sequence_len: [0; 2],
            anchors: [None, None],
            provisional_fin_starts: Default::default(),
            fin_next: [None, None],
            payload_end: [None; 2],
            closed_at: None,
            rst_seen: false,
            first_payload_at: None,
            midstream,
            first_ns: None,
            last_ns: None,
            outside_syn_span: Vec::new(),
            inputs: Vec::new(),
            anomalies: Vec::new(),
            uncertain_payload: None,
        });
        Ok(id)
    }
    pub(super) fn active_at(&self, flow: &Flow, when: Option<i128>) -> bool {
        match (when, flow.last_ns) {
            (Some(now), Some(last)) => now.saturating_sub(last) <= self.idle_ns,
            _ => true, // unavailable time never becomes an invented expiry
        }
    }
    fn plausible(&self, flow: &Flow, direction: usize, segment: &TcpSegment) -> bool {
        (!segment.contributes_stream_extent()
            || flow.admits_stream_start(direction, segment.data_sequence()))
            && flow.sequence_plausible(
                direction,
                segment.data_sequence(),
                segment.ack().then_some(segment.acknowledgement),
                self.limits.max_stream_span as i64,
            )
    }
    fn is_final_ack(flow: &Flow, direction: usize, segment: &TcpSegment) -> bool {
        if flow.rst_seen
            || segment.syn()
            || segment.fin()
            || segment.rst()
            || !segment.ack()
            || !segment.payload.is_empty()
        {
            return false;
        }
        match (flow.fin_next[direction], flow.fin_next[1 - direction]) {
            (Some(own_next), Some(peer_next)) => {
                segment.data_sequence() == own_next && segment.acknowledgement == peer_next
            }
            _ => false,
        }
    }
    fn opening_syn_owner(
        &self,
        history: &[usize],
        direction: usize,
        sequence: u32,
        when: Option<i128>,
    ) -> Option<usize> {
        let same_syn = history.iter().rev().copied().find(|id| {
            let f = &self.flows[*id];
            f.closed_at.is_none() && self.active_at(f, when) && f.syn[direction] == Some(sequence)
        });
        let simultaneous = history.last().copied().filter(|id| {
            let f = &self.flows[*id];
            f.closed_at.is_none()
                && self.active_at(f, when)
                && f.first_payload_at.is_none()
                && f.can_accept_opposite_syn(direction)
        });
        same_syn.or(simultaneous)
    }
    pub(super) fn arrival(&self) -> Arrival {
        Arrival {
            ordinal: self.next_input,
            first_future_id: self.flows.len(),
        }
    }
    pub fn ingest(
        &mut self,
        scope: Scope,
        packet: PacketId,
        when: Option<i128>,
        segment: TcpSegment,
    ) -> Result<Assignment> {
        self.ingest_with_packets(scope, &[packet], when, segment)
    }
    pub fn ingest_with_packets(
        &mut self,
        scope: Scope,
        packets: &[PacketId],
        when: Option<i128>,
        segment: TcpSegment,
    ) -> Result<Assignment> {
        if packets.is_empty() {
            return Err(Error::new(
                ErrorCode::Invariant,
                0,
                "tcp_evidence",
                "TCP segment requires source packets",
            ));
        }
        let header = segment.header();
        let has_payload = !segment.payload.is_empty();
        let (key, direction) = FlowKey::new(scope, header.source, header.destination);
        let assignment = self.assign(&key, direction, packets, when, segment)?;
        // The complete segment replaces all partial observations of its bytes,
        // including when a payload-free control has several possible owners.
        if has_payload && !matches!(assignment, Assignment::Assigned { .. }) {
            self.observe_header(
                key.scope.clone(),
                packets[0],
                when,
                header,
                HeaderDisposition::Omitted,
            )?;
        }
        self.resolve_packets(&key, packets);
        Ok(assignment)
    }
    fn owner(
        &self,
        key: &FlowKey,
        direction: usize,
        when: Option<i128>,
        segment: &TcpSegment,
    ) -> Owner {
        let history = self.keys.get(key).map_or(&[][..], Vec::as_slice);
        if segment.syn() && !segment.ack() {
            return self
                .opening_syn_owner(history, direction, segment.sequence, when)
                .map_or(Owner::New { midstream: false }, Owner::Existing);
        }
        if history.is_empty() {
            return Owner::New { midstream: true };
        }
        let mut candidates = Vec::new();
        let mut closed_candidates = Vec::new();
        let mut closed_final_ack_candidates = Vec::new();
        let mut conflicting_syn = false;
        for id in history {
            let f = &self.flows[*id];
            if !self.active_at(f, when) {
                continue;
            }
            if segment.syn()
                && segment.ack()
                && f.acknowledges_syn(1 - direction, segment.acknowledgement) == Some(false)
            {
                conflicting_syn |= f.closed_at.is_none() && self.plausible(f, direction, segment);
                continue;
            }
            if segment.syn()
                && segment.ack()
                && f.completes_handshake(
                    direction,
                    segment.sequence,
                    segment.acknowledgement,
                    self.next_input,
                    self.limits.max_stream_span as i64,
                )
            {
                candidates.push(*id);
                continue;
            }
            if self.plausible(f, direction, segment) {
                if segment.syn() && f.syn[direction].is_some_and(|isn| isn != segment.sequence) {
                    conflicting_syn |= f.closed_at.is_none();
                    continue;
                }
                if f.closed_at.is_some() {
                    closed_candidates.push(*id);
                    if Self::is_final_ack(f, direction, segment) {
                        closed_final_ack_candidates.push(*id);
                    }
                } else {
                    candidates.push(*id);
                }
            }
        }
        if closed_final_ack_candidates.len() == 1
            && closed_candidates.len() == 1
            && candidates.is_empty()
        {
            Owner::Existing(closed_final_ack_candidates[0])
        } else if !closed_candidates.is_empty() {
            if segment.syn() && candidates.is_empty() {
                // A SYN establishes a new generation even when the initial
                // SYN was not captured (for example, an observed SYN-ACK).
                Owner::New { midstream: true }
            } else if candidates.is_empty() {
                Owner::Unresolved(Assignment::Unassigned {
                    reason: "closed_generation_requires_syn",
                })
            } else {
                let mut possible = closed_candidates;
                possible.extend(candidates);
                possible.sort_unstable();
                Owner::Unresolved(Assignment::Ambiguous {
                    candidate_flow_ids: possible,
                })
            }
        } else if candidates.len() > 1 {
            Owner::Unresolved(Assignment::Ambiguous {
                candidate_flow_ids: candidates,
            })
        } else if let Some(id) = candidates.first() {
            Owner::Existing(*id)
        } else if conflicting_syn {
            Owner::Unresolved(Assignment::Unassigned {
                reason: "conflicting_syn_for_generation",
            })
        } else {
            let all_expired = history
                .iter()
                .all(|id| !self.active_at(&self.flows[*id], when));
            if all_expired || segment.syn() {
                Owner::New { midstream: true }
            } else {
                Owner::Unresolved(Assignment::Unassigned {
                    reason: "sequence_outside_known_generations",
                })
            }
        }
    }
    /// TCP payload bytes currently held across all generations in this tracker.
    pub fn retained_payload_bytes(&self) -> usize {
        self.retained
    }
    fn retained_after(
        &self,
        owner: &Owner,
        direction: usize,
        segment: &TcpSegment,
    ) -> Result<usize> {
        let excluded = match owner {
            Owner::Unresolved(_) => return Ok(self.retained),
            Owner::Existing(id) if segment.syn() && self.flows[*id].syn[direction].is_none() => {
                let first = segment.data_sequence();
                self.flows[*id]
                    .inputs
                    .iter()
                    .filter(|input| {
                        input.outside_span(direction, first, self.limits.max_stream_span)
                    })
                    .map(|input| input.segment.payload.len())
                    .sum()
            }
            _ => 0,
        };
        (self.retained - excluded)
            .checked_add(segment.payload.len())
            .ok_or_else(|| Error::limit("tcp_retained_payload"))
    }
    /// Retained bytes if this segment is admitted now, including the effect
    /// of a late handshake on previously assigned payload.
    pub fn projected_payload_bytes(
        &self,
        scope: Scope,
        when: Option<i128>,
        segment: &TcpSegment,
    ) -> Result<usize> {
        let (key, direction) = FlowKey::new(scope, segment.source, segment.destination);
        self.retained_after(
            &self.owner(&key, direction, when, segment),
            direction,
            segment,
        )
    }
    fn assign(
        &mut self,
        key: &FlowKey,
        direction: usize,
        packets: &[PacketId],
        when: Option<i128>,
        segment: TcpSegment,
    ) -> Result<Assignment> {
        let owner = self.owner(key, direction, when, &segment);
        let retained = self.retained_after(&owner, direction, &segment)?;
        if retained > self.limits.max_retained_payload {
            return Err(Error::limit("tcp_retained_payload"));
        }
        let selected = match owner {
            Owner::Existing(id) => id,
            Owner::New { midstream } => self.create(key.clone(), midstream)?,
            Owner::Unresolved(assignment) => return Ok(assignment),
        };

        let flow = &self.flows[selected];
        if flow.inputs.len() >= self.limits.max_segments_per_flow {
            return Err(Error::limit("segments_per_flow"));
        }
        let reconcile = segment.syn() && flow.syn[direction].is_none();
        let displaced = if reconcile {
            self.displaced_headers(key, selected, direction, segment.data_sequence())?
        } else {
            Vec::new()
        };
        let arrival = self.arrival();
        let flow = &mut self.flows[selected];
        if reconcile {
            // Before the handshake arrives, this direction has only a relative
            // sequence origin. Reconcile data and control state against the ISN.
            let first = segment.data_sequence();
            let outside =
                |input: &Input| input.outside_span(direction, first, self.limits.max_stream_span);
            if flow.inputs.iter().any(outside) {
                flow.reset_observations();
                for input in std::mem::take(&mut flow.inputs) {
                    if outside(&input) {
                        flow.outside_syn_span.extend_from_slice(&input.packets);
                    } else {
                        flow.record(&input);
                        flow.inputs.push(input);
                    }
                }
            }
        }
        let mut sources = packets.to_vec();
        sources.extend(segment.payload.packets());
        sources.sort_unstable();
        sources.dedup();
        let input = Input {
            arrival,
            direction,
            segment,
            when,
            packets: sources,
        };
        self.next_input += 1;
        flow.record(&input);
        flow.inputs.push(input);
        self.retained = retained;
        if !displaced.is_empty() {
            let set = self.unretained.entry(key.clone()).or_default();
            for header in displaced {
                self.loss_count += usize::from(set.insert(header.packet, header).is_none());
            }
        }
        Ok(Assignment::Assigned {
            flow_id: selected,
            direction,
        })
    }
    pub fn finish(mut self, policy: OverlapPolicy) -> Result<Vec<FlowResult>> {
        let max_span = self.limits.max_stream_span as i64;
        for (key, headers) in self.unretained {
            let Some(ids) = self.keys.get(&key) else {
                continue;
            };
            for mut header in headers.into_values() {
                if header.disposition == HeaderDisposition::RejectedPrefix {
                    continue;
                }
                let owned = header.apply_existing(&mut self.flows, max_span, self.idle_ns);
                if owned && header.syn_isn.is_some() && header.ack.is_none() {
                    continue; // An observed opening SYN already owned this retransmission.
                }
                let first = ids.partition_point(|&id| id < header.arrival.first_future_id);
                for &id in &ids[first..] {
                    self.remaining_loss_checks = self
                        .remaining_loss_checks
                        .checked_sub(1)
                        .ok_or_else(|| Error::limit("unretained_tcp_generation_checks"))?;
                    let flow = &mut self.flows[id];
                    let expired = header
                        .time
                        .zip(flow.first_ns)
                        .is_some_and(|(seen, start)| start.saturating_sub(seen) > self.idle_ns);
                    if !expired
                        && header.within_final_idle(flow, self.idle_ns)
                        && header.candidate(flow, max_span).is_some()
                    {
                        flow.note_uncertain(&header);
                    }
                }
            }
        }
        let mut output = Vec::with_capacity(self.flows.len());
        for mut flow in self.flows {
            let mut a = StreamAssembler::new(flow.syn[0], self.limits.clone());
            let mut b = StreamAssembler::new(flow.syn[1], self.limits.clone());
            let mut reconstruction_errors = Vec::new();
            let mut invalid = [false, false];
            let mut packets = Vec::new();
            for input in flow.inputs {
                packets.extend(input.packets);
                if invalid[input.direction] {
                    continue;
                }
                let stream = if input.direction == 0 { &mut a } else { &mut b };
                let data_sequence = input.segment.data_sequence();
                let len = input.segment.payload.len();
                let fin = input.segment.fin();
                let step = stream
                    .push(data_sequence, input.segment.payload)
                    .and_then(|_| {
                        if fin {
                            stream.end_at(data_sequence.wrapping_add(len as u32))
                        } else {
                            Ok(())
                        }
                    });
                if let Err(e) = step {
                    invalid[input.direction] = true;
                    reconstruction_errors.push(e);
                }
            }
            let first = if invalid[0] {
                None
            } else {
                match a.finish(policy) {
                    Ok(x) => Some(x),
                    Err(e) => {
                        reconstruction_errors.push(e);
                        None
                    }
                }
            };
            let second = if invalid[1] {
                None
            } else {
                match b.finish(policy) {
                    Ok(x) => Some(x),
                    Err(e) => {
                        reconstruction_errors.push(e);
                        None
                    }
                }
            };
            packets.sort_unstable();
            packets.dedup();
            flow.outside_syn_span.sort_unstable();
            flow.outside_syn_span.dedup();
            flow.anomalies.sort();
            flow.anomalies.dedup();
            output.push(FlowResult {
                id: flow.id,
                generation: flow.generation,
                key: flow.key,
                syn: flow.syn,
                closed: flow.closed_at.is_some(),
                midstream: flow.midstream,
                first_ns: flow.first_ns,
                last_ns: flow.last_ns,
                packets,
                outside_syn_span: flow.outside_syn_span,
                streams: [first, second],
                reconstruction_errors,
                anomalies: flow.anomalies,
                uncertain_payload: flow.uncertain_payload,
            });
        }
        Ok(output)
    }
}
