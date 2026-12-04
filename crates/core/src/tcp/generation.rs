//! TCP generation ownership: which connection instance owns each segment.
use super::assembler::{sequence_delta, OverlapPolicy, StreamAssembler, StreamResult};
use super::loss::{HeaderDisposition, UnretainedHeader};
use super::ownership::{self, Basis, Class, Control, Handshake, OwnershipPolicy, Survey};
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
/// A tracker capacity that admitting a segment would exceed. The tracker is
/// unchanged; a caller that windows its input may start a new window and
/// offer the segment again. Every other ingest failure is final.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Capacity {
    /// `max_flows` flows already exist.
    Flows,
    /// The owning flow already holds `max_segments_per_flow` inputs.
    SegmentsPerFlow,
    /// Retained payload would exceed `max_retained_payload`.
    RetainedPayload,
}
impl Capacity {
    /// The limit error this capacity reports.
    pub fn error(self) -> Error {
        Error::limit(match self {
            Self::Flows => "flows",
            Self::SegmentsPerFlow => "segments_per_flow",
            Self::RetainedPayload => "tcp_retained_payload",
        })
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
    fn create(&mut self, key: FlowKey, midstream: bool) -> std::result::Result<usize, Capacity> {
        if self.flows.len() >= self.limits.max_flows {
            return Err(Capacity::Flows);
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
        self.try_ingest_with_packets(scope, packets, when, segment)?
            .map_err(Capacity::error)
    }
    /// [`Self::ingest_with_packets`] with a full tracker as a typed outcome:
    /// the inner `Err` names the capacity, and the tracker is unchanged.
    pub fn try_ingest_with_packets(
        &mut self,
        scope: Scope,
        packets: &[PacketId],
        when: Option<i128>,
        segment: TcpSegment,
    ) -> Result<std::result::Result<Assignment, Capacity>> {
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
        let assignment = match self.assign(&key, direction, packets, when, segment)? {
            Ok(assignment) => assignment,
            Err(full) => return Ok(Err(full)),
        };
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
        Ok(Ok(assignment))
    }
    fn owner(
        &self,
        key: &FlowKey,
        direction: usize,
        when: Option<i128>,
        segment: &TcpSegment,
    ) -> Result<Owner> {
        let policy = FlowOwnership {
            tracker: self,
            history: self.keys.get(key).map_or(&[][..], Vec::as_slice),
            when,
            segment,
        };
        let (owner, basis) = ownership::owner(&policy, &Control::of(segment, direction))?;
        let id = |c: &ownership::Candidate<()>| policy.history[c.generation];
        Ok(match owner {
            // The most recent generation that already holds this SYN owns it.
            ownership::Owner::Existing(found) if basis == Basis::RepeatedSyn => {
                Owner::Existing(found.last().map(id).ok_or_else(|| {
                    Error::new(
                        ErrorCode::Invariant,
                        0,
                        "tcp_owner",
                        "repeated SYN without owner",
                    )
                })?)
            }
            ownership::Owner::Existing(found) if found.len() == 1 => Owner::Existing(id(&found[0])),
            ownership::Owner::Existing(found) => Owner::Unresolved(Assignment::Ambiguous {
                candidate_flow_ids: found.iter().map(id).collect(),
            }),
            ownership::Owner::New { midstream } => Owner::New { midstream },
            ownership::Owner::Unassigned(reason) => {
                Owner::Unresolved(Assignment::Unassigned { reason })
            }
        })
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
    ) -> Option<usize> {
        let excluded = match owner {
            Owner::Unresolved(_) => return Some(self.retained),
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
        (self.retained - excluded).checked_add(segment.payload.len())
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
            &self.owner(&key, direction, when, segment)?,
            direction,
            segment,
        )
        .ok_or_else(|| Capacity::RetainedPayload.error())
    }
    fn assign(
        &mut self,
        key: &FlowKey,
        direction: usize,
        packets: &[PacketId],
        when: Option<i128>,
        segment: TcpSegment,
    ) -> Result<std::result::Result<Assignment, Capacity>> {
        let owner = self.owner(key, direction, when, &segment)?;
        let retained = match self.retained_after(&owner, direction, &segment) {
            Some(retained) if retained <= self.limits.max_retained_payload => retained,
            _ => return Ok(Err(Capacity::RetainedPayload)),
        };
        let selected = match owner {
            Owner::Existing(id) => id,
            Owner::New { midstream } => match self.create(key.clone(), midstream) {
                Ok(id) => id,
                Err(full) => return Ok(Err(full)),
            },
            Owner::Unresolved(assignment) => return Ok(Ok(assignment)),
        };

        let flow = &self.flows[selected];
        if flow.inputs.len() >= self.limits.max_segments_per_flow {
            return Ok(Err(Capacity::SegmentsPerFlow));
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
        Ok(Ok(Assignment::Assigned {
            flow_id: selected,
            direction,
        }))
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
            let mut a = StreamAssembler::new(flow.syn[0], self.limits.clone())?;
            let mut b = StreamAssembler::new(flow.syn[1], self.limits.clone())?;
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

/// The tracker's ownership policy: generations expire after the idle horizon,
/// a closed generation takes only its exact final ACK, and a segment has at
/// most one owner. Several possible owners make it ambiguous.
struct FlowOwnership<'a> {
    tracker: &'a TcpTracker,
    /// Flow ids of the tuple's generations, oldest first.
    history: &'a [usize],
    when: Option<i128>,
    segment: &'a TcpSegment,
}

impl FlowOwnership<'_> {
    fn flow(&self, generation: usize) -> &Flow {
        &self.tracker.flows[self.history[generation]]
    }
}

impl OwnershipPolicy for FlowOwnership<'_> {
    type Placement = ();

    fn generations(&self) -> usize {
        self.history.len()
    }

    fn handshake(&self, generation: usize) -> Handshake {
        let f = self.flow(generation);
        Handshake {
            syn: f.syn,
            midstream: f.midstream,
            open: f.closed_at.is_none() && self.tracker.active_at(f, self.when),
            quiet: f.first_payload_at.is_none(),
        }
    }

    fn origin(&self) {}

    fn classify(&self, generation: usize, c: &Control, placements: &mut Vec<()>) -> Result<Class> {
        let (tracker, f, segment) = (self.tracker, self.flow(generation), self.segment);
        let direction = c.direction;
        if !tracker.active_at(f, self.when) {
            return Ok(Class::Expired);
        }
        if c.syn() && f.acknowledges_syn(c.peer(), c.acknowledgement) == Some(false) {
            return Ok(Class::ConflictingSyn {
                open: f.closed_at.is_none() && tracker.plausible(f, direction, segment),
            });
        }
        if c.syn()
            && f.completes_handshake(
                direction,
                c.sequence,
                c.acknowledgement,
                tracker.next_input,
                tracker.limits.max_stream_span as i64,
            )
        {
            placements.push(());
            return Ok(Class::Open);
        }
        if !tracker.plausible(f, direction, segment) {
            return Ok(Class::Excluded);
        }
        if c.syn() && f.syn[direction].is_some_and(|isn| isn != c.sequence) {
            return Ok(Class::ConflictingSyn {
                open: f.closed_at.is_none(),
            });
        }
        placements.push(());
        Ok(if f.closed_at.is_some() {
            Class::Closed {
                final_ack: TcpTracker::is_final_ack(f, direction, segment),
            }
        } else {
            Class::Open
        })
    }

    fn resolve(&self, survey: Survey<()>, c: &Control) -> ownership::Owner<()> {
        use ownership::Owner as O;
        let closed = survey.candidates.iter().filter(|x| x.closed).count();
        let open = survey.candidates.len() - closed;
        if survey.final_ack.len() == 1 && closed == 1 && open == 0 {
            return O::Existing(survey.candidates);
        }
        if closed != 0 {
            return if c.syn() && open == 0 {
                // A SYN establishes a new generation even when the initial
                // SYN was not captured (for example, an observed SYN-ACK).
                O::New { midstream: true }
            } else if open == 0 {
                O::Unassigned("closed_generation_requires_syn")
            } else {
                O::Existing(survey.candidates)
            };
        }
        if open != 0 {
            O::Existing(survey.candidates)
        } else if survey.conflicting_syn {
            O::Unassigned("conflicting_syn_for_generation")
        } else if survey.all_expired || c.syn() {
            O::New { midstream: true }
        } else {
            O::Unassigned("sequence_outside_known_generations")
        }
    }
}
