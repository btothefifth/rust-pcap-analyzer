//! TCP generation ownership: which connection instance owns each segment.
mod checkpoint;

use super::assembler::{sequence_delta, OverlapPolicy, StreamAssembler, StreamResult};
use super::ending::{End, Ending};
use super::loss::{HeaderDisposition, UnretainedHeader};
use super::ownership::{
    self, Basis, Candidate, Class, Control, Handshake, OwnershipPolicy, Survey,
};
use crate::provenance::PacketId;
use crate::wire::{Endpoint, Scope, TcpHeader, TcpSegment};
use crate::{Error, ErrorCode, Limits, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

// The names in `FlowResult::anomalies`.
const REVERSED: &str = "capture_clock_reversal";
const UNTIMED: &str = "packet_time_unavailable";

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
            && !self.segment.only_asks(first)
            && !within_syn_span(self.segment.data_sequence(), first, max_span as i64)
    }
}
pub(super) struct Flow {
    pub(super) id: usize,
    pub(super) generation: usize,
    pub(super) key: FlowKey,
    pub(super) state: GenerationState,
    pub(super) inputs: Vec<Input>,
    pub(super) outside_syn_span: Vec<PacketId>,
    pub(super) uncertain_payload: Option<PacketId>,
}

/// What one TCP generation's headers have shown: the state the tracker's
/// ownership decisions read and recording a segment updates. It holds no
/// payload, so a driver that keeps no stream bytes can make the tracker's
/// decisions with [`decide`] over states it records itself.
///
/// `closed_at` and `first_payload_at` are ordinals in the recording driver's
/// own capture order: the position of the segment among those it recorded.
#[derive(Clone, Debug)]
pub struct GenerationState {
    pub(super) syn: [Option<u32>; 2],
    pub(super) syn_sequence_len: [usize; 2],
    pub(super) anchors: [Option<u32>; 2],
    // FIN data positions in directions whose SYN has not yet supplied an origin.
    pub(super) provisional_fin_starts: [BTreeSet<u32>; 2],
    pub(super) fin_next: [Option<u32>; 2],
    // Furthest payload end per direction, in TCP sequence space.
    pub(super) payload_end: [Option<u32>; 2],
    // Furthest stream extent per direction, for a frontier window.
    pub(super) frontier: [Option<Frontier>; 2],
    // How far the other side says that a direction had come, while the capture has no stream
    // extent of it. None if that is its anchor.
    pub(super) told: [Option<u32>; 2],
    pub(super) closed_at: Option<usize>,
    pub(super) rst_seen: bool,
    pub(super) first_payload_at: Option<usize>,
    pub(super) midstream: bool,
    pub(super) first_ns: Option<i128>,
    pub(super) last_ns: Option<i128>,
    // Each anomaly once, in the order first seen.
    pub(super) anomalies: Vec<&'static str>,
}
/// The furthest stream end recorded in one direction: its sequence number,
/// and how far it lies past the direction's anchor without wrapping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Frontier {
    pub(super) sequence: u32,
    pub(super) advanced: u64,
}

#[derive(Clone, Debug)]
pub struct FlowResult {
    pub id: usize,
    pub generation: usize,
    pub key: FlowKey,
    pub syn: [Option<u32>; 2],
    /// Whether the capture has the FIN of each direction.
    pub fin: [bool; 2],
    pub closed: bool,
    /// How its packets show that it ended. Unlike [`Self::closed`], which any reset sets.
    pub end: Option<End>,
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
    /// What the sender of each packet with payload had got by then, in frame order. It
    /// tells what the packet can answer, whatever the order of the capture says.
    pub acknowledgements: Arc<[Acknowledgement]>,
}

/// What a caller says of a flow whose connection has more packets than it gave.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Cut {
    /// It left out earlier packets. A message cut off there is not a lost one.
    pub resumes: bool,
    /// It left out later packets.
    pub continues: bool,
    /// Where the first message of each direction begins that the packets before do not have
    /// completely. The caller knows that nothing was lost up to there.
    pub starts: Option<[u32; 2]>,
}

/// How far a packet acknowledged the stream of the other direction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Acknowledgement {
    pub frame: u64,
    /// The offset in that stream up to which its sender had all bytes. `None` if the
    /// capture has no byte of that stream and not its start.
    pub to: Option<i64>,
    /// The capture does not show the start of that stream, and lacks the bytes right after
    /// those that its sender had: the first captured one comes later.
    pub skipped: bool,
    /// Where the capture does not show the start of its own stream, the offset up to which
    /// the packets before had acknowledged that. If the packet ends there, it was sent once more.
    pub had: Option<i64>,
    /// When the packet was captured, in nanoseconds. No more is known of a time that is farther
    /// from 1970 than 292 years.
    pub time: Option<i64>,
}
impl Acknowledgement {
    /// What `list` says of the packet in `frame`.
    pub fn find(list: &[Self], frame: u64) -> Option<&Self> {
        let found = list.binary_search_by_key(&frame, |a| a.frame);
        found.ok().map(|index| &list[index])
    }
}

/// The gaps of a flow whose losses all have a place in its streams.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Missing([MissingFrom; 2]);
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct MissingFrom {
    ranges: Vec<MissingRange>,
    /// Where the captured stream and its gaps end. A FIN has a number as well.
    end: i64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct MissingRange {
    start: i64,
    end: i64,
    /// How many bytes the ranges before this one hold.
    before: u64,
}
impl Missing {
    /// How many bytes the capture lacks of the first `offset` bytes of a direction. The
    /// other side can have acknowledged bytes after the last captured one. Those are no gap
    /// where the caller left out later packets, but the capture lacks them here.
    pub fn before(&self, direction: usize, offset: i64) -> u64 {
        let Some(MissingFrom { ranges, end }) = self.0.get(direction) else {
            return 0;
        };
        let last = ranges.partition_point(|range| range.start < offset);
        let gaps = ranges[..last].last().map_or(0, |range| {
            range.before + range.end.min(offset).abs_diff(range.start)
        });
        gaps + u64::try_from(offset.saturating_sub(*end)).unwrap_or(0)
    }
    /// The same with ranges of a `direction` that the capture has and nobody could read.
    /// What they held is as unknown as what was lost.
    pub fn with_unread(mut self, direction: usize, unread: &[(i64, i64)]) -> Self {
        if let Some(MissingFrom { ranges, .. }) = self.0.get_mut(direction) {
            let gaps = ranges.iter().map(|range| (range.start, range.end));
            *ranges = MissingRange::list(gaps.chain(unread.iter().copied()));
        }
        self
    }
}
impl MissingRange {
    /// `ranges` in their order, joined where they touch.
    fn list(ranges: impl IntoIterator<Item = (i64, i64)>) -> Vec<Self> {
        let mut ranges: Vec<_> = ranges.into_iter().collect();
        ranges.sort_unstable();
        let mut list: Vec<Self> = Vec::with_capacity(ranges.len());
        for (start, end) in ranges {
            match list.last_mut() {
                Some(last) if start <= last.end => last.end = end.max(last.end),
                last => {
                    let before = last.map_or(0, |last| last.before + last.end.abs_diff(last.start));
                    list.push(Self { start, end, before });
                }
            }
        }
        list
    }
}

impl FlowResult {
    /// Up to where the other side had got the stream of `direction` when it last sent bytes
    /// itself. What it sent can answer all of the stream up to there.
    pub fn answered(&self, direction: usize) -> Option<i64> {
        let other = self.streams.get(1usize.checked_sub(direction)?)?.as_ref()?;
        let spans = other.chunks.iter().flat_map(|chunk| chunk.bytes.spans());
        let told = |frame| Acknowledgement::find(&self.acknowledgements, frame)?.to;
        spans.filter_map(|span| told(span.packet.frame)).max()
    }
    /// What the capture lacks of both streams. `None` when the flow lost something that
    /// has no place, or holds bytes that contradict each other.
    pub fn missing(&self) -> Option<Missing> {
        let streams = || self.streams.iter().flatten();
        let placed = self.uncertain_payload.is_none()
            && self.reconstruction_errors.is_empty()
            && streams().all(|stream| stream.conflicts.is_empty());
        let ranges = |stream: &StreamResult, fin: bool| {
            let held = stream.chunks.last();
            let held = held.map(|chunk| chunk.offset + chunk.bytes.len() as i64);
            let end = held
                .into_iter()
                .chain(stream.gaps.last().map(|gap| gap.end));
            MissingFrom {
                end: end.max().unwrap_or(0) + i64::from(fin),
                ranges: MissingRange::list(stream.gaps.iter().map(|gap| (gap.start, gap.end))),
            }
        };
        placed.then(|| {
            Missing([0, 1].map(|direction| {
                let stream = self.streams[direction].as_ref();
                stream.map_or_else(MissingFrom::default, |s| ranges(s, self.fin[direction]))
            }))
        })
    }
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
    /// Whether a packet of the flow has no exact capture time. Unlike a clock
    /// that ran backwards, this leaves what the packet says without a time.
    pub fn has_untimed_packet(&self) -> bool {
        self.anomalies.contains(&UNTIMED)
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

/// How much earlier than a packet the next one can be captured, in nanoseconds. A recorder can
/// write packets a little out of order, and each of its interfaces can have a clock of its own.
/// More is a clock that was set back, or files in the wrong order.
pub const OUT_OF_ORDER: i128 = 1_000_000_000;

/// The capture can hold two packets of a flow in another order than they were sent in,
/// but only packets this close to each other.
const SKEW: usize = 32;
/// Acknowledgments never go back, so a number with this many others on its wrong side
/// is not one that the connection sent. A few can be captured out of order.
const CONTRADICTED: usize = 3;

/// The last of `numbers` in the order of `before`, among those marked as candidates. One
/// that comes after `CONTRADICTED` of the numbers read earlier does not count.
fn furthest(
    numbers: impl Iterator<Item = (bool, u32)>,
    before: impl Fn(u32, u32) -> bool,
) -> Option<u32> {
    let mut least = Vec::with_capacity(CONTRADICTED + 1);
    let mut best = None;
    for (candidate, n) in numbers {
        let contradicted = least.len() == CONTRADICTED && least.iter().all(|&low| before(low, n));
        if candidate && !contradicted && best.is_none_or(|high| before(high, n)) {
            best = Some(n);
        }
        let at = least.partition_point(|&low| before(low, n));
        least.insert(at, n);
        least.truncate(CONTRADICTED);
    }
    best
}

/// Whether the reset in `inputs[at]` goes on where its sender had come to, so that the
/// sender closed this connection with it. A reset can also answer a segment of an
/// earlier connection.
fn own_reset(inputs: &[Input], at: usize) -> bool {
    let reset = &inputs[at];
    let near = &inputs[at.saturating_sub(SKEW)..inputs.len().min(at + SKEW)];
    near.iter().any(|input| {
        let segment = &input.segment;
        let sent = segment.payload.len() as u32 + u32::from(segment.fin());
        input.direction == reset.direction
            && !segment.rst()
            && segment.data_sequence().wrapping_add(sent) == reset.segment.sequence
    })
}

/// The part of a stream that the capture should hold: the sequence numbers from where to
/// where the segments of `direction`, the receiver, acknowledged it while the flow was
/// captured. Its sender can say that it goes further: a segment without payload has the number
/// after all that was sent. The sender may have sent what the first packets acknowledge before that. A
/// flow whose caller left out packets before (`resumes`) or after it (`continues`) can
/// have more of the stream there. A number further than `max_span` from where the sender
/// was first seen is not one of this stream.
fn received(
    inputs: &[Input],
    direction: usize,
    [resumes, continues]: [bool; 2],
    max_span: i64,
) -> Option<(u32, u32)> {
    let before = |a: u32, b: u32| (a.wrapping_sub(b) as i32) < 0;
    let empty = |input: &Input| input.direction == direction || input.segment.payload.is_empty();
    let sender = inputs.iter().find(|input| input.direction != direction);
    let sender = sender.map(|input| input.segment.sequence);
    let near =
        |n: u32| sender.is_none_or(|s| sequence_delta(n, s).is_ok_and(|far| far.abs() <= max_span));
    let numbers = || {
        let own = inputs.iter().enumerate().filter(|(i, input)| {
            let segment = &input.segment;
            let told = input.direction == direction && segment.ack();
            told && near(segment.acknowledgement) && (!segment.rst() || own_reset(inputs, *i))
        });
        own.map(|(i, input)| (i, input.segment.acknowledgement))
    };
    let highest = |end: usize| furthest(numbers().rev().map(|(i, n)| (i < end, n)), before);
    let from = if !resumes && inputs.iter().all(empty) {
        furthest(numbers().map(|(_, n)| (true, n)), |a, b| before(b, a))
    } else {
        highest(SKEW)
    }?;
    let end = inputs
        .len()
        .saturating_sub(if continues { SKEW } else { 0 });
    let to = highest(end)?;
    let from = if before(from, to) { from } else { to };
    let own = inputs.iter().enumerate().filter_map(|(i, input)| {
        let segment = &input.segment;
        let empty = segment.payload.is_empty() && !segment.fin() && !segment.rst();
        let said = segment.data_sequence();
        (input.direction != direction && empty && near(said)).then_some((i < end, said))
    });
    let sent = furthest(own.rev(), before);
    let sent = sent.filter(|sent| before(to, *sent)).unwrap_or(to);
    Some((from, sent))
}

/// What a frame with payload says of what its sender had.
struct Told {
    frame: u64,
    direction: usize,
    /// How far it acknowledged the other direction.
    to: u32,
    /// How far its own direction was acknowledged before it.
    had: Option<u32>,
    time: Option<i64>,
}
impl Told {
    /// The same by places in the `streams`.
    fn placed(self, streams: &[Option<StreamResult>; 2]) -> Acknowledgement {
        let [own, other] = [self.direction, 1 - self.direction].map(|side| streams[side].as_ref());
        let to = other.and_then(|other| sequence_delta(self.to, other.base_sequence?).ok());
        let begins = other.and_then(|other| {
            let bytes = other.chunks.first().map(|chunk| chunk.offset);
            let gap = other.gaps.first().map(|gap| gap.start);
            bytes.into_iter().chain(gap).min()
        });
        let own = own.filter(|own| !own.anchored);
        Acknowledgement {
            frame: self.frame,
            to,
            skipped: begins.zip(to).is_some_and(|(begins, to)| begins > to),
            had: own.and_then(|own| sequence_delta(self.had?, own.base_sequence?).ok()),
            time: self.time,
        }
    }
}

/// What each frame with payload tells.
fn acknowledgements(inputs: &[Input]) -> Vec<Told> {
    let mut told = Vec::new();
    let mut got: [Option<u32>; 2] = [None; 2];
    for input in inputs {
        let segment = &input.segment;
        if !segment.ack() || segment.rst() {
            continue;
        }
        let (direction, to) = (input.direction, segment.acknowledgement);
        if !segment.payload.is_empty() {
            told.extend(input.packets.iter().map(|packet| Told {
                frame: packet.frame,
                direction,
                to,
                had: got[direction],
                time: input.when.and_then(|when| i64::try_from(when).ok()),
            }));
        }
        let other = &mut got[1 - direction];
        if other.is_none_or(|n| (to.wrapping_sub(n) as i32) > 0) {
            *other = Some(to);
        }
    }
    told
}

/// How far `sequence` lies past `origin`, or zero when it lies before it.
fn forward(sequence: u32, origin: u32) -> u64 {
    sequence_delta(sequence, origin).map_or(0, |delta| delta.max(0) as u64)
}

impl Flow {
    fn record(&mut self, input: &Input) {
        let ordinal = input.arrival.ordinal;
        self.state.record(
            input.direction,
            &input.segment,
            input.when,
            ordinal,
            i64::MAX,
        );
    }
}

/// Whether a number comes after another one of the same direction.
fn further(sequence: u32, last: u32) -> bool {
    sequence_delta(sequence, last).is_ok_and(|far| far > 0)
}

impl GenerationState {
    /// A generation with nothing recorded yet; `midstream` when it began
    /// without an observed opening SYN.
    pub fn new(midstream: bool) -> Self {
        Self {
            syn: [None, None],
            syn_sequence_len: [0; 2],
            anchors: [None, None],
            provisional_fin_starts: Default::default(),
            fin_next: [None, None],
            payload_end: [None; 2],
            frontier: [None; 2],
            told: [None; 2],
            closed_at: None,
            rst_seen: false,
            first_payload_at: None,
            midstream,
            first_ns: None,
            last_ns: None,
            anomalies: Vec::new(),
        }
    }

    /// A SYN was recorded per direction (0 from the lower endpoint).
    pub fn syn_observed(&self) -> [bool; 2] {
        self.syn.map(|syn| syn.is_some())
    }
    /// Whether payload or a FIN has established a frontier in each direction.
    pub fn extent_observed(&self) -> [bool; 2] {
        self.frontier.map(|f| f.is_some())
    }
    /// A positive sequence gap from the furthest stream end, or from a
    /// SYN's origin before the first extent. An unknown origin, a backwards
    /// step and an unordered half-turn are not evidence of a forward gap.
    pub fn starts_beyond_frontier(&self, direction: usize, segment: &TcpSegment) -> bool {
        self.frontier[direction]
            .map(|f| f.sequence)
            .or_else(|| self.syn[direction].map(|isn| isn.wrapping_add(1)))
            .is_some_and(|end| sequence_delta(segment.data_sequence(), end).is_ok_and(|n| n > 0))
    }
    /// A FIN was recorded per direction.
    pub fn fin_observed(&self) -> [bool; 2] {
        self.fin_next.map(|fin| fin.is_some())
    }
    pub fn reset_observed(&self) -> bool {
        self.rst_seen
    }
    /// A reset, or a FIN in both directions, was recorded.
    pub fn closed(&self) -> bool {
        self.closed_at.is_some()
    }
    /// No opening SYN was observed.
    pub fn midstream(&self) -> bool {
        self.midstream
    }
    /// Distinct FIN positions recorded in directions whose SYN has not yet
    /// supplied an origin. They are kept until that SYN arrives, so a driver
    /// whose generations live long must bound them.
    pub fn provisional_fins(&self) -> usize {
        self.provisional_fin_starts.iter().map(BTreeSet::len).sum()
    }
    /// Each anomaly once, in the order first recorded.
    pub fn anomalies(&self) -> &[&'static str] {
        &self.anomalies
    }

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
        self.frontier = [None; 2];
        self.told = [None; 2];
        self.closed_at = None;
        self.rst_seen = false;
        self.first_payload_at = None;
        self.first_ns = None;
        self.last_ns = None;
        self.anomalies.clear();
    }

    fn anomaly(&mut self, anomaly: &'static str) {
        if !self.anomalies.contains(&anomaly) {
            self.anomalies.push(anomaly);
        }
    }

    /// Record a segment the generation now owns. `ordinal` is the segment's
    /// position among the segments the driver recorded, in capture order.
    /// Use the same span as in `decide` for a moving frontier. The fixed
    /// anchor tracker asks the frontier only where several generations fit, or after a silence.
    pub fn record(
        &mut self,
        direction: usize,
        segment: &TcpSegment,
        when: Option<i128>,
        ordinal: usize,
        max_span: i64,
    ) {
        if segment.syn() {
            let first_syn = self.syn[direction].is_none();
            self.syn[direction] = Some(segment.sequence);
            self.provisional_fin_starts[direction].clear();
            self.syn_sequence_len[direction] = self.syn_sequence_len[direction]
                .max(1 + segment.payload.len() + usize::from(segment.fin()));
            self.anchors[direction] = Some(segment.data_sequence());
            // The first SYN after data sets the origin: measure the frontier
            // from it. A repeated SYN moves nothing, so the distance already
            // covered, which may exceed half the sequence space, is kept.
            if first_syn {
                if let Some(f) = self.frontier[direction].as_mut() {
                    f.advanced = forward(f.sequence, segment.data_sequence());
                }
            }
            if segment.ack() {
                // It says where the other stream starts, also if that SYN comes later.
                self.anchors[1 - direction].get_or_insert(segment.acknowledgement);
            } else {
                self.midstream = false;
            }
        } else {
            self.anchors[direction].get_or_insert(segment.data_sequence());
        }
        let peer = 1 - direction;
        if segment.ack() && self.frontier[peer].is_none() {
            // One that came late says less.
            if self.told[peer].is_none_or(|last| further(segment.acknowledgement, last)) {
                self.told[peer] = Some(segment.acknowledgement);
            }
        }
        for (told, anchor) in self.told.iter_mut().zip(self.anchors) {
            *told = told.filter(|&told| anchor.is_none_or(|at| further(told, at)));
        }
        if segment.contributes_stream_extent() {
            self.told[direction] = None;
            let end = segment
                .data_sequence()
                .wrapping_add(segment.payload.len() as u32);
            match self.frontier[direction].as_mut() {
                None => {
                    let anchor = self.anchors[direction].unwrap_or(end);
                    self.frontier[direction] = Some(Frontier {
                        sequence: end,
                        advanced: forward(end, anchor),
                    });
                }
                Some(f) => {
                    // An old retransmission can look like a large positive
                    // step after half a turn. Only advance from a reachable
                    // start, including a segment overlapping the frontier.
                    if let Ok(step @ 1..) = sequence_delta(end, f.sequence) {
                        if step.saturating_sub(segment.payload.len() as i64) <= max_span {
                            f.sequence = end;
                            f.advanced = f.advanced.saturating_add(step as u64);
                        }
                    }
                }
            }
        }
        if let Some(now) = when {
            if self.last_ns.is_some_and(|last| now < last) {
                self.anomaly(REVERSED);
            }
            self.first_ns = Some(self.first_ns.map_or(now, |first| first.min(now)));
            self.last_ns = Some(self.last_ns.map_or(now, |last| last.max(now)));
        } else {
            self.anomaly(UNTIMED);
        }
        if !segment.payload.is_empty() {
            self.first_payload_at.get_or_insert(ordinal);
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
            self.closed_at.get_or_insert(ordinal);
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

    /// Whether `sequence` lies at or after the direction's SYN origin. Under a
    /// frontier window the unsigned distance from the origin stays defined
    /// even for a retransmission exactly half a turn behind the frontier.
    pub(super) fn admits_stream_start(
        &self,
        direction: usize,
        sequence: u32,
        window: SequenceWindow,
        max_span: i64,
    ) -> bool {
        self.syn[direction].is_none_or(|isn| match (window, self.frontier[direction]) {
            (SequenceWindow::Frontier, Some(f)) => {
                u64::from(sequence.wrapping_sub(isn.wrapping_add(1)))
                    <= f.advanced.saturating_add(max_span.max(0) as u64)
            }
            _ => sequence_delta(sequence, isn.wrapping_add(1)).is_ok_and(|delta| delta >= 0),
        })
    }

    /// Whether `seq` lies within `max_span` of what `direction` has covered,
    /// or `None` before the direction has a sequence of its own. Under the
    /// anchor window that is the anchor alone. Under the frontier window it is
    /// the whole extent from the anchor to the frontier, so a retransmission
    /// of anything the generation carried stays plausible for it; an extent
    /// that spans the whole sequence space covers every sequence.
    fn covers(
        &self,
        direction: usize,
        seq: u32,
        max_span: i64,
        window: SequenceWindow,
    ) -> Option<bool> {
        let anchor = self.anchors[direction]?;
        match (window, self.frontier[direction]) {
            (SequenceWindow::Frontier, Some(f)) => {
                let span = max_span.max(0) as u64;
                let reach = f.advanced.saturating_add(span.saturating_mul(2));
                if reach >= 1 << 32 {
                    return Some(true);
                }
                let start = anchor.wrapping_sub(span as u32);
                Some(u64::from(seq.wrapping_sub(start)) <= reach)
            }
            _ => Some(sequence_delta(seq, anchor).is_ok_and(|d| d.abs() <= max_span)),
        }
    }

    pub(super) fn sequence_plausible(
        &self,
        direction: usize,
        seq: u32,
        ack: Option<u32>,
        max_span: i64,
        window: SequenceWindow,
    ) -> bool {
        self.covers(direction, seq, max_span, window)
            .or_else(|| ack.and_then(|ack| self.covers(1 - direction, ack, max_span, window)))
            .unwrap_or(true)
    }

    /// Whether the connection can go on after any silence. TCP has no limit for that. A
    /// connection that both sides closed or one reset does not, and one of which the capture
    /// has neither data nor both SYNs has nothing to go on with.
    pub fn endures(&self) -> bool {
        self.closed_at.is_none()
            && (self.frontier.iter().any(Option::is_some) || self.syn.iter().all(Option::is_some))
    }
    /// Whether the generation is only an attempt so far: a SYN, or one that was refused. That
    /// can be the first packet of a connection. It can also be an old one that came late, or one
    /// that nobody answered, and then the connection before it goes on.
    pub fn opening(&self) -> bool {
        self.frontier.iter().all(Option::is_none) && !self.syn.iter().all(Option::is_some)
    }
    /// Whether the generation had data or ended. One that did neither can be a copy of the
    /// first packets of the connection before it, and then that one goes on.
    pub fn settled(&self) -> bool {
        !self.opening() && (self.closed_at.is_some() || self.frontier.iter().any(Option::is_some))
    }
    /// How exactly the numbers of a segment fit what the generation has shown.
    fn fit(&self, direction: usize, segment: &TcpSegment) -> Fit {
        // From the number of the SYN to where the side had come to, its FIN included.
        let within = |side: usize, n: u32| {
            let first = self.anchors[side]?;
            let covered = self.frontier[side].map_or(0, |f| f.advanced);
            let reach = covered.saturating_add(1 + u64::from(self.fin_next[side].is_some()));
            Some(u64::from(n.wrapping_sub(first).wrapping_add(1)) <= reach)
        };
        let sequence = segment.data_sequence();
        let own = within(direction, sequence);
        let peer = 1 - direction;
        let told = segment.ack().then_some(segment.acknowledgement);
        let acknowledged = told.and_then(|ack| {
            let within = within(peer, ack)?;
            // Without a byte of the other side the capture cannot tell how far that is.
            let unseen = self.frontier[peer].is_none();
            (within || !unseen).then_some(within)
        });
        let known = [own, acknowledged];
        let contradicted = known.contains(&Some(false));
        let end = self.frontier[direction].map(|f| f.sequence);
        // A keep-alive has the number of the byte before, and at most that byte.
        let asks = segment.payload.len() <= 1 && !segment.fin();
        let next = |at: u32| at == sequence || (asks && at == sequence.wrapping_add(1));
        Fit {
            sides: if contradicted {
                0
            } else {
                known.iter().flatten().count()
            },
            contradicted,
            next: end.or(self.anchors[direction]).is_some_and(next)
                || self.fin_next[direction] == Some(sequence),
        }
    }
    /// Whether a segment lies before the first byte of one of the sides, as its SYN tells it.
    /// No loss explains that.
    fn begins_after(&self, direction: usize, segment: &TcpSegment) -> bool {
        let far = |side: usize, n: u32| {
            let isn = self.syn[side].filter(|_| !self.moved_far(side))?;
            sequence_delta(n, isn).ok()
        };
        // One that asks if the other side is there can have the number of the SYN.
        far(direction, segment.data_sequence()).is_some_and(|far| far < 0)
            || segment.ack()
                && far(1 - direction, segment.acknowledgement).is_some_and(|far| far <= 0)
    }
    /// The numbers begin again after 4 GB. Behind a quarter of that nobody can tell any more
    /// what lies before the first one.
    fn moved_far(&self, side: usize) -> bool {
        self.frontier[side].is_some_and(|f| f.advanced >= 1 << 30)
    }
    /// Whether a side has sent something before this number, which is that of the byte after a
    /// SYN. Nobody sends anything before the SYN.
    fn sent_before(&self, side: usize, first: u32) -> bool {
        self.moved_far(side)
            || self.anchors[side]
                .is_some_and(|at| sequence_delta(first, at).is_ok_and(|far| far > 0))
    }
    /// Whether an attempt has the first packets of this connection, which was recorded without
    /// them. A new connection would begin after them.
    fn begins_with(&self, attempt: &Self) -> bool {
        (0..2).all(|side| {
            attempt.anchors[side].is_none_or(|first| {
                self.syn[side].is_none()
                    && self.anchors[side]
                        .is_some_and(|at| sequence_delta(at, first).is_ok_and(|far| far >= 0))
            })
        })
    }
    /// Whether the numbers of a segment lie near where both sides had come to, and not after
    /// the end of one. After a silence only such a segment is one of this connection. A number
    /// of a side of which nothing is known contradicts nothing.
    pub(super) fn goes_on(
        &self,
        direction: usize,
        sequence: u32,
        ack: Option<u32>,
        max_span: i64,
    ) -> bool {
        let near = |side: usize, n: u32| {
            let end = self.frontier[side].map(|f| f.sequence).or(self.told[side]);
            end.or(self.anchors[side])
                .is_none_or(|at| sequence_delta(n, at).is_ok_and(|far| far.abs() <= max_span))
        };
        self.endures()
            && !self.ended_before(direction, sequence, ack)
            && near(direction, sequence)
            && ack.is_none_or(|ack| near(1 - direction, ack))
    }

    /// Whether a segment is exactly the next one: it starts at the end of what its sender had
    /// sent, and acknowledges exactly what the other side had sent. The capture has both ends.
    pub fn next_exactly(&self, direction: usize, segment: &TcpSegment) -> bool {
        let end = |side: usize| {
            let seen = self.fin_next[side].or(self.frontier[side].map(|f| f.sequence));
            seen.or(self.anchors[side].filter(|_| self.told[side].is_none()))
        };
        self.endures()
            && !segment.syn()
            && segment.ack()
            && end(direction) == Some(segment.sequence)
            && end(1 - direction) == Some(segment.acknowledgement)
    }

    /// The clock was set back before the next segment, which comes at `when`. A silence counts
    /// from there.
    pub fn set_clock_back(&mut self, when: Option<i128>) {
        self.anomaly(REVERSED);
        (self.first_ns, self.last_ns) = (when, when);
    }

    /// The time of its last segment on the clock as it goes now.
    pub fn last_ns(&self) -> Option<i128> {
        self.last_ns
    }

    /// Whether the generation is within the idle horizon at `when`. An
    /// unavailable time never becomes an invented expiry.
    pub fn active_at(&self, when: Option<i128>, idle_ns: i128) -> bool {
        match (when, self.last_ns) {
            (Some(now), Some(last)) => now.saturating_sub(last) <= idle_ns,
            _ => true,
        }
    }

    fn plausible(&self, direction: usize, segment: &TcpSegment, rules: &OwnershipRules) -> bool {
        (!segment.contributes_stream_extent()
            || self.syn[direction].is_some_and(|isn| segment.only_asks(isn.wrapping_add(1)))
            || self.admits_stream_start(
                direction,
                segment.data_sequence(),
                rules.window,
                rules.max_stream_span,
            ))
            && self.sequence_plausible(
                direction,
                segment.data_sequence(),
                segment.ack().then_some(segment.acknowledgement),
                rules.max_stream_span,
                rules.window,
            )
    }

    /// Whether a segment of `direction` lies after the end of either stream. Its sender
    /// has nothing left to send after a FIN, and nobody can acknowledge more than that.
    fn ended_before(&self, direction: usize, sequence: u32, ack: Option<u32>) -> bool {
        let after = |side: usize, n: u32| {
            self.fin_next[side].is_some_and(|end| sequence_delta(n, end).is_ok_and(|far| far > 0))
        };
        after(direction, sequence) || ack.is_some_and(|ack| after(1 - direction, ack))
    }

    fn is_final_ack(&self, direction: usize, segment: &TcpSegment) -> bool {
        if self.rst_seen
            || segment.syn()
            || segment.fin()
            || segment.rst()
            || !segment.ack()
            || !segment.payload.is_empty()
        {
            return false;
        }
        match (self.fin_next[direction], self.fin_next[1 - direction]) {
            (Some(own_next), Some(peer_next)) => {
                segment.data_sequence() == own_next && segment.acknowledgement == peer_next
            }
            _ => false,
        }
    }
}

/// How exactly a segment fits a generation.
#[derive(Clone, Copy, Debug, Default)]
struct Fit {
    /// How many of its two numbers lie within what the generation has shown. None if one
    /// of them lies elsewhere.
    sides: usize,
    contradicted: bool,
    /// The segment starts where its sender had come to.
    next: bool,
}

/// The first of `generations` that can go on after a silence: the latest one that had data or
/// ended. Those after it only opened, and each of them can be the one that goes on.
pub(super) fn settled<'a>(
    generations: usize,
    state: impl Fn(usize) -> &'a GenerationState,
) -> usize {
    let settled = (0..generations).rev().find(|&g| state(g).settled());
    settled.unwrap_or(0)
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
            state: GenerationState::new(midstream),
            outside_syn_span: Vec::new(),
            inputs: Vec::new(),
            uncertain_payload: None,
        });
        Ok(id)
    }
    pub(super) fn active_at(&self, flow: &Flow, when: Option<i128>) -> bool {
        flow.state.active_at(when, self.idle_ns)
    }
    /// Those of the flows `ids` of a key that can go on after a silence.
    pub(super) fn lasting<'a>(&self, ids: &'a [usize]) -> &'a [usize] {
        &ids[settled(ids.len(), |g| &self.flows[ids[g]].state)..]
    }
    /// Whether one of the connections here can go on after any silence.
    pub fn endures(&self) -> bool {
        self.keys.values().any(|ids| {
            let mut lasting = self.lasting(ids).iter();
            lasting.any(|&id| self.flows[id].state.endures())
        })
    }
    /// Whether a segment after a silence goes on where a connection of its endpoints was. An
    /// opening SYN can be a copy of an old one, and what comes after it tells that.
    pub fn goes_on(&self, scope: Scope, segment: &TcpHeader) -> bool {
        let (key, direction) = FlowKey::new(scope, segment.source, segment.destination);
        let ack = (segment.flags & 0x10 != 0).then_some(segment.acknowledgement);
        let span = self.limits.max_stream_span as i64;
        self.keys.get(&key).is_some_and(|ids| {
            let mut lasting = self.lasting(ids).iter().map(|&id| &self.flows[id].state);
            lasting.any(|state| {
                if segment.flags & 0x02 != 0 {
                    state.endures()
                } else {
                    state.goes_on(direction, segment.sequence, ack, span)
                }
            })
        })
    }
    fn rules(&self) -> OwnershipRules {
        OwnershipRules {
            idle_ns: self.idle_ns,
            max_stream_span: self.limits.max_stream_span as i64,
            window: SequenceWindow::Anchor,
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
        let history = self.keys.get(key).map_or(&[][..], Vec::as_slice);
        let decision = decide(
            history.len(),
            |generation| &self.flows[history[generation]].state,
            self.rules(),
            self.next_input,
            Moment::at(when),
            segment,
            direction,
        )?;
        Ok(match decision {
            Decision::Existing(generation) => Owner::Existing(history[generation]),
            Decision::New { midstream } => Owner::New { midstream },
            Decision::Ambiguous(generations) => Owner::Unresolved(Assignment::Ambiguous {
                candidate_flow_ids: generations.iter().map(|&g| history[g]).collect(),
            }),
            Decision::Unassigned(reason) => Owner::Unresolved(Assignment::Unassigned { reason }),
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
            Owner::Existing(id)
                if segment.syn() && self.flows[*id].state.syn[direction].is_none() =>
            {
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
        let reconcile = segment.syn() && flow.state.syn[direction].is_none();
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
                flow.state.reset_observations();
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
    pub fn finish(self, policy: OverlapPolicy) -> Result<Vec<FlowResult>> {
        self.finish_observing(policy, |_, _| Cut::default(), |_, _, _, _| Ok(()))
    }

    /// Visit each retained payload in its final generation, before stream
    /// assembly selects witnesses or rejects an overlap. Coordinates are
    /// (flow ID, direction, sequence of first data byte, captured bytes).
    ///
    /// `cut` says of a flow, by its first and last packet, what the caller left out of the
    /// connection. Bytes that those packets can hold are not missing.
    pub fn finish_observing(
        mut self,
        policy: OverlapPolicy,
        cut: impl Fn(&PacketId, &PacketId) -> Cut,
        mut observe: impl FnMut(usize, usize, u32, &crate::provenance::EvidenceBytes) -> Result<()>,
    ) -> Result<Vec<FlowResult>> {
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
                        .zip(flow.state.first_ns)
                        .is_some_and(|(seen, start)| start.saturating_sub(seen) > self.idle_ns);
                    if !expired
                        && header.within_final_idle(flow, max_span, self.idle_ns)
                        && header.candidate(flow, max_span).is_some()
                    {
                        flow.note_uncertain(&header);
                    }
                }
            }
        }
        let mut output = Vec::with_capacity(self.flows.len());
        for mut flow in self.flows {
            let mut reconstruction_errors = Vec::new();
            let mut invalid = [false, false];
            let mut packets: Vec<_> = flow
                .inputs
                .iter()
                .flat_map(|i| &i.packets)
                .copied()
                .collect();
            packets.sort_unstable();
            packets.dedup();
            let closed = flow.state.closed_at.is_some();
            let cut = packets
                .first()
                .zip(packets.last())
                .map_or(Cut::default(), |(first, last)| cut(first, last));
            let edges = [cut.resumes, cut.continues && !closed];
            let assembler = |direction: usize| match (flow.state.syn[direction], cut.starts) {
                (None, Some(starts)) => {
                    StreamAssembler::starting_at(starts[direction], self.limits.clone())
                }
                (syn, _) => StreamAssembler::new(syn, self.limits.clone()),
            };
            let (mut a, mut b) = (assembler(0)?, assembler(1)?);
            let received = [1, 0].map(|other| received(&flow.inputs, other, edges, max_span));
            let told = acknowledgements(&flow.inputs);
            let mut ending = Ending::default();
            for input in &flow.inputs {
                ending.push(input.direction, &input.segment.header());
            }
            // Up to where the other side has got each stream by now.
            let mut got: [Option<u32>; 2] = [None; 2];
            for input in flow.inputs {
                if input.segment.ack() && !input.segment.rst() {
                    let (to, got) = (input.segment.acknowledgement, &mut got[1 - input.direction]);
                    if got.is_none_or(|n| (to.wrapping_sub(n) as i32) > 0) {
                        *got = Some(to);
                    }
                }
                let stream = if input.direction == 0 { &mut a } else { &mut b };
                let data_sequence = input.segment.data_sequence();
                let fin = input.segment.fin();
                let bytes = input.segment.payload.data();
                if !fin && stream.is_keep_alive(data_sequence, bytes, got[input.direction]) {
                    continue;
                }
                if !input.segment.payload.is_empty() {
                    observe(
                        flow.id,
                        input.direction,
                        data_sequence,
                        &input.segment.payload,
                    )?;
                }
                if invalid[input.direction] {
                    continue;
                }
                let len = input.segment.payload.len();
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
            for (stream, range) in [&mut a, &mut b].into_iter().zip(received) {
                if let Some((from, to)) = range {
                    stream.acknowledged(from, to);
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
            flow.outside_syn_span.sort_unstable();
            flow.outside_syn_span.dedup();
            flow.state.anomalies.sort();
            flow.state.anomalies.dedup();
            let streams = [first, second];
            let mut acknowledgements: Vec<_> =
                told.into_iter().map(|told| told.placed(&streams)).collect();
            acknowledgements.sort_unstable_by_key(|a| a.frame);
            acknowledgements.dedup_by_key(|a| a.frame);
            output.push(FlowResult {
                id: flow.id,
                generation: flow.generation,
                key: flow.key,
                syn: flow.state.syn,
                fin: flow.state.fin_observed(),
                closed,
                end: ending.end(),
                midstream: flow.state.midstream,
                first_ns: flow.state.first_ns,
                last_ns: flow.state.last_ns,
                packets,
                outside_syn_span: flow.outside_syn_span,
                streams,
                reconstruction_errors,
                anomalies: flow.state.anomalies,
                uncertain_payload: flow.uncertain_payload,
                acknowledgements: acknowledgements.into(),
            });
        }
        Ok(output)
    }
}

/// The parameters of the tracker's ownership rules.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OwnershipRules {
    /// After a silence longer than this, by packet time, a generation owns a segment only
    /// if it is still open, no later one had data or ended, and the segment goes on where it
    /// was.
    pub idle_ns: i128,
    /// The furthest a segment may sit outside its direction's window.
    pub max_stream_span: i64,
    pub window: SequenceWindow,
}

/// What a direction's sequence plausibility is measured from: a segment may
/// sit at most [`OwnershipRules::max_stream_span`] outside it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SequenceWindow {
    /// The direction's anchor: its SYN origin, or its first data sequence.
    /// [`TcpTracker`] keeps at most a span of bytes per direction, so a
    /// segment beyond it cannot be reconstructed with the generation anyway.
    Anchor,
    /// The extent the direction has covered, from its anchor to its furthest
    /// recorded stream end (the frontier). A connection may move any
    /// distance, and a retransmission of anything it carried stays plausible
    /// for it, so a later generation on the tuple never takes it alone. For a
    /// driver that keeps no payload: ownership is then not bounded by how much
    /// of a stream could be reconstructed.
    Frontier,
}

/// When a segment came.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Moment {
    pub time: Option<i128>,
    /// The generations were silent for long before it. The driver knows that by something else
    /// than a time.
    pub silent: bool,
}
impl Moment {
    pub fn at(time: Option<i128>) -> Self {
        Self {
            time,
            silent: false,
        }
    }
    /// Whether a generation is within the idle horizon.
    pub fn active(&self, state: &GenerationState, idle_ns: i128) -> bool {
        !self.silent && state.active_at(self.time, idle_ns)
    }
}

/// The tracker's ownership decision for one segment, naming generations by
/// their index in the tuple's history, oldest first.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Decision {
    Existing(usize),
    New { midstream: bool },
    Ambiguous(Vec<usize>),
    Unassigned(&'static str),
}

/// The decision [`TcpTracker`] makes for `segment`, travelling in `direction`
/// of its tuple, among the tuple's `generations` (oldest first, each read
/// through `state`). `ordinal` is the position the segment would take among
/// the segments recorded so far. A driver that keeps no payload calls this
/// over the states it records itself and gets the tracker's decisions.
pub fn decide<'a>(
    generations: usize,
    state: impl Fn(usize) -> &'a GenerationState,
    rules: OwnershipRules,
    ordinal: usize,
    when: Moment,
    segment: &TcpSegment,
    direction: usize,
) -> Result<Decision> {
    let policy = FlowOwnership {
        settled: settled(generations, &state),
        state,
        generations,
        rules,
        ordinal,
        when,
        segment,
    };
    let (owner, basis) = ownership::owner(&policy, &Control::of(segment, direction))?;
    Ok(match owner {
        // The most recent generation that already holds this SYN owns it, if it is a copy.
        ownership::Owner::Existing(found) if basis == Basis::RepeatedSyn => {
            let last = found.last().map(|c| c.generation).ok_or_else(|| {
                Error::new(
                    ErrorCode::Invariant,
                    0,
                    "tcp_owner",
                    "repeated SYN without owner",
                )
            })?;
            if policy.repeats_opening(last) {
                Decision::Existing(last)
            } else {
                Decision::Ambiguous(vec![last])
            }
        }
        ownership::Owner::Existing(found) if found.len() == 1 => {
            Decision::Existing(found[0].generation)
        }
        ownership::Owner::Existing(found) => {
            Decision::Ambiguous(found.iter().map(|c| c.generation).collect())
        }
        ownership::Owner::New { midstream } => Decision::New { midstream },
        ownership::Owner::Unassigned(reason) => Decision::Unassigned(reason),
    })
}

/// The tracker's ownership policy: after the idle horizon only the latest generation
/// goes on, and only where it was, a closed generation takes only its exact final ACK, and
/// a segment has at most one owner. Several possible owners make it ambiguous, unless its
/// numbers show which one it is.
struct FlowOwnership<'s, F> {
    /// A generation's state, by index in the tuple's history, oldest first.
    state: F,
    generations: usize,
    /// The first one that can go on after a silence.
    settled: usize,
    rules: OwnershipRules,
    ordinal: usize,
    when: Moment,
    segment: &'s TcpSegment,
}

/// A copy of a SYN that comes after data is at most so late. A recording that has each packet twice
/// can have it, and nobody can start anew so soon.
const LATE_COPY_NS: i128 = 1_000_000_000;

impl<'a, F: Fn(usize) -> &'a GenerationState> FlowOwnership<'_, F> {
    /// Whether an opening SYN with the number of this open generation is a copy of its own. After
    /// data it can also begin a new connection, of a device that always starts with one number.
    fn repeats_opening(&self, generation: usize) -> bool {
        let state = (self.state)(generation);
        let times = self.when.time.zip(state.first_ns);
        state.first_payload_at.is_none()
            || times.is_some_and(|(now, first)| now.saturating_sub(first) <= LATE_COPY_NS)
    }
    /// The one of several `candidates` that the numbers of the segment show to be the owner.
    ///
    /// Whoever opens a connection has given up the one before on the same ports. So the latest
    /// one gets what goes on at its very end, what fits it better than any other, and what fits
    /// none but lies near where it was. An earlier one can have sent the segment too if that fits
    /// it, and then nobody can tell. It gets nothing that a later one could have, but for one
    /// case: what looks like a later connection are the first packets of this one, which were
    /// captured again. A refused attempt has nothing more.
    fn preferred(&self, candidates: &[Candidate<()>], c: &Control) -> Option<usize> {
        let max_span = self.rules.max_stream_span;
        let state = |generation: usize| (self.state)(generation);
        let refused = |g: usize| state(g).closed_at.is_some() && state(g).opening();
        let last = (0..self.generations).rev().find(|&g| !refused(g))?;
        let of = |generation: usize| candidates.iter().position(|x| x.generation == generation);
        // The other side accepts or refuses an attempt with the number of its SYN.
        let answered = |x: &Candidate<()>| {
            let state = state(x.generation);
            (c.syn() || c.rst() && c.ack() && state.opening())
                && state.acknowledges_syn(c.peer(), c.acknowledgement) == Some(true)
        };
        let possible = |g: usize| !state(g).begins_after(c.direction, self.segment);
        let mut left = (0..candidates.len()).filter(|&at| possible(candidates[at].generation));
        if let (Some(at), None) = (left.next(), left.next()) {
            return (!candidates[at].closed).then_some(at);
        }
        let mut open = (0..candidates.len()).filter(|&at| !candidates[at].closed);
        if let Some(at) = open.find(|&at| answered(&candidates[at])) {
            // SYNs that carry data can both be acknowledged by one number.
            if !open.any(|at| answered(&candidates[at])) {
                return Some(at);
            }
        }
        let fit = |x: &Candidate<()>| state(x.generation).fit(c.direction, self.segment);
        let earlier = candidates.iter().filter(|x| x.generation < last);
        let others = earlier.clone().map(|x| fit(x).sides).max().unwrap_or(0);
        if let Some(at) = of(last).filter(|&at| !candidates[at].closed) {
            let latest = fit(&candidates[at]);
            let ack = c.ack().then_some(c.acknowledgement);
            let near = || state(last).goes_on(c.direction, c.data_sequence(), ack, max_span);
            // The end of a connection has to be told exactly.
            let ends = c.rst() || c.fin();
            if latest.sides > others
                || (latest.next && !latest.contradicted && latest.sides == others)
                || (others == 0 && !ends && near())
            {
                return Some(at);
            }
        }
        // Any other one that is not only an attempt can have sent the segment as well.
        let mut open = earlier.filter(|x| !x.closed && !state(x.generation).opening());
        let first = open.next_back().filter(|_| open.next().is_none())?;
        let fits = fit(first);
        let later = (first.generation + 1..=last).filter(|&g| !refused(g));
        let copied =
            |g: usize| !state(g).settled() && state(first.generation).begins_with(state(g));
        (fits.sides == 2 && fits.next && later.clone().all(copied)).then(|| of(first.generation))?
    }
}

impl<'a, F: Fn(usize) -> &'a GenerationState> OwnershipPolicy for FlowOwnership<'_, F> {
    type Placement = ();

    fn generations(&self) -> usize {
        self.generations
    }

    fn handshake(&self, generation: usize) -> Handshake {
        let f = (self.state)(generation);
        Handshake {
            syn: f.syn,
            midstream: f.midstream,
            open: f.closed_at.is_none() && self.when.active(f, self.rules.idle_ns),
            quiet: f.first_payload_at.is_none(),
            start: f.anchors,
        }
    }

    fn origin(&self) {}

    fn classify(&self, generation: usize, c: &Control, placements: &mut Vec<()>) -> Result<Class> {
        let (f, segment) = ((self.state)(generation), self.segment);
        let (direction, max_span, rules) = (c.direction, self.rules.max_stream_span, &self.rules);
        let ack = c.ack().then_some(c.acknowledgement);
        if !self.when.active(f, self.rules.idle_ns) {
            let goes_on = generation >= self.settled
                && !c.syn()
                && f.goes_on(direction, c.sequence, ack, max_span)
                && f.plausible(direction, segment, rules);
            if !goes_on {
                return Ok(Class::Expired);
            }
            placements.push(());
            return Ok(Class::Open);
        }
        if c.syn() && f.acknowledges_syn(c.peer(), c.acknowledgement) == Some(false) {
            return Ok(Class::Excluded);
        }
        if c.syn()
            && f.completes_handshake(
                direction,
                c.sequence,
                c.acknowledgement,
                self.ordinal,
                max_span,
            )
        {
            placements.push(());
            return Ok(Class::Open);
        }
        let reused = f.closed_at.is_some() && generation + 1 < self.generations;
        if !f.plausible(direction, segment, rules)
            || (reused && f.ended_before(direction, c.sequence, ack))
        {
            return Ok(Class::Excluded);
        }
        let sent_before = || f.sent_before(direction, segment.data_sequence());
        if c.syn() && f.syn[direction].map_or_else(sent_before, |isn| isn != c.sequence) {
            return Ok(Class::Excluded);
        }
        placements.push(());
        Ok(if f.closed_at.is_some() {
            Class::Closed {
                final_ack: f.is_final_ack(direction, segment),
            }
        } else {
            Class::Open
        })
    }

    fn resolve(&self, mut survey: Survey<()>, c: &Control) -> ownership::Owner<()> {
        use ownership::Owner as O;
        if survey.candidates.len() > 1 {
            if let Some(at) = self.preferred(&survey.candidates, c) {
                return O::Existing(vec![survey.candidates.swap_remove(at)]);
            }
        }
        let closed = survey.candidates.iter().filter(|x| x.closed).count();
        let open = survey.candidates.len() - closed;
        if let ([last], 0) = (&survey.final_ack[..], open) {
            if closed == 1 || last + 1 == self.generations {
                survey.candidates.retain(|x| x.generation == *last);
                return O::Existing(survey.candidates);
            }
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
        } else if survey.all_expired || c.syn() {
            O::New { midstream: true }
        } else {
            O::Unassigned("sequence_outside_known_generations")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_nobody_could_read_counts_like_a_gap() {
        let from = |ranges: &[(i64, i64)], end| MissingFrom {
            ranges: MissingRange::list(ranges.iter().copied()),
            end,
        };
        let gaps = Missing([from(&[(10, 20), (50, 60)], 100), from(&[], 40)]);
        // One range before the gaps, one that goes on where a gap ends, and one inside a gap.
        let missing = gaps
            .with_unread(0, &[(70, 75), (20, 25), (2, 5), (55, 58)])
            .with_unread(1, &[(0, 4)])
            .with_unread(2, &[(0, 9)]);
        let before = |at| missing.before(0, at);
        assert_eq!(
            [2, 5, 15, 30, 60, 75, 100].map(before),
            [0, 3, 8, 18, 28, 33, 33]
        );
        assert_eq!([2, 40].map(|at| missing.before(1, at)), [2, 4]);
    }
}
