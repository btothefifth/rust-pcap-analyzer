//! Sequence-space reconstruction of one TCP direction under an explicit
//! overlap policy.
use crate::provenance::{EvidenceBytes, PacketId};
use crate::{Error, ErrorCode, Limits, Result};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OverlapPolicy {
    RejectConflict,
    FirstObserved,
    LastObserved,
}
impl OverlapPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RejectConflict => "reject_conflict",
            Self::FirstObserved => "first_observed",
            Self::LastObserved => "last_observed",
        }
    }
}
#[derive(Clone, Debug)]
pub struct StreamChunk {
    pub offset: i64,
    pub bytes: EvidenceBytes,
}
#[derive(Clone, Debug)]
pub struct StreamGap {
    pub start: i64,
    pub end: i64,
    pub reason: &'static str,
}
#[derive(Clone, Debug)]
pub struct Conflict {
    pub start: i64,
    pub end: i64,
    pub packets: Vec<PacketId>,
}
#[derive(Clone, Debug)]
pub struct StreamResult {
    pub base_sequence: Option<u32>,
    /// Offset zero is a known start: the byte after the SYN, or where the caller says that
    /// the first message after the packets it left out begins.
    pub anchored: bool,
    pub chunks: Vec<StreamChunk>,
    pub gaps: Vec<StreamGap>,
    pub conflicts: Vec<Conflict>,
    pub duplicate_observed_bytes: usize,
}
struct Segment {
    start: i64,
    bytes: EvidenceBytes,
}
pub struct StreamAssembler {
    base: Option<u32>,
    anchored: bool,
    /// Bytes before the start belong to messages that the caller left out.
    trims: bool,
    segments: Vec<Segment>,
    min: i64,
    max: i64,
    fin: Option<i64>,
    /// From where to where the other side acknowledged the stream.
    acknowledged: Option<(i64, i64)>,
    /// The byte before `max`, as first captured.
    last: Option<u8>,
    retained: usize,
    limits: Limits,
}

/// Map a wrapping u32 sequence into a bounded signed interval around an anchor.
pub fn sequence_delta(sequence: u32, anchor: u32) -> Result<i64> {
    let delta = sequence.wrapping_sub(anchor);
    if delta == 0x8000_0000 {
        return Err(Error::new(
            ErrorCode::SequenceAmbiguous,
            0,
            "sequence",
            "exact half-space difference has no unique ordering",
        ));
    }
    Ok(i64::from(delta as i32))
}
impl StreamAssembler {
    /// Refuses limits that fail `Limits::validate`; they are checked here
    /// once, not on every segment.
    pub fn new(syn: Option<u32>, limits: Limits) -> Result<Self> {
        limits.validate()?;
        Ok(Self {
            base: syn.map(|n| n.wrapping_add(1)),
            anchored: syn.is_some(),
            trims: false,
            segments: Vec::new(),
            min: 0,
            max: 0,
            fin: None,
            acknowledged: None,
            last: None,
            retained: 0,
            limits,
        })
    }
    /// The stream from a sequence number on, where the caller knows that a message begins.
    /// What comes before it is not part of the result.
    pub fn starting_at(sequence: u32, limits: Limits) -> Result<Self> {
        Ok(Self {
            anchored: true,
            trims: true,
            base: Some(sequence),
            ..Self::new(None, limits)?
        })
    }
    /// Whether a segment only asks if the other side is still there. It then repeats the last
    /// byte that the other side has `got`, and may have anything in its place. Nobody reads that.
    /// Before the first byte of the stream, the number of the SYN takes its place.
    pub fn is_keep_alive(&self, sequence: u32, bytes: &[u8], got: Option<u32>) -> bool {
        let &[byte] = bytes else {
            return false;
        };
        let end = sequence.wrapping_add(1);
        let at = |base| sequence_delta(end, base);
        if self.anchored && !self.trims && self.base == Some(end) {
            return true;
        }
        got == Some(end)
            && self.last.is_some_and(|last| last != byte)
            && self.base.is_some_and(|base| at(base) == Ok(self.max))
    }
    pub fn push(&mut self, mut sequence: u32, mut bytes: EvidenceBytes) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        if !bytes.validate() {
            return Err(Error::new(
                ErrorCode::Invariant,
                0,
                "provenance",
                "invalid source-span layout",
            ));
        }
        if let Some(start) = self.base.filter(|_| self.trims) {
            let before = usize::try_from(-sequence_delta(sequence, start)?).unwrap_or(0);
            if before >= bytes.len() {
                return Ok(());
            }
            if before > 0 {
                bytes = bytes.slice(before..bytes.len())?;
                sequence = start;
            }
        }
        let retained = self
            .retained
            .checked_add(bytes.len())
            .ok_or_else(|| Error::limit("stream_retained_payload"))?;
        if retained > self.limits.max_retained_payload {
            return Err(Error::limit("stream_retained_payload"));
        }
        if self.segments.len() >= self.limits.max_segments_per_flow {
            return Err(Error::limit("stream_segments"));
        }
        let base = self.base.unwrap_or(sequence);
        let start = sequence_delta(sequence, base)?;
        let end = start
            .checked_add(bytes.len() as i64)
            .ok_or_else(|| Error::limit("stream_span"))?;
        let min = self.min.min(start);
        let max = self.max.max(end);
        if max - min > self.limits.max_stream_span as i64 {
            return Err(Error::limit("stream_span"));
        }
        if self.anchored && start < 0 {
            return Err(Error::new(
                ErrorCode::SequenceAmbiguous,
                0,
                "sequence",
                "payload precedes observed SYN",
            ));
        }
        self.base.get_or_insert(sequence);
        self.retained = retained;
        self.min = min;
        if max > self.max || self.last.is_none() && end == max {
            self.last = bytes.data().last().copied();
        }
        self.max = max;
        self.segments.push(Segment { start, bytes });
        Ok(())
    }
    pub fn end_at(&mut self, sequence_after_payload: u32) -> Result<()> {
        // Even a FIN observed before any payload is evidence of an end position.
        // A subsequent earlier segment can have a negative unanchored offset.
        let base = self.base.unwrap_or(sequence_after_payload);
        let end = sequence_delta(sequence_after_payload, base)?;
        if end < self.min || end - self.min > self.limits.max_stream_span as i64 {
            return Err(Error::limit("fin_sequence"));
        }
        if self.fin.is_some_and(|old| old != end) {
            return Err(Error::new(
                ErrorCode::SequenceAmbiguous,
                0,
                "fin_sequence",
                "conflicting FIN positions",
            ));
        }
        self.base.get_or_insert(sequence_after_payload);
        self.fin = Some(end);
        Ok(())
    }
    /// The other side acknowledged this stream from one sequence number to another while
    /// the flow was captured. So a byte between them that no segment holds is missing. A
    /// position that cannot belong to this stream says nothing.
    pub fn acknowledged(&mut self, from: u32, to: u32) {
        let base = self.base.unwrap_or(from);
        let (Ok(from), Ok(to)) = (sequence_delta(from, base), sequence_delta(to, base)) else {
            return;
        };
        let from = if self.anchored { 0 } else { from };
        let span = self.max.max(to) - self.min.min(from);
        let nothing = self.base.is_none() && to - from <= 1;
        if from > to || nothing || span > self.limits.max_stream_span as i64 {
            return;
        }
        self.base = Some(base);
        self.acknowledged = Some((from, to));
    }
    /// From where to where the stream is known to reach. Without a FIN, one
    /// acknowledged number after the last byte counts as a FIN that was not captured.
    fn extent(&self) -> (i64, i64) {
        let held = (!self.segments.is_empty()).then_some((self.min, self.max));
        let (from, to) = self.acknowledged.or(held).unwrap_or_default();
        let (first, last) = held.unwrap_or((from, from));
        let start = match self.anchored {
            true => 0,
            // Bytes from before the first number may have been sent before the capture.
            false if from == to => first,
            false => first.min(from),
        };
        let end = match self.fin {
            Some(fin) => fin,
            None if to > last + 1 => to,
            None => last,
        };
        (start, end)
    }
    pub fn finish(self, policy: OverlapPolicy) -> Result<StreamResult> {
        let (start, end) = self.extent();
        let mut result = StreamResult {
            base_sequence: self.base,
            anchored: self.anchored,
            chunks: Vec::new(),
            gaps: Vec::new(),
            conflicts: Vec::new(),
            duplicate_observed_bytes: 0,
        };
        if self.segments.is_empty() {
            let known = self.anchored || self.acknowledged.is_some();
            if known && end > start {
                result.gaps.push(StreamGap {
                    start,
                    end,
                    reason: "missing_capture_bytes",
                });
            }
            return Ok(result);
        }
        if self.fin.is_some_and(|fin| self.max > fin) {
            return Err(Error::new(
                ErrorCode::SequenceAmbiguous,
                0,
                "fin_sequence",
                "observed payload extends beyond FIN",
            ));
        }
        // Sweep segment boundary events. Comparisons cover only captured overlaps,
        // so total byte comparison work is bounded by retained segment bytes.
        let mut events: BTreeMap<i64, (Vec<usize>, Vec<usize>)> = BTreeMap::new();
        for (i, segment) in self.segments.iter().enumerate() {
            events.entry(segment.start).or_default().0.push(i);
            events
                .entry(segment.start + segment.bytes.len() as i64)
                .or_default()
                .1
                .push(i);
        }
        events.entry(start).or_default();
        events.entry(end).or_default();
        let boundaries: Vec<_> = events.keys().copied().collect();
        let mut active = BTreeSet::new();
        for pair in boundaries.windows(2) {
            let a = pair[0];
            let b = pair[1];
            let (starts, ends) = &events[&a];
            for index in ends {
                active.remove(index);
            }
            for index in starts {
                active.insert(*index);
            }
            if active.is_empty() {
                result.gaps.push(StreamGap {
                    start: a,
                    end: b,
                    reason: "missing_capture_bytes",
                });
                continue;
            }
            let chosen = if policy == OverlapPolicy::LastObserved {
                *active
                    .iter()
                    .next_back()
                    .ok_or_else(|| Error::limit("sweep"))?
            } else {
                *active.iter().next().ok_or_else(|| Error::limit("sweep"))?
            };
            let segment = &self.segments[chosen];
            let start = (a - segment.start) as usize;
            let end = (b - segment.start) as usize;
            let selected = &segment.bytes.data()[start..end];
            let mut conflict = false;
            let mut packets = Vec::new();
            for i in &active {
                let other = &self.segments[*i];
                let x = (a - other.start) as usize;
                let y = (b - other.start) as usize;
                let raw = &other.bytes.data()[x..y];
                if raw != selected {
                    conflict = true;
                }
                if *i != chosen && raw == selected {
                    result.duplicate_observed_bytes += raw.len();
                }
                let spans = other.bytes.spans();
                let first = spans.partition_point(|span| span.end <= x);
                packets.extend(
                    spans[first..]
                        .iter()
                        .take_while(|span| span.start < y)
                        .map(|span| span.packet),
                );
            }
            if conflict {
                packets.sort();
                packets.dedup();
                result.conflicts.push(Conflict {
                    start: a,
                    end: b,
                    packets,
                });
                if policy == OverlapPolicy::RejectConflict {
                    result.gaps.push(StreamGap {
                        start: a,
                        end: b,
                        reason: "conflicting_capture_bytes",
                    });
                    continue;
                }
            }
            let bytes = segment.bytes.slice(start..end)?;
            if let Some(previous) = result.chunks.last_mut() {
                if previous.offset + previous.bytes.len() as i64 == a {
                    previous.bytes.append(&bytes, self.limits.max_stream_span)?;
                    continue;
                }
            }
            result.chunks.push(StreamChunk { offset: a, bytes });
        }
        Ok(result)
    }
}
