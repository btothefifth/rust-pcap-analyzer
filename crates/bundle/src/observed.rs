//! Sweep original packet spans within a finalized TCP generation. At a
//! change in the witness set, compare the overlapping bytes and split at
//! every change of agreement, and where bytes that belong to no message start
//! or end. A duplicate is another witness, not a gap.
use super::*;
use pcap_evidence_core::{
    provenance::{EvidenceBytes, SourceSpan},
    tcp::{sequence_delta, FlowResult},
};
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct Input {
    pub direction: usize,
    pub seq: u32,
    pub bytes: EvidenceBytes,
}
pub(super) struct Range {
    pub direction: usize,
    pub offset: i64,
    pub length: usize,
    pub status: &'static str,
    pub witnesses: Vec<Digest>,
}
impl Range {
    pub(super) fn json(&self) -> J {
        J::object([
            ("direction", (self.direction as u32).into()),
            ("offset", J::int(self.offset)),
            ("length", J::int(self.length)),
            ("status", self.status.into()),
            ("witnesses", ids(&self.witnesses)),
        ])
    }
}
#[derive(Copy, Clone)]
struct Part<'a> {
    at: i64,
    packet: u64,
    start: usize,
    data: &'a [u8],
}
impl Part<'_> {
    fn position(&self, at: i64) -> usize {
        self.start + (at - self.at) as usize
    }
    fn byte(&self, at: i64) -> u8 {
        self.data[(at - self.at) as usize]
    }
}

pub(super) struct Layer {
    pub ranges: Vec<Range>,
    // Index packet starts to find every duplicate of a selected field.
    pub by_packet: BTreeMap<(u64, usize), usize>,
    pub frames: BTreeMap<Digest, u64>,
}
impl Layer {
    pub(super) fn new() -> Self {
        Self {
            ranges: vec![],
            by_packet: BTreeMap::new(),
            frames: BTreeMap::new(),
        }
    }

    fn add(&mut self, range: Range) -> Result<()> {
        if self.ranges.len() >= MAX_FLOW_RANGES {
            return Err(Error::limit("flow_ranges"));
        }
        self.ranges.push(range);
        Ok(())
    }

    /// `cuts` holds the offsets to split at besides those the packets give.
    pub(super) fn sweep(
        &mut self,
        book: &mut Book<'_>,
        flow: &FlowResult,
        input: &[Input],
        dir: usize,
        cuts: &BTreeSet<i64>,
    ) -> Result<()> {
        let Some(stream) = &flow.streams[dir] else {
            return Ok(());
        };
        let Some(origin) = stream.base_sequence else {
            return Ok(());
        };
        let mut parts = vec![];
        let mut edges = Vec::new();
        for item in input.iter().filter(|p| p.direction == dir) {
            let base = sequence_delta(item.seq, origin)?;
            for span in item.bytes.spans() {
                if parts.len() >= MAX_FLOW_RANGES {
                    return Err(Error::limit("flow_ranges"));
                }
                let at = base + span.start as i64;
                let data = &item.bytes.data()[span.start..span.end];
                edges.push((at, true, parts.len()));
                edges.push((at + data.len() as i64, false, parts.len()));
                parts.push(Part {
                    at,
                    packet: span.packet.frame,
                    start: span.packet_start,
                    data,
                });
            }
        }
        edges.sort_unstable();
        let mut active = BTreeSet::<usize>::new();
        // Bytes that the other side acknowledged can lie before all captured ones, and
        // without any.
        let starts = [
            edges.first().map(|edge| edge.0),
            stream.gaps.first().map(|gap| gap.start),
        ];
        let Some(mut prev) = starts.into_iter().flatten().min() else {
            return Ok(());
        };
        for (at, begin, index) in edges {
            if at > prev {
                if active.is_empty() {
                    self.add(Range {
                        direction: dir,
                        offset: prev,
                        length: (at - prev) as usize,
                        status: "missing",
                        witnesses: vec![],
                    })?;
                } else {
                    reference::witnesses(active.len())?;
                    let mut start = prev;
                    let matches = |n| {
                        active
                            .iter()
                            .all(|&i| parts[i].byte(n) == parts[*active.first().unwrap()].byte(n))
                    };
                    let mut agree = matches(start);
                    while start < at {
                        let stop = cuts.range(start + 1..at).next().copied().unwrap_or(at);
                        let change = if active.len() == 1 {
                            None
                        } else {
                            (start + 1..stop).find(|&pos| matches(pos) != agree)
                        };
                        let end = change.unwrap_or(stop);
                        let length = (end - start) as usize;
                        let mut witnesses = vec![];
                        for &i in &active {
                            let p = parts[i];
                            let offset = p.position(start);
                            let id = book.span(p.packet, offset, length)?;
                            self.by_packet.insert((p.packet, offset), self.ranges.len());
                            self.frames.insert(id, p.packet);
                            witnesses.push(id);
                        }
                        self.add(Range {
                            direction: dir,
                            offset: start,
                            length,
                            status: if agree { "observed" } else { "conflicting" },
                            witnesses,
                        })?;
                        start = end;
                        if start < at {
                            agree = matches(start);
                        }
                    }
                }
                prev = at;
            }
            if begin {
                active.insert(index);
            } else {
                active.remove(&index);
            }
        }
        for gap in &stream.gaps {
            if gap.end > prev {
                let from = gap.start.max(prev);
                self.add(Range {
                    direction: dir,
                    offset: from,
                    length: (gap.end - from) as usize,
                    status: "missing",
                    witnesses: vec![],
                })?;
                prev = gap.end;
            }
        }
        Ok(())
    }

    /// Ranges which hold any byte of a message, whatever their status.
    pub(super) fn touched(&self, bytes: &EvidenceBytes) -> BTreeSet<usize> {
        let mut result = BTreeSet::new();
        for span in bytes.spans() {
            let frame = span.packet.frame;
            let stop = span.packet_start + (span.end - span.start);
            let head = self
                .by_packet
                .range((frame, 0)..=(frame, span.packet_start))
                .next_back()
                .filter(|(&(_, at), &i)| span.packet_start - at < self.ranges[i].length);
            let rest = self
                .by_packet
                .range((frame, span.packet_start)..(frame, stop));
            result.extend(head.into_iter().chain(rest).map(|(_, &i)| i));
        }
        result
    }

    /// Where bytes of a message begin in the stream.
    pub(super) fn offset(&self, bytes: &EvidenceBytes) -> Option<i64> {
        let first = bytes.spans().first()?;
        let place = (first.packet.frame, first.packet_start);
        let (&(frame, start), &i) = self.by_packet.range(..=place).next_back()?;
        (frame == place.0).then(|| self.ranges[i].offset + (place.1 - start) as i64)
    }

    pub(super) fn field(&self, book: &mut Book<'_>, bytes: &EvidenceBytes) -> Result<Vec<Digest>> {
        let mut result = vec![];
        for SourceSpan {
            packet,
            packet_start,
            start,
            end,
        } in bytes.spans()
        {
            let mut at = *packet_start;
            let stop = at + (end - start);
            while at < stop {
                let (&(frame, offset), &i) = self
                    .by_packet
                    .range(..=(packet.frame, at))
                    .next_back()
                    .ok_or_else(|| bad("field_range"))?;
                let r = &self.ranges[i];
                if frame != packet.frame || at - offset >= r.length || r.status != "observed" {
                    return Err(bad("field_witness"));
                }
                let len = (r.length - (at - offset)).min(stop - at);
                for id in &r.witnesses {
                    let (original, base) = book.locations[id];
                    result.push(book.span(original, base + (at - offset), len)?);
                }
                at += len;
            }
        }
        Ok(result)
    }
}
