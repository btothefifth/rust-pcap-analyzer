use crate::{json::Json, sha256, Error, ErrorCode, Result};
use std::ops::Range;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct PacketId {
    pub capture: [u8; 32],
    pub frame: u64,
    pub record_offset: u64,
}

/// Maps a half-open reconstructed range to bytes in a captured packet.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceSpan {
    pub start: usize,
    pub end: usize,
    pub packet: PacketId,
    pub packet_start: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceBytes {
    data: Vec<u8>,
    spans: Vec<SourceSpan>,
    // All fields are private; no API exposes mutable data/spans. Constructors
    // establish this invariant and append/slice preserve it. Caching it avoids
    // rescanning the entire growing prefix on every append (quadratic work).
    layout_valid: bool,
}
impl Default for EvidenceBytes {
    fn default() -> Self {
        Self {
            data: Vec::new(),
            spans: Vec::new(),
            layout_valid: true,
        }
    }
}
impl EvidenceBytes {
    /// Compatibility constructor. Invalid source-offset arithmetic remains
    /// explicitly invalid, rather than wrapping or being laundered by slicing.
    /// This cannot verify the real packet length: that requires source bytes.
    pub fn from_packet(data: &[u8], packet: PacketId, packet_start: usize) -> Self {
        let spans = if data.is_empty() {
            Vec::new()
        } else {
            vec![SourceSpan {
                start: 0,
                end: data.len(),
                packet,
                packet_start,
            }]
        };
        Self {
            data: data.to_vec(),
            spans,
            layout_valid: data.is_empty() || packet_start.checked_add(data.len()).is_some(),
        }
    }
    pub fn data(&self) -> &[u8] {
        &self.data
    }
    pub fn spans(&self) -> &[SourceSpan] {
        &self.spans
    }
    pub fn len(&self) -> usize {
        self.data.len()
    }
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn slice(&self, range: Range<usize>) -> Result<Self> {
        self.slice_from(range, &mut 0)
    }

    /// Use the supplied span index when it covers the requested start;
    /// otherwise locate that start by binary search.
    pub fn slice_from(&self, range: Range<usize>, cursor: &mut usize) -> Result<Self> {
        if !self
            .spans
            .get(*cursor)
            .is_some_and(|s| s.start <= range.start && range.start < s.end)
        {
            *cursor = self.spans.partition_point(|s| s.end <= range.start);
        }
        self.slice_sequential(range, cursor)
    }

    /// Read consecutive slices with an index initially set to zero. A stale
    /// index is an error, so a sequential consumer never searches past input.
    pub fn slice_sequential(&self, range: Range<usize>, cursor: &mut usize) -> Result<Self> {
        if !self.layout_valid {
            return Err(invalid("invalid source-span layout"));
        }
        if range.start > range.end || range.end > self.data.len() {
            return Err(Error::new(
                ErrorCode::Invariant,
                0,
                "evidence_slice",
                "slice outside retained evidence",
            ));
        }
        let first = *cursor;
        if first > self.spans.len()
            || (!range.is_empty()
                && !self
                    .spans
                    .get(first)
                    .is_some_and(|span| span.start <= range.start && range.start < span.end))
        {
            return Err(invalid("span cursor does not cover requested range"));
        }
        // Packet-local slices need one slot. Avoid both geometric growth
        // for that case and a second walk to size multi-packet slices.
        let local = !range.is_empty() && self.spans[first].end >= range.end;
        let mut spans = Vec::with_capacity(usize::from(local));
        for s in self.spans[first..]
            .iter()
            .take_while(|s| s.start < range.end)
        {
            if s.end <= range.end {
                *cursor += 1;
            }
            let a = s.start.max(range.start);
            let b = s.end.min(range.end);
            if a < b {
                spans.push(SourceSpan {
                    start: a - range.start,
                    end: b - range.start,
                    packet: s.packet,
                    packet_start: s
                        .packet_start
                        .checked_add(a - s.start)
                        .ok_or_else(|| invalid("source offset overflow"))?,
                });
            }
        }
        Ok(Self {
            data: self.data[range].to_vec(),
            spans,
            layout_valid: true,
        })
    }

    /// Adjacent slices of one physical packet share a single retained span.
    pub fn appended_span_count(&self, other: &Self) -> usize {
        let merged = self
            .spans
            .last()
            .zip(other.spans.first())
            .is_some_and(|(a, b)| Self::contiguous_source(a, b));
        self.spans
            .len()
            .saturating_add(other.spans.len())
            .saturating_sub(usize::from(merged))
    }
    fn contiguous_source(a: &SourceSpan, b: &SourceSpan) -> bool {
        a.packet == b.packet && a.packet_start.checked_add(a.end - a.start) == Some(b.packet_start)
    }
    pub fn append(&mut self, other: &Self, limit: usize) -> Result<()> {
        if !self.layout_valid || !other.layout_valid {
            return Err(invalid("invalid source-span layout"));
        }
        let base = self.data.len();
        let end = base
            .checked_add(other.data.len())
            .ok_or_else(|| Error::limit("evidence_bytes"))?;
        if end > limit {
            return Err(Error::limit("evidence_bytes"));
        }
        // Reserve before changing semantic state. A failed reserve can change
        // capacity but never the evidence bytes or span interpretation.
        self.data
            .try_reserve(other.data.len())
            .map_err(|_| Error::limit("evidence_bytes_allocation"))?;
        self.spans
            .try_reserve(other.spans.len())
            .map_err(|_| Error::limit("evidence_spans_allocation"))?;
        self.data.extend_from_slice(&other.data);
        for s in &other.spans {
            let next = SourceSpan {
                start: base + s.start,
                end: base + s.end,
                packet: s.packet,
                packet_start: s.packet_start,
            };
            if let Some(last) = self.spans.last_mut() {
                if last.end == next.start && Self::contiguous_source(last, &next) {
                    last.end = next.end;
                    continue;
                }
            }
            self.spans.push(next);
        }
        Ok(())
    }
    /// Capture identity shared by every contributing byte, if established.
    pub fn capture_scope(&self) -> Option<[u8; 32]> {
        let capture = self.spans.first()?.packet.capture;
        (self.validate() && self.spans.iter().all(|s| s.packet.capture == capture))
            .then_some(capture)
    }

    pub fn packets(&self) -> Vec<PacketId> {
        let mut ids: Vec<_> = self.spans.iter().map(|s| s.packet).collect();
        ids.sort();
        ids.dedup();
        ids
    }
    /// Full independent layout scan, retained for audit/fuzz assertions. This
    /// checks arithmetic and continuity, not packet identity authenticity.
    pub fn validate(&self) -> bool {
        if !self.layout_valid {
            return false;
        }
        let mut cursor = 0;
        for span in &self.spans {
            if span.start != cursor
                || span.end <= span.start
                || span.end > self.data.len()
                || span
                    .packet_start
                    .checked_add(span.end - span.start)
                    .is_none()
            {
                return false;
            }
            cursor = span.end;
        }
        cursor == self.data.len()
    }
}
fn invalid(detail: &str) -> Error {
    Error::new(ErrorCode::Invariant, 0, "provenance", detail)
}
/// Source evidence carried by an event: the selected bytes' spans, every
/// contributing packet, and the hash and length of the reconstructed bytes.
#[derive(Clone, Debug, Default)]
pub struct Evidence {
    /// Exact selected source-byte mapping; not alternative retransmission truth.
    pub spans: Vec<SourceSpan>,
    /// Includes contributors with no selected payload (e.g. an ACK or duplicate).
    pub packets: Vec<PacketId>,
    pub reconstructed_sha256: Option<[u8; 32]>,
    pub byte_length: usize,
}
impl Evidence {
    pub fn bytes(bytes: &EvidenceBytes) -> Self {
        Self {
            spans: bytes.spans().to_vec(),
            packets: bytes.packets(),
            reconstructed_sha256: Some(sha256::digest(bytes.data())),
            byte_length: bytes.len(),
        }
    }
    pub fn packets(mut packets: Vec<PacketId>) -> Self {
        packets.sort();
        packets.dedup();
        Self {
            packets,
            ..Self::default()
        }
    }
    /// The evidence object of the v2 outputs: the byte length, the digest of
    /// the reconstructed bytes, every contributing packet ([`packet_ref`]) and
    /// the byte mapping ([`span`]).
    pub fn json(&self) -> Json {
        Json::object([
            ("byte_length", Json::int(self.byte_length)),
            (
                "reconstructed_sha256",
                self.reconstructed_sha256
                    .map_or(Json::Null, |h| sha256::hex(&h).into()),
            ),
            ("packets", Json::array(self.packets.iter().map(packet_ref))),
            ("spans", Json::array(self.spans.iter().map(span_json))),
        ])
    }
    /// Direct zero-DOM serialization, byte-identical to [`Evidence::json`].
    pub fn write_json(&self, out: &mut crate::json::JsonBuf<'_>) -> Result<()> {
        out.raw("{\"byte_length\":")?;
        out.quoted_usize(self.byte_length)?;
        out.raw(",\"reconstructed_sha256\":")?;
        match &self.reconstructed_sha256 {
            Some(h) => out.digest(h)?,
            None => out.null()?,
        }
        out.raw(",\"packets\":[")?;
        for (i, p) in self.packets.iter().enumerate() {
            if i != 0 {
                out.raw(",")?;
            }
            out.raw("{\"frame\":")?;
            out.quoted_u64(p.frame)?;
            out.raw(",\"record_offset\":")?;
            out.quoted_u64(p.record_offset)?;
            out.raw("}")?;
        }
        out.raw("],\"spans\":[")?;
        for (i, s) in self.spans.iter().enumerate() {
            if i != 0 {
                out.raw(",")?;
            }
            out.raw("{\"frame\":")?;
            out.quoted_u64(s.packet.frame)?;
            out.raw(",\"record_offset\":")?;
            out.quoted_u64(s.packet.record_offset)?;
            out.raw(",\"packet_start\":")?;
            out.quoted_usize(s.packet_start)?;
            out.raw(",\"start\":")?;
            out.quoted_usize(s.start)?;
            out.raw(",\"end\":")?;
            out.quoted_usize(s.end)?;
            out.raw("}")?;
        }
        out.raw("]}")
    }
}
/// The one packet reference of the v2 outputs: `{"frame", "record_offset"}`,
/// both decimal strings. The document names the capture it is bound to.
pub fn packet_ref(p: &PacketId) -> Json {
    // PacketId.capture is a provisional namespace internally, never a source hash.
    Json::object([
        ("frame", Json::int(p.frame)),
        ("record_offset", Json::int(p.record_offset)),
    ])
}
/// The one span of the v2 outputs: reconstructed bytes `start..end` came from
/// the captured packet's bytes starting at `packet_start`. All five members
/// are decimal strings.
pub fn span(packet: &PacketId, packet_start: usize, start: usize, end: usize) -> Json {
    Json::object([
        ("frame", Json::int(packet.frame)),
        ("record_offset", Json::int(packet.record_offset)),
        ("packet_start", Json::int(packet_start)),
        ("start", Json::int(start)),
        ("end", Json::int(end)),
    ])
}
/// [`span`] for a source span.
pub fn span_json(s: &SourceSpan) -> Json {
    span(&s.packet, s.packet_start, s.start, s.end)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(frame: u64) -> PacketId {
        PacketId {
            capture: [7; 32],
            frame,
            record_offset: frame * 100,
        }
    }

    #[test]
    fn sequential_slices_reserve_one_span_only_when_it_covers_the_slice() {
        let mut bytes = EvidenceBytes::from_packet(b"abc", id(1), 10);
        bytes
            .append(&EvidenceBytes::from_packet(b"de", id(2), 4), 5)
            .unwrap();
        let mut cursor = 0;
        let one = bytes.slice_sequential(0..2, &mut cursor).unwrap();
        assert_eq!(one.spans.capacity(), 1);
        assert_eq!(one, EvidenceBytes::from_packet(b"ab", id(1), 10));
        let both = bytes.slice_sequential(2..4, &mut cursor).unwrap();
        assert_eq!(both.data(), b"cd");
        assert_eq!(both.spans.len(), 2);
        assert_eq!(both.spans[0].packet_start, 12);
        assert_eq!(both.spans[1].packet_start, 4);
        assert_eq!(cursor, 1);
        let tail = bytes.slice_sequential(4..5, &mut cursor).unwrap();
        assert_eq!(tail, EvidenceBytes::from_packet(b"e", id(2), 5));
        assert_eq!(cursor, 2);
        let empty = bytes.slice_sequential(5..5, &mut cursor).unwrap();
        assert_eq!(empty.spans.capacity(), 0);
    }

    #[test]
    fn evidence_projection_carries_spans_packets_hash_and_length() {
        let mut bytes = EvidenceBytes::from_packet(b"abc", id(2), 10);
        bytes
            .append(&EvidenceBytes::from_packet(b"de", id(1), 4), 16)
            .unwrap();
        let evidence = Evidence::bytes(&bytes);
        assert_eq!(evidence.byte_length, 5);
        assert_eq!(evidence.packets, vec![id(1), id(2)]);
        assert_eq!(
            evidence.reconstructed_sha256,
            Some(sha256::digest(b"abcde"))
        );
        assert_eq!(
            evidence.json().encode(),
            format!(
                concat!(
                    r#"{{"byte_length":"5","reconstructed_sha256":"{}","#,
                    r#""packets":[{{"frame":"1","record_offset":"100"}},"#,
                    r#"{{"frame":"2","record_offset":"200"}}],"#,
                    r#""spans":[{{"frame":"2","record_offset":"200","packet_start":"10","start":"0","end":"3"}},"#,
                    r#"{{"frame":"1","record_offset":"100","packet_start":"4","start":"3","end":"5"}}]}}"#
                ),
                sha256::hex(&sha256::digest(b"abcde"))
            )
        );
    }

    #[test]
    fn packet_only_evidence_is_sorted_deduplicated_and_has_no_bytes() {
        let evidence = Evidence::packets(vec![id(3), id(1), id(3)]);
        assert_eq!(evidence.packets, vec![id(1), id(3)]);
        assert_eq!(
            evidence.json().encode(),
            concat!(
                r#"{"byte_length":"0","reconstructed_sha256":null,"#,
                r#""packets":[{"frame":"1","record_offset":"100"},{"frame":"3","record_offset":"300"}],"#,
                r#""spans":[]}"#
            )
        );
    }
}
