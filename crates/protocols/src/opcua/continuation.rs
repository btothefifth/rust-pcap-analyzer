//! OPC UA secure-channel continuation for SecurityPolicy None: MSG chunk
//! assembly per (channel, request) and one sequence per channel across MSG,
//! OPN and CLO.
use crate::depth::{continuation::admit_retained, model::*};
use pcap_evidence_core::{provenance::EvidenceBytes, Error, Result};
use std::collections::BTreeMap;

type Stream = (u64, u8);
type Channel = (Stream, u32);
const LOCAL: Stream = (0, 0);

struct Assembly {
    token: u32,
    pending: EvidenceBytes,
}
/// Open chunk assemblies and the last sequence number per channel.
#[derive(Default)]
pub(crate) struct Channels {
    assemblies: BTreeMap<(Channel, u32), Assembly>,
    last: BTreeMap<Channel, u32>,
}
impl Channels {
    /// One MSG chunk. `None` while the message continues.
    pub(crate) fn message(&mut self, raw: &EvidenceBytes, l: &Limits) -> Result<Option<Report>> {
        self.chunk(LOCAL, raw, l)
    }
    fn chunk(&mut self, stream: Stream, raw: &EvidenceBytes, l: &Limits) -> Result<Option<Report>> {
        let b = raw.data();
        need(b, 24, "ua_message")?;
        let key = ((stream, le32(b, 8)?), le32(b, 20)?);
        if !matches!(b[3], b'A' | b'C' | b'F') {
            return Err(bad("ua_chunk", 3, "unknown chunk flag"));
        }
        let token = le32(b, 12)?;
        self.advance(key.0, b, 16, l)?;
        if b[3] == b'A' {
            if self.assemblies.get(&key).is_some_and(|s| s.token != token) {
                return Err(bad("ua_token", 12, "token changed inside chunked message"));
            }
            self.assemblies.remove(&key);
            return Ok(Some(super::depth::decode(raw, true, l)?));
        }
        if !self.assemblies.contains_key(&key) && self.assemblies.len() >= l.active {
            return Err(Error::limit("ua_messages"));
        }
        let part = raw.slice(24..raw.len())?;
        self.check_retained(l, part.len(), "ua_retained_bytes")?;
        let assembly = self.assemblies.entry(key).or_insert_with(|| Assembly {
            token,
            pending: EvidenceBytes::default(),
        });
        if assembly.token != token {
            return Err(bad("ua_token", 12, "token changed inside chunked message"));
        }
        let pending = &mut assembly.pending;
        if pending.spans().len().saturating_add(part.spans().len()) > l.spans {
            return Err(Error::limit("ua_spans"));
        }
        pending.append(&part, l.input_bytes)?;
        if b[3] == b'C' {
            return Ok(None);
        }
        let body = self
            .assemblies
            .remove(&key)
            .ok_or_else(|| bad("ua_chunks", 0, "missing body"))?;
        Ok(Some(super::depth::service_in(
            &body.pending,
            l,
            Some(b"MSG"),
        )?))
    }
    /// One OPN or CLO chunk.
    pub(crate) fn control(&mut self, raw: &EvidenceBytes, l: &Limits) -> Result<Option<Report>> {
        self.control_in(LOCAL, raw, l)
    }
    fn control_in(
        &mut self,
        stream: Stream,
        raw: &EvidenceBytes,
        l: &Limits,
    ) -> Result<Option<Report>> {
        let b = raw.data();
        let (report, sequence_at) = super::depth::decode_chunk(raw, true, l)?;
        if let Some(at) = sequence_at {
            self.advance((stream, le32(b, 8)?), b, at, l)?;
        }
        // Channel chronology is shared; MSG body assembly remains
        // keyed separately by channel/request and is not changed here.
        Ok(Some(report))
    }
    /// Part 6 section 6.7.2.4 assigns one sequence to every MessageChunk,
    /// including OPN renewal and CLO; a new TokenId does not reset it.
    fn advance(&mut self, channel: Channel, bytes: &[u8], at: usize, l: &Limits) -> Result<()> {
        let sequence = le32(bytes, at)?;
        if self.last.len() >= l.active && !self.last.contains_key(&channel) {
            return Err(Error::limit("ua_channels"));
        }
        if self.last.get(&channel).is_some_and(|previous| {
            sequence != previous.wrapping_add(1)
                && !(*previous > u32::MAX - 1024 && sequence < 1024)
        }) {
            return Err(bad(
                "ua_sequence",
                at,
                "gap/reorder/reuse in secure-channel sequence",
            ));
        }
        self.last.insert(channel, sequence);
        Ok(())
    }
    fn check_retained(&self, l: &Limits, additional: usize, field: &'static str) -> Result<()> {
        admit_retained(
            self.assemblies.values().map(|a| a.pending.len()),
            additional,
            l,
            field,
        )
    }
    pub(crate) fn is_empty(&self) -> bool {
        self.assemblies.is_empty()
    }
    /// Drop every assembly and the channel sequences.
    pub(crate) fn clear(&mut self) {
        self.assemblies.clear();
        self.last.clear();
    }
    /// Drop every assembly and the channel sequences; return the assemblies' evidence.
    pub(crate) fn take_evidence(&mut self) -> Vec<EvidenceBytes> {
        self.last.clear();
        std::mem::take(&mut self.assemblies)
            .into_values()
            .map(|a| a.pending)
            .collect()
    }
}

/// UA TCP chunks delivered in capture order. The caller must explicitly
/// establish SecurityPolicy None. Each direction starts at stream offset zero.
/// A final service spans all contributing chunks, excluding their headers.
#[derive(Default)]
pub struct Session {
    channels: Channels,
    positions: BTreeMap<Stream, Option<i64>>,
}
impl Session {
    /// End all channel and request state for this session at a transport cut.
    pub fn forget(&mut self, session: u64) {
        for direction in 0..=1 {
            let stream = (session, direction);
            if self.positions.remove(&stream).is_some() {
                self.discard(stream);
            }
        }
    }

    fn discard(&mut self, stream: Stream) {
        self.channels
            .assemblies
            .retain(|((s, _), _), _| *s != stream);
        self.channels.last.retain(|(s, _), _| *s != stream);
    }

    /// Decoder for a single already-framed chunk. Out-of-order delivery
    /// cannot safely establish whether a final chunk started a service.
    pub fn observe_plaintext(
        &mut self,
        session: u64,
        direction: u8,
        offset: i64,
        raw: &EvidenceBytes,
        l: &Limits,
    ) -> Result<Report> {
        use crate::{Framer, Framing};
        let b = raw.data();
        let stream = (session, direction);
        if direction > 1
            || !matches!(super::ChunkFramer.frame(b), Framing::Unit {length} if length == b.len())
        {
            return Err(bad("ua_chunk", 0, "expected one complete UA TCP chunk"));
        }
        if self.positions.len() >= l.active && !self.positions.contains_key(&stream) {
            return Err(Error::limit("ua_streams"));
        }
        let next = self.positions.entry(stream).or_insert(Some(0));
        if *next != Some(offset) {
            if next.take().is_some() {
                self.discard(stream);
            }
            let mut r = Report::new("opcua_tcp", raw, l)?;
            r.note(Status::Incomplete, "ua_stream_discontinuity", 0, raw.len())?;
            return Ok(r);
        }
        *next = offset.checked_add(raw.len() as i64);
        let result = self.observe_ordered(stream, raw, l);
        if result.is_err() {
            self.positions.insert(stream, None);
            self.discard(stream);
        }
        result
    }

    fn observe_ordered(
        &mut self,
        stream: Stream,
        raw: &EvidenceBytes,
        l: &Limits,
    ) -> Result<Report> {
        let b = raw.data();
        match &b[..3] {
            b"MSG" => {
                need(b, 24, "ua_message")?;
                let channel = (stream, le32(b, 8)?);
                if b[3] == b'F'
                    && !self
                        .channels
                        .assemblies
                        .contains_key(&(channel, le32(b, 20)?))
                {
                    self.channels.advance(channel, b, 16, l)?;
                } else if let Some(r) = self.channels.chunk(stream, raw, l)? {
                    return Ok(r);
                }
            }
            b"OPN" | b"CLO" => {
                if let Some(r) = self.channels.control_in(stream, raw, l)? {
                    return Ok(r);
                }
            }
            _ => {}
        }
        super::depth::decode(raw, true, l)
    }
}
