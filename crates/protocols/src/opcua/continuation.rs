//! OPC UA secure-channel continuation for SecurityPolicy None: MSG chunk
//! assembly per (channel, request) and one sequence per channel across MSG,
//! OPN and CLO.
use crate::depth::{continuation::admit_retained, model::*};
use pcap_evidence_core::{json::Json, provenance::EvidenceBytes, Error, Result};
use std::collections::BTreeMap;

struct Assembly {
    token: u32,
    pending: EvidenceBytes,
}
/// Open chunk assemblies and the last sequence number per channel.
#[derive(Default)]
pub(crate) struct Channels {
    assemblies: BTreeMap<(u32, u32), Assembly>,
    last: BTreeMap<u32, u32>,
}
impl Channels {
    /// One MSG chunk. `None` while the message continues.
    pub(crate) fn message(&mut self, raw: &EvidenceBytes, l: &Limits) -> Result<Option<Report>> {
        let b = raw.data();
        need(b, 24, "ua_message")?;
        let key = (le32(b, 8)?, le32(b, 20)?);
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
        Ok(Some(super::depth::service(&body.pending, l)?))
    }
    /// One OPN or CLO chunk.
    pub(crate) fn control(&mut self, raw: &EvidenceBytes, l: &Limits) -> Result<Option<Report>> {
        let b = raw.data();
        // OPN has three variable-length asymmetric header fields. Use
        // the same bounded Binary reader as the stateless decoder and
        // never interpret a non-None policy's payload as a sequence.
        need(b, 12, "ua_channel")?;
        let sequence_at = if b.starts_with(b"OPN") {
            let mut header = super::depth::Binary::new(&b[12..], l)?;
            let policy = header.string(true)?;
            header.string(false)?; // SenderCertificate
            header.string(false)?; // ReceiverCertificateThumbprint
            if policy != Json::String("http://opcfoundation.org/UA/SecurityPolicy#None".into()) {
                return Ok(Some(super::depth::decode(raw, true, l)?));
            }
            12 + header.at
        } else {
            16 // CLO uses the symmetric TokenId header, like MSG.
        };
        let report = super::depth::decode(raw, true, l)?;
        self.advance(le32(b, 8)?, b, sequence_at, l)?;
        // Channel chronology is shared; MSG body assembly remains
        // keyed separately by channel/request and is not changed here.
        Ok(Some(report))
    }
    /// Part 6 section 6.7.2.4 assigns one sequence to every MessageChunk,
    /// including OPN renewal and CLO; a new TokenId does not reset it.
    fn advance(&mut self, channel: u32, bytes: &[u8], at: usize, l: &Limits) -> Result<()> {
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
