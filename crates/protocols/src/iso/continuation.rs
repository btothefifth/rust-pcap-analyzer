//! COTP TSDU assembly for the continuation parser: class-0 DT payloads
//! joined across stream units until end of TSDU. Unlike [`super::depth::CotpSession`]
//! it has one scope, rejects connection control inside a TSDU and decodes the
//! completed TSDU.
use crate::depth::{continuation::admit_retained, model::*};
use pcap_evidence_core::{provenance::EvidenceBytes, Error, Result};

/// The TSDU being assembled. A non-final DT can have no payload and still
/// leave a TSDU pending.
#[derive(Default)]
pub(crate) struct Tsdu {
    pending: Option<EvidenceBytes>,
}
impl Tsdu {
    /// One TPKT unit. `None` while the TSDU continues.
    pub(crate) fn unit(&mut self, raw: &EvidenceBytes, l: &Limits) -> Result<Option<Report>> {
        let c = super::depth::cotp(raw.data())?;
        if matches!(c.kind, 0xe0 | 0xd0 | 0x80 | 0xc0) && self.pending.is_some() {
            return Err(bad(
                "cotp_connection_boundary",
                5,
                "connection control interrupted an unfinished TSDU",
            ));
        }
        if c.kind != 0xf0 {
            return Ok(Some(super::depth::tpkt(raw, l)?));
        }
        let part = raw.slice(c.payload)?;
        let spans = self
            .pending
            .as_ref()
            .map_or(0, |pending| pending.spans().len());
        if spans.saturating_add(part.spans().len()) > l.spans {
            return Err(Error::limit("cotp_spans"));
        }
        admit_retained([self.retained()], part.len(), l, "cotp_retained_bytes")?;
        let mut pending = self.pending.take().unwrap_or_default();
        pending.append(&part, l.input_bytes)?;
        if !c.eot {
            self.pending = Some(pending);
            return Ok(None);
        }
        let data = pending;
        let report = if data.data().first() == Some(&0x32) {
            super::depth::s7(&data, l)?
        } else {
            super::depth::session_presentation(&data, l)?
        };
        Ok(Some(report))
    }
    pub(crate) fn retained(&self) -> usize {
        self.pending.as_ref().map_or(0, EvidenceBytes::len)
    }
    pub(crate) fn is_pending(&self) -> bool {
        self.pending.is_some()
    }
    /// Drop the TSDU and return its evidence.
    pub(crate) fn take(&mut self) -> Option<EvidenceBytes> {
        self.pending.take()
    }
}
