//! MMS and TPKT/COTP/S7 envelope framing.
use super::{s7_header, S7Defect, TpktDefect, TpktFramer};
use crate::framing::*;
use crate::{Framer, Framing};
use pcap_evidence_core::{Error, ErrorCode, Result};

/// The outer BER extent is reliable independently of the service choice.
pub struct MmsUnit {
    pub consumed: usize,
    pub interpretation: Result<Frame>,
}

fn mms_envelope(b: &[u8]) -> Result<crate::ber::Element> {
    admit(b)?;
    let t = crate::ber::envelope(b)?;
    if !(0xa0..=0xad).contains(&t.identifier) {
        return Err(bad("mms_pdu", "MMS envelope tag outside subset"));
    }
    Ok(t)
}

/// Selection checks the envelope and confirmed header. A service may still
/// be rejected independently of the following BER unit.
pub fn mms_prefix(b: &[u8]) -> Result<usize> {
    let t = mms_envelope(b)?;
    if matches!(t.tag, 0 | 1) {
        super::mms::confirmed_header(b, &t)?;
    }
    Ok(t.end)
}

pub fn mms_unit(b: &[u8]) -> Result<MmsUnit> {
    let t = mms_envelope(b)?;
    Ok(MmsUnit {
        consumed: t.end,
        interpretation: super::mms::project(Frame::new(t.end), b, &t, 0),
    })
}

pub fn mms(b: &[u8]) -> Result<Frame> {
    mms_unit(b)?.interpretation
}

/// Per-direction product framing state. A final ordinary DT following
/// non-final DTs is a continuation even when its payload resembles a PDU.
/// Only the continuation parser reassembles TSDUs. No payload is kept here.
#[derive(Default)]
pub struct SegmentState {
    pending: bool,
}

impl SegmentState {
    /// Inspect the next TPKT. Return its extent only if it ends a known
    /// segmented TSDU. Truncated input leaves the marker intact for retry.
    pub fn final_continuation(&mut self, bytes: &[u8]) -> Result<Option<usize>> {
        admit(bytes)?;
        let c = super::depth::cotp(bytes)?;
        match c.kind {
            0xf0 => {
                let last = self.pending && c.eot;
                self.pending = !c.eot;
                Ok(last.then_some(c.consumed))
            }
            // Expedited data is independent of an ordinary TSDU.
            0x10 => Ok(None),
            _ => {
                self.pending = false;
                Ok(None)
            }
        }
    }
}

/// The legacy TPKT entry point. Use [tpkt] to retain the upper protocol choice.
pub fn s7(b: &[u8]) -> Result<Frame> {
    match tpkt(b)? {
        TransportFrame::Cotp(f) | TransportFrame::Mms(f) => Ok(f),
    }
}

pub enum TransportFrame {
    /// The existing TPKT family, including COTP controls and S7 traffic.
    Cotp(Frame),
    /// One confirmed MMS candidate in a single fully encoded presentation PDV.
    Mms(Frame),
}

pub fn tpkt(b: &[u8]) -> Result<TransportFrame> {
    crate::framing::admit(b)?;
    need(b, 7, "tpkt_cotp")?;
    let n = match TpktFramer.frame(b) {
        Framing::Invalid(TpktDefect::Header) => {
            return Err(bad("tpkt", "version/reserved invalid"))
        }
        Framing::Invalid(TpktDefect::Short) => return Err(bad("s7_length", "short TPKT")),
        Framing::NeedMore { minimum_total: n } | Framing::Unit { length: n } => n,
    };
    if n < 7 {
        return Err(bad("s7_length", "short TPKT"));
    }
    need(b, n, "tpkt_length")?;
    let cp = usize::from(b[4]);
    let at = 5 + cp;
    if cp < 2 || at > n {
        return Err(bad("cotp", "invalid COTP length indicator"));
    }
    let kind = b[5] & 0xf0;
    match kind {
        0xe0 | 0xd0 | 0x80 | 0xc0 => {
            return Ok(TransportFrame::Cotp(
                super::control::parse(&b[..n], at, usize::MAX)?.frame(),
            ));
        }
        0xf0 | 0x10 => {
            if cp != 2 || b[5] != kind {
                return Err(bad("cotp", "class-zero DT requires two-byte header"));
            }
        }
        _ => {
            return Err(Error::new(
                ErrorCode::UnsupportedTransport,
                5,
                "cotp",
                "TPDU outside RFC 1006 class-zero subset",
            ));
        }
    }
    let eot = b[6] & 0x80 != 0;
    if kind == 0xf0 && eot && b[at..n].first() == Some(&0x32) {
        if n < 17 {
            return Err(bad("s7_length", "short TPKT"));
        }
        need(&b[..n], at + 10, "s7_header")?;
        // The envelope accepts the job, ack, ack-data and user-data ROSCTRs only.
        let h = match s7_header(&b[at..n]) {
            Err(S7Defect::ProtocolId) => return Err(bad("s7", "unknown S7 header")),
            Ok(h) if ![1, 2, 3, 7].contains(&h.rosctr) => {
                return Err(bad("s7", "unknown S7 header"))
            }
            Err(S7Defect::Short { .. }) => return Err(bad("s7_ack", "short ACK in complete TPKT")),
            Ok(h) => h,
        };
        if at + h.total() != n {
            return Err(bad("s7_lengths", "parameter/data lengths disagree"));
        }
        let d = Frame::new(n)
            .num("rosctr", h.rosctr, at + 1, at + 2)
            .num("pdu_reference", h.reference, at + 4, at + 6)
            .num(
                "parameter_length",
                h.parameter_length as u64,
                at + 6,
                at + 8,
            )
            .num("data_length", h.data_length as u64, at + 8, at + 10);
        return super::service::frame(d, &b[at..n], h, at).map(TransportFrame::Cotp);
    }
    let mut d = Frame::new(n).num("tpdu_type", u64::from(kind), 5, 6).num(
        "end_of_tsdu",
        u64::from(eot),
        6,
        7,
    );
    if !eot {
        d.issues.push("cotp_tsdu_continues");
    } else if kind == 0xf0 {
        return super::presentation::project(d, b, at);
    } else {
        d.issues.push("cotp_upper_payload_opaque");
    }
    Ok(TransportFrame::Cotp(d))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s7_framer_accepts_cotp_handshake_disconnect_and_non_s7_dt() {
        // COTP Connection Request (CR 0xe0) with TPDU-size + TSAP params.
        let cr = [
            0x03, 0x00, 0x00, 0x16, 0x11, 0xe0, 0x00, 0x00, 0x00, 0x01, 0x00, 0xc0, 0x01, 0x0a,
            0xc1, 0x02, 0x01, 0x00, 0xc2, 0x02, 0x01, 0x02,
        ];
        let framed = s7(&cr).expect("COTP CR");
        assert_eq!(framed.consumed, cr.len());
        assert!(framed
            .fields
            .iter()
            .any(|f| f.name == "tpdu_type" && f.value == "224".into()));

        // COTP Connection Confirm (CC 0xd0).
        let cc = [
            0x03, 0x00, 0x00, 0x0e, 0x09, 0xd0, 0x00, 0x01, 0x00, 0x02, 0x00, 0xc0, 0x01, 0x0a,
        ];
        assert_eq!(s7(&cc).expect("COTP CC").consumed, cc.len());

        // A CR whose parameters are followed by user data.
        let mut with_data = cr.to_vec();
        with_data.extend_from_slice(&[0xaa, 0xbb]);
        with_data[3] += 2;
        let framed = s7(&with_data).expect("COTP CR with user data");
        assert_eq!(framed.consumed, with_data.len());
        assert!(framed.issues.contains(&"cotp_connection_user_data_opaque"));

        // COTP DT carrying non-S7 upper payload (e.g. ISO Session + Presentation + MMS).
        let iso_dt = [
            0x03, 0x00, 0x00, 0x0b, 0x02, 0xf0, 0x80, 0x01, 0x00, 0x01, 0x00,
        ];
        let framed = s7(&iso_dt).expect("COTP DT non-S7");
        assert_eq!(framed.consumed, iso_dt.len());
        assert!(framed
            .fields
            .iter()
            .any(|f| f.name == "end_of_tsdu" && f.value == "1".into()));

        // Malformed COTP CR with truncated parameter must be rejected.
        let bad_cr = [
            0x03, 0x00, 0x00, 0x0d, 0x08, 0xe0, 0x00, 0x00, 0x00, 0x01, 0x00, 0xc0, 0x05,
        ];
        assert!(s7(&bad_cr).is_err());

        // Malformed S7 header inside COTP DT (0x32 with bad ROSCTR) must still be rejected.
        let bad_s7 = [
            0x03, 0x00, 0x00, 0x11, 0x02, 0xf0, 0x80, 0x32, 0x09, 0x00, 0x00, 0x00, 0x01, 0x00,
            0x00, 0x00, 0x00,
        ];
        assert!(s7(&bad_s7).is_err());
    }
}
