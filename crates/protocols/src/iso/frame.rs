//! MMS and TPKT/COTP/S7 envelope framing.
use super::{s7_header, S7Defect, TpktDefect, TpktFramer};
use crate::framing::*;
use crate::{Framer, Framing};
use pcap_evidence_core::{Error, ErrorCode, Result};
pub fn mms(b: &[u8]) -> Result<Frame> {
    crate::framing::admit(b)?;
    let t = crate::ber::envelope(b)?;
    if !(0xa0..=0xad).contains(&t.identifier) {
        return Err(bad("mms_pdu", "MMS envelope tag outside subset"));
    }
    let mut d = Frame::new(t.end).num("pdu_tag", t.identifier, 0, 1);
    if let Some(c) = t.children.first().filter(|c| c.identifier == 2) {
        d = d.num(
            "invoke_id",
            crate::ber::envelope_uint(b, c)?,
            c.content.start,
            c.end,
        );
    }
    d.issues
        .push("mms_service_and_iso_presentation_layers_not_decoded");
    Ok(d)
}
pub fn s7(b: &[u8]) -> Result<Frame> {
    crate::framing::admit(b)?;
    need(b, 7, "tpkt_cotp")?;
    let n = match TpktFramer.frame(b) {
        Framing::Invalid(TpktDefect::Header) => {
            return Err(bad("tpkt", "version/reserved invalid"))
        }
        Framing::Invalid(TpktDefect::Short) => return Err(bad("s7_length", "short TPKT")),
        Framing::NeedMore { minimum_total: n } | Framing::Unit { length: n } => n,
    };
    // The smallest TPKT that holds a two-octet COTP DT and an S7 header.
    if n < 17 {
        return Err(bad("s7_length", "short TPKT"));
    }
    need(b, n, "tpkt_length")?;
    let cp = usize::from(b[4]);
    if cp < 2 {
        return Err(bad("cotp", "short COTP"));
    }
    let at = 5 + cp;
    need(&b[..n], at + 10, "s7_header")?;
    if b[5] != 0xf0 || b[6] != 0x80 {
        return Err(Error::new(
            ErrorCode::UnsupportedTransport,
            5,
            "cotp",
            "only complete COTP data TPDU supported",
        ));
    }
    // The envelope accepts the job, ack, ack-data and user-data ROSCTRs only.
    let h = match s7_header(&b[at..n]) {
        Err(S7Defect::ProtocolId) => return Err(bad("s7", "unknown S7 header")),
        Ok(h) if ![1, 2, 3, 7].contains(&h.rosctr) => return Err(bad("s7", "unknown S7 header")),
        Err(S7Defect::Short { need }) => return Err(short("s7_ack", at + need)),
        Ok(h) => h,
    };
    if at + h.total() != n {
        return Err(bad("s7_lengths", "parameter/data lengths disagree"));
    }
    let mut d = Frame::new(n)
        .num("rosctr", h.rosctr, at + 1, at + 2)
        .num("pdu_reference", h.reference, at + 4, at + 6)
        .num(
            "parameter_length",
            h.parameter_length as u64,
            at + 6,
            at + 8,
        )
        .num("data_length", h.data_length as u64, at + 8, at + 10);
    d.issues.push("s7_function_parameters_opaque");
    Ok(d)
}
