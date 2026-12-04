//! MMS and TPKT/COTP/S7 envelope framing.
use crate::framing::*;
use pcap_evidence_core::{Error, ErrorCode, Result};
pub fn mms(b: &[u8]) -> Result<Frame> {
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
    need(b, 7, "tpkt_cotp")?;
    if b[0] != 3 || b[1] != 0 {
        return Err(bad("tpkt", "version/reserved invalid"));
    }
    let n = usize::from(be16(b, 2));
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
    if b[at] != 0x32 || ![1, 2, 3, 7].contains(&b[at + 1]) {
        return Err(bad("s7", "unknown S7 header"));
    }
    let header = if b[at + 1] == 2 || b[at + 1] == 3 {
        12
    } else {
        10
    };
    need(&b[..n], at + header, "s7_ack")?;
    let par = usize::from(be16(b, at + 6));
    let data = usize::from(be16(b, at + 8));
    if at + header + par + data != n {
        return Err(bad("s7_lengths", "parameter/data lengths disagree"));
    }
    let mut d = Frame::new(n)
        .num("rosctr", b[at + 1], at + 1, at + 2)
        .num("pdu_reference", be16(b, at + 4), at + 4, at + 6)
        .num("parameter_length", par as u64, at + 6, at + 8)
        .num("data_length", data as u64, at + 8, at + 10);
    d.issues.push("s7_function_parameters_opaque");
    Ok(d)
}
