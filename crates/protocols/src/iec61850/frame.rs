//! IEC 61850 GOOSE and sampled-value envelope framing.
use super::{header, MIN_APDU_LEN};
use crate::framing::*;
use pcap_evidence_core::{Error, ErrorCode, Result};
/// GOOSE (`goose`) or sampled values.
pub fn iec61850(goose: bool, b: &[u8]) -> Result<Frame> {
    crate::framing::admit(b)?;
    let Some(h) = header(b) else {
        return Err(shortfall("iec61850_header", super::HEADER_LEN));
    };
    let n = h.length;
    if n < MIN_APDU_LEN {
        return Err(bad("iec61850_length", "length below BER envelope"));
    }
    need(b, n, "iec61850_payload")?;
    // Nonzero reserved words can describe extensions; preserve as unsupported rather than guessing.
    if h.reserved != [0, 0] {
        return Err(Error::new(
            ErrorCode::UnsupportedTransport,
            4,
            "iec61850_reserved",
            "security/extension words outside subset",
        ));
    }
    let tree = crate::ber::envelope(&b[8..n])?;
    let tag = if goose { 0x61 } else { 0x60 };
    if tree.identifier != tag || tree.end != n - 8 {
        return Err(bad("iec61850_ber", "wrong tag or trailing bytes"));
    }
    let mut d = Frame::new(n)
        .num("app_id", h.app_id, 0, 2)
        .num("length", n as u64, 2, 4)
        .num("ber_children", tree.children.len() as u64, 8, n);
    for c in &tree.children {
        let name = match (goose, c.identifier) {
            (true, 0x85) => Some("state_number"),
            (true, 0x86) => Some("sequence_number"),
            (false, 0x80) => Some("asdu_count"),
            _ => None,
        };
        if let Some(name) = name {
            d = d.num(
                name,
                crate::ber::envelope_uint(&b[8..n], c)?,
                8 + c.content.start,
                8 + c.end,
            );
        }
    }
    d.issues
        .push("constrained_ber_envelope_not_complete_iec61850_semantics");
    Ok(d)
}
