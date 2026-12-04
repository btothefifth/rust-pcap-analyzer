//! IEC 61850 GOOSE and sampled-value envelope framing.
use crate::framing::*;
use pcap_evidence_core::{Error, ErrorCode, Result};
/// GOOSE (`goose`) or sampled values.
pub fn iec61850(goose: bool, b: &[u8]) -> Result<Frame> {
    need(b, 8, "iec61850_header")?;
    let n = usize::from(be16(b, 2));
    if n < 10 {
        return Err(bad("iec61850_length", "length below BER envelope"));
    }
    need(b, n, "iec61850_payload")?;
    // Nonzero reserved words can describe extensions; preserve as unsupported rather than guessing.
    if be16(b, 4) != 0 || be16(b, 6) != 0 {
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
        .num("app_id", be16(b, 0), 0, 2)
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
