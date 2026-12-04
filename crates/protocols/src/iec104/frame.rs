//! IEC 60870-5-104 APCI framing.
use crate::framing::*;
use pcap_evidence_core::Result;
pub fn iec104(b: &[u8]) -> Result<Frame> {
    need(b, 6, "iec104_header")?;
    let len = usize::from(b[1]);
    if b[0] != 0x68 || !(4..=253).contains(&len) {
        return Err(bad("iec104", "invalid start or length"));
    }
    let n = len + 2;
    need(b, n, "iec104_apdu")?;
    let mut d = Frame::new(n);
    if b[2] & 1 == 0 {
        if b[4] & 1 != 0 {
            return Err(bad("iec104_sequence", "odd receive sequence"));
        }
        d = d
            .text("format", "I", 2, 6)
            .num("send_sequence", le16(b, 2) >> 1, 2, 4)
            .num("receive_sequence", le16(b, 4) >> 1, 4, 6);
        d.issues.push("asdu_body_opaque");
    } else if b[2] & 3 == 1 {
        if len != 4 || b[2] != 1 || b[3] != 0 || b[4] & 1 != 0 {
            return Err(bad("iec104_s", "invalid S frame"));
        }
        d = d
            .text("format", "S", 2, 6)
            .num("receive_sequence", le16(b, 4) >> 1, 4, 6);
    } else {
        if len != 4 || ![7, 11, 19, 35, 67, 131].contains(&b[2]) || b[3..6] != [0, 0, 0] {
            return Err(bad("iec104_u", "invalid U frame"));
        }
        d = d.text("format", "U", 2, 6).num("control", b[2], 2, 3);
    }
    Ok(d)
}
