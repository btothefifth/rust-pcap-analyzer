//! IEC 60870-5-104 APCI framing.
use super::{control, ApduFramer, Control, ControlDefect};
use crate::framing::*;
use crate::{Framer, Framing};
use pcap_evidence_core::Result;
pub fn iec104(b: &[u8]) -> Result<Frame> {
    crate::framing::admit(b)?;
    need(b, 6, "iec104_header")?;
    let n = match ApduFramer.frame(b) {
        Framing::Invalid(_) => return Err(bad("iec104", "invalid start or length")),
        Framing::NeedMore { minimum_total: n } | Framing::Unit { length: n } => n,
    };
    need(b, n, "iec104_apdu")?;
    let d = Frame::new(n);
    Ok(match control(&b[..n]) {
        Err(ControlDefect::OddReceive) => {
            return Err(bad("iec104_sequence", "odd receive sequence"))
        }
        Err(ControlDefect::SFormat) => return Err(bad("iec104_s", "invalid S frame")),
        Err(ControlDefect::UFormat) => return Err(bad("iec104_u", "invalid U frame")),
        Ok(Control::I { send, receive }) => {
            let mut d = d
                .text("format", "I", 2, 6)
                .num("send_sequence", send, 2, 4)
                .num("receive_sequence", receive, 4, 6);
            d.issues.push("asdu_body_opaque");
            d
        }
        Ok(Control::S { receive }) => {
            d.text("format", "S", 2, 6)
                .num("receive_sequence", receive, 4, 6)
        }
        Ok(Control::U { function }) => d.text("format", "U", 2, 6).num("control", function, 2, 3),
    })
}
