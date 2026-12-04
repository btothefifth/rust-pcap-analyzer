//! Advisory Modbus/TCP content probe: a plausible complete MBAP frame. A match is
//! not a unique protocol signature.
use crate::{Probe as ProtocolProbe, ProbeInput, ProbeResult, ProbeStrength, ProbeTransport};

pub struct ModbusProbe;
impl ProtocolProbe for ModbusProbe {
    fn name(&self) -> &'static str {
        "modbus_tcp_mbap"
    }
    fn probe(&self, input: &ProbeInput<'_>) -> ProbeResult {
        if input.transport != ProbeTransport::Tcp {
            return ProbeResult::NoMatch;
        }
        let b = input.prefix;
        if b.len() < 4 {
            return ProbeResult::NeedMore { minimum_total: 4 };
        }
        if b[2..4] != [0, 0] {
            return ProbeResult::NoMatch;
        }
        if b.len() < 6 {
            return ProbeResult::NeedMore { minimum_total: 6 };
        }
        let length = usize::from(u16::from_be_bytes([b[4], b[5]]));
        if !(2..=254).contains(&length) {
            return ProbeResult::NoMatch;
        }
        let total = 6 + length;
        if b.len() < total {
            return ProbeResult::NeedMore {
                minimum_total: total,
            };
        }
        let function = b[7] & 0x7f;
        if function == 0 {
            return ProbeResult::NoMatch;
        }
        ProbeResult::Match {
            protocol: "modbus",
            strength: ProbeStrength::HeaderStructure,
            examined_bytes: total,
            reason: "plausible_complete_mbap_frame_not_a_unique_protocol_signature",
        }
    }
}
