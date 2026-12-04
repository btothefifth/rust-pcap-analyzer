//! Advisory Modbus/TCP content probe: a plausible complete MBAP frame. A match is
//! not a unique protocol signature.
use crate::{
    Framing, Probe as ProtocolProbe, ProbeInput, ProbeResult, ProbeStrength, ProbeTransport,
};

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
        let total = match super::mbap::frame(b) {
            Framing::NeedMore { minimum_total } => return ProbeResult::NeedMore { minimum_total },
            Framing::Invalid(_) => return ProbeResult::NoMatch,
            Framing::Unit { length } => length,
        };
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
