//! Advisory IEC 60870-5-104 content probe: a plausible complete APDU on TCP.
//! A structural match is NOT a unique protocol signature or endpoint proof.
use super::{control, ApduFramer, Control, APCI_LEN};
use crate::{
    Framer, Framing, Probe as ProtocolProbe, ProbeInput, ProbeResult, ProbeStrength, ProbeTransport,
};

pub struct Iec104Probe;

impl ProtocolProbe for Iec104Probe {
    fn name(&self) -> &'static str {
        "iec104_apci"
    }
    fn probe(&self, input: &ProbeInput<'_>) -> ProbeResult {
        if input.transport != ProbeTransport::Tcp {
            return ProbeResult::NoMatch;
        }
        let b = input.prefix;
        let total = match ApduFramer.frame(b) {
            Framing::NeedMore { minimum_total } => return ProbeResult::NeedMore { minimum_total },
            Framing::Invalid(_) => return ProbeResult::NoMatch,
            Framing::Unit { length } => length,
        };
        let Ok(ctrl) = control(&b[..total]) else {
            return ProbeResult::NoMatch;
        };
        if matches!(ctrl, Control::I { .. }) {
            // An I-format APDU carries a 6-octet ASDU header with nonzero
            // type ID, object count, and cause of transmission.
            if total < APCI_LEN + 6 || b[6] == 0 || (b[7] & 0x7f) == 0 || (b[8] & 0x3f) == 0 {
                return ProbeResult::NoMatch;
            }
        }
        ProbeResult::Match {
            protocol: "iec104",
            strength: ProbeStrength::HeaderStructure,
            examined_bytes: total,
            reason: "plausible_complete_iec104_apdu_not_a_unique_protocol_signature",
        }
    }
}
