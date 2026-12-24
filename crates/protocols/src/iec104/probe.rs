//! Advisory IEC 60870-5-104 content probe: a plausible complete APDU on TCP.
//! A structural match is NOT a unique protocol signature or endpoint proof.
use super::{control, ApduFramer, Control, APCI_LEN};
use crate::{
    modbus::probe::ModbusProbe, Framer, Framing, Probe as ProtocolProbe, ProbeInput, ProbeResult,
    ProbeStrength, ProbeTransport,
};

pub struct Iec104Probe;

/// How many APDUs in a row are examined where the first is also a Modbus frame. The bytes
/// `68 10 00 00` begin a request with transaction identifier 0x6810 too, and what follows
/// that one rarely fits.
const EXAMINED: usize = 4;

/// Whether what follows the first APDU, up to the end of the prefix, looks like more.
fn followed_by_more(mut rest: &[u8]) -> bool {
    for _ in 1..EXAMINED {
        match apdu(rest) {
            Ok(next) => rest = &rest[next..],
            Err(ProbeResult::NoMatch) => return rest.is_empty(),
            // The prefix ends within an APDU.
            Err(_) => break,
        }
    }
    true
}

/// The length of a plausible APDU at the start of `b`.
fn apdu(b: &[u8]) -> Result<usize, ProbeResult> {
    let total = match ApduFramer.frame(b) {
        Framing::NeedMore { minimum_total } => {
            return Err(ProbeResult::NeedMore { minimum_total });
        }
        Framing::Invalid(_) => return Err(ProbeResult::NoMatch),
        Framing::Unit { length } => length,
    };
    let Ok(control) = control(&b[..total]) else {
        return Err(ProbeResult::NoMatch);
    };
    // An I-format APDU carries a 6-octet ASDU header with nonzero type ID, object
    // count, and cause of transmission.
    if matches!(control, Control::I { .. })
        && (total < APCI_LEN + 6 || b[6] == 0 || (b[7] & 0x7f) == 0 || (b[8] & 0x3f) == 0)
    {
        return Err(ProbeResult::NoMatch);
    }
    Ok(total)
}

impl ProtocolProbe for Iec104Probe {
    fn name(&self) -> &'static str {
        "iec104_apci"
    }
    fn probe(&self, input: &ProbeInput<'_>) -> ProbeResult {
        if input.transport != ProbeTransport::Tcp {
            return ProbeResult::NoMatch;
        }
        let total = match apdu(input.prefix) {
            Ok(total) => total,
            Err(result) => return result,
        };
        let modbus = matches!(ModbusProbe.probe(input), ProbeResult::Match { .. });
        if modbus && !followed_by_more(&input.prefix[total..]) {
            return ProbeResult::NoMatch;
        }
        ProbeResult::Match {
            protocol: "iec104",
            strength: ProbeStrength::HeaderStructure,
            examined_bytes: total,
            reason: "plausible_complete_iec104_apdu_not_a_unique_protocol_signature",
        }
    }
}
