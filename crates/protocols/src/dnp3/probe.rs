//! Advisory DNP3 content probe: a complete link frame whose header and data CRCs
//! all check. A match is not a dispatch rule or authentication.
use super::link::crc16_dnp;
use crate::{Probe as ProtocolProbe, ProbeInput, ProbeResult, ProbeStrength};

pub struct Dnp3Probe;
impl ProtocolProbe for Dnp3Probe {
    fn name(&self) -> &'static str {
        "dnp3_link_crc"
    }
    fn probe(&self, input: &ProbeInput<'_>) -> ProbeResult {
        let b = input.prefix;
        if b.is_empty() {
            return ProbeResult::NeedMore { minimum_total: 2 };
        }
        if b[0] != 0x05 {
            return ProbeResult::NoMatch;
        }
        if b.len() < 2 {
            return ProbeResult::NeedMore { minimum_total: 2 };
        }
        if b[1] != 0x64 {
            return ProbeResult::NoMatch;
        }
        if b.len() < 3 {
            return ProbeResult::NeedMore { minimum_total: 3 };
        }
        if b[2] < 5 {
            return ProbeResult::NoMatch;
        }
        if b.len() < 10 {
            return ProbeResult::NeedMore { minimum_total: 10 };
        }
        if crc16_dnp(&b[..8]) != u16::from_le_bytes([b[8], b[9]]) {
            return ProbeResult::NoMatch;
        }
        let user_len = usize::from(b[2]) - 5;
        let total = 10 + user_len + 2 * user_len.div_ceil(16);
        if b.len() < total {
            return ProbeResult::NeedMore {
                minimum_total: total,
            };
        }
        let mut at = 10;
        let mut remaining = user_len;
        while remaining > 0 {
            let count = remaining.min(16);
            if crc16_dnp(&b[at..at + count])
                != u16::from_le_bytes([b[at + count], b[at + count + 1]])
            {
                return ProbeResult::NoMatch;
            }
            at += count + 2;
            remaining -= count;
        }
        ProbeResult::Match {
            protocol: "dnp3",
            strength: ProbeStrength::CompleteFrameChecksums,
            examined_bytes: total,
            reason: "complete_link_frame_with_valid_header_and_data_crcs",
        }
    }
}
