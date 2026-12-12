//! A probe may end inside a valid UDP message. Only the datagram decoder
//! interprets the bindings and supplies evidence for a service observation.
use super::{decode, integer, v3_header};
use crate::{
    ber,
    depth::model::uint,
    framing::{Frame, MAX_FRAME},
    ProbeInput, ProbeResult, ProbeStrength, ProbeTransport,
};
use pcap_evidence_core::ErrorCode;

/// Preserve full validation when the complete envelope fits the probe.
pub fn snmp_probe(input: &ProbeInput<'_>) -> ProbeResult {
    let b = input.prefix;
    if input.transport != ProbeTransport::Udp || b.first() != Some(&0x30) {
        return ProbeResult::NoMatch;
    }
    let (examined_bytes, reason) = match decode(b) {
        Ok(frame) => (
            frame.consumed,
            "validated_envelope_candidate_not_endpoint_or_full_semantic_proof",
        ),
        Err(error) if error.code == ErrorCode::Truncated && b.len() < MAX_FRAME => {
            let Some(n) = incomplete_envelope(b) else {
                return ProbeResult::NeedMore {
                    minimum_total: b.len() + 1,
                };
            };
            (n, "snmp_version_and_envelope_prefix")
        }
        Err(_) => return ProbeResult::NoMatch,
    };
    ProbeResult::Match {
        protocol: "snmp",
        strength: ProbeStrength::HeaderStructure,
        examined_bytes,
        reason,
    }
}

fn incomplete_envelope(b: &[u8]) -> Option<usize> {
    // A short child inside a complete SEQUENCE must not qualify. Only read
    // the outer definite length here, then use the BER reader for each child.
    let (header, length) = match *b.get(1)? {
        n @ 0..=127 => (2, u64::from(n)),
        n @ 0x81..=0x84 => {
            let end = 2 + usize::from(n & 127);
            (end, uint(b.get(2..end)?, false).ok()?)
        }
        _ => return None,
    };
    let declared = header as u64 + length;
    if declared <= b.len() as u64 || declared > MAX_FRAME as u64 {
        return None;
    }
    let body = &b[header..];
    let version = ber::envelope(body).ok()?;
    let code = integer(body, &version).ok()?;
    let rest = &body[version.end..];
    let field = ber::envelope(rest).ok()?;
    let next = *rest.get(field.end)?;
    match code {
        0 if field.identifier == 4 && matches!(next, 0xa0..=0xa4) => {}
        1 if field.identifier == 4 && matches!(next, 0xa0..=0xa3 | 0xa5..=0xa8) => {}
        3 if next == 4 => {
            v3_header(&mut Frame::new(field.end), rest, &field).ok()?;
        }
        _ => return None,
    }
    Some(header + version.end + field.end + 1)
}
