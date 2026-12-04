//! Finite synthetic continuation regressions, not endpoint qualification.
use pcap_evidence_core::{
    provenance::{EvidenceBytes, PacketId},
    ErrorCode,
};
use pcap_evidence_product::deep::{
    continuation::{Completed, Parser},
    Context, Limits,
};

fn evidence(bytes: &[u8], frame: u64) -> EvidenceBytes {
    EvidenceBytes::from_packet(
        bytes,
        PacketId {
            capture: [0x43; 32],
            frame,
            record_offset: frame * 100,
        },
        0,
    )
}
fn feed(
    parser: &mut Parser,
    at: &mut i64,
    bytes: &[u8],
    output: &mut Vec<Completed>,
) -> pcap_evidence_core::Result<()> {
    let result = parser.feed(*at, &evidence(bytes, *at as u64 + 1), &mut |item| {
        output.push(item);
        Ok(())
    });
    *at += bytes.len() as i64;
    result
}
fn cotp(part: &[u8], final_part: bool) -> Vec<u8> {
    let mut bytes = vec![3, 0];
    bytes.extend_from_slice(&u16::try_from(7 + part.len()).unwrap().to_be_bytes());
    bytes.extend_from_slice(&[2, 0xf0, if final_part { 0x80 } else { 0 }]);
    bytes.extend_from_slice(part);
    bytes
}

fn ua(channel: u32, request: u32, token: u32, sequence: u32, flag: u8, part: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::from(*b"MSG");
    bytes.push(flag);
    bytes.extend_from_slice(&u32::try_from(24 + part.len()).unwrap().to_le_bytes());
    for value in [channel, token, sequence, request] {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    bytes.extend_from_slice(part);
    bytes
}
fn ua_parser(retained_bytes: usize) -> Parser {
    Parser::new(
        "opcua_tcp",
        Limits {
            retained_bytes,
            ..Limits::default()
        },
        Context {
            ua_security_none: true,
            ..Context::default()
        },
    )
    .unwrap()
}

const UA_NONE: &[u8] = b"http://opcfoundation.org/UA/SecurityPolicy#None";

fn ua_request_body(id: u16) -> Vec<u8> {
    let mut body = vec![1, 0];
    body.extend_from_slice(&id.to_le_bytes());
    body.extend_from_slice(&[0, 0]); // null authentication token
    body.extend_from_slice(&0i64.to_le_bytes());
    body.extend_from_slice(&1u32.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    body.extend_from_slice(&(-1i32).to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    body.extend_from_slice(&[0, 0, 0]); // null additional header
    match id {
        631 => {
            body.extend_from_slice(&0u64.to_le_bytes());
            body.extend_from_slice(&3u32.to_le_bytes());
            body.extend_from_slice(&0i32.to_le_bytes()); // zero Read nodes
        }
        446 => {
            for value in [0u32, 1, 1] {
                // protocol version, Renew, None
                body.extend_from_slice(&value.to_le_bytes());
            }
            body.extend_from_slice(&(-1i32).to_le_bytes()); // nonce
            body.extend_from_slice(&60000u32.to_le_bytes());
        }
        452 => {} // CloseSecureChannelRequest
        _ => panic!("unexpected fixture service"),
    }
    body
}
fn ua_open(channel: u32, sequence: u32, policy: &[u8], null_security: bool) -> Vec<u8> {
    let mut bytes = Vec::from(*b"OPNF");
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&channel.to_le_bytes());
    bytes.extend_from_slice(&(policy.len() as i32).to_le_bytes());
    bytes.extend_from_slice(policy);
    let empty = if null_security { -1i32 } else { 0 };
    bytes.extend_from_slice(&empty.to_le_bytes());
    bytes.extend_from_slice(&empty.to_le_bytes());
    bytes.extend_from_slice(&sequence.to_le_bytes());
    bytes.extend_from_slice(&2u32.to_le_bytes());
    bytes.extend_from_slice(&ua_request_body(446));
    let len = bytes.len() as u32;
    bytes[4..8].copy_from_slice(&len.to_le_bytes());
    bytes
}
fn ua_close(channel: u32, sequence: u32) -> Vec<u8> {
    let mut bytes = ua(channel, 3, 42, sequence, b'F', &ua_request_body(452));
    bytes[..3].copy_from_slice(b"CLO");
    bytes
}

mod cotp;
mod modbus;
mod opcua;
