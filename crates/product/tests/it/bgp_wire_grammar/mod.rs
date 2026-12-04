//! Hand-built Phase 1 wire cases. Byte offsets are checked independently in
//! bgp_phase1_vectors.py; these assertions exercise the public PCAP decoder.

use pcap_evidence::{
    json::Json,
    provenance::{EvidenceBytes, PacketId},
    sha256, ErrorCode,
};
use pcap_evidence_bgp::{
    pipeline::captured::CapturedSessionPipeline, rib::adj_rib_in::RouteStatus,
    rib::legacy::candidate_state::Observation,
};
use pcap_evidence_bgp::{session::layout::SessionState, wire::PcapMetadata};
use pcap_evidence_core::depth::Limits;
#[cfg(all(feature = "standard", feature = "binary"))]
use pcap_evidence_product::protocols::Protocol;
#[cfg(all(feature = "standard", feature = "binary"))]
use pcap_evidence_testkit::{cli, scratch};
#[cfg(all(feature = "standard", feature = "binary"))]
use std::fs;

fn packet(frame: u64) -> PacketId {
    PacketId {
        capture: sha256::digest(b"phase1-capture"),
        frame,
        record_offset: frame * 100,
    }
}
fn evidence(bytes: &[u8], frame: u64) -> EvidenceBytes {
    EvidenceBytes::from_packet(bytes, packet(frame), 54)
}
fn metadata(direction: Option<u8>, frame: u64) -> PcapMetadata {
    PcapMetadata {
        source_id: "phase1-capture".into(),
        record_id: format!("phase1-{frame}"),
        observed_at_ns: Some(42),
        session: Some(17),
        direction,
        peer: None,
        local: None,
    }
}
fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![255; 16];
    out.extend_from_slice(&u16::try_from(19 + body.len()).unwrap().to_be_bytes());
    out.push(kind);
    out.extend_from_slice(body);
    out
}
fn capability(code: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![code, u8::try_from(value.len()).unwrap()];
    out.extend_from_slice(value);
    out
}
fn opened(as16: u16, capabilities: &[Vec<u8>]) -> Vec<u8> {
    let caps: Vec<u8> = capabilities.iter().flatten().copied().collect();
    let mut body = vec![4];
    body.extend_from_slice(&as16.to_be_bytes());
    body.extend_from_slice(&90u16.to_be_bytes());
    body.extend_from_slice(&[192, 0, 2, 1]);
    body.push(u8::try_from(caps.len() + 2).unwrap());
    body.extend_from_slice(&[2, u8::try_from(caps.len()).unwrap()]);
    body.extend(caps);
    message(1, &body)
}
fn attribute(flags: u8, code: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![flags, code];
    if flags & 0x10 == 0 {
        out.push(u8::try_from(payload.len()).unwrap());
    } else {
        out.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}
fn update(attrs: &[u8], nlri: &[u8]) -> Vec<u8> {
    let mut body = vec![0, 0];
    body.extend_from_slice(&u16::try_from(attrs.len()).unwrap().to_be_bytes());
    body.extend_from_slice(attrs);
    body.extend_from_slice(nlri);
    message(2, &body)
}
fn decode(bytes: &[u8], direction: Option<u8>, frame: u64, state: &mut SessionState) -> Json {
    pcap_evidence_bgp::session::decode::decode_pcap(
        &evidence(bytes, frame),
        metadata(direction, frame),
        state,
        &Limits::default(),
    )
    .unwrap()
}
fn two_octet_context() -> SessionState {
    let mut state = SessionState::default();
    for direction in 0..2u8 {
        let mut body = vec![4];
        body.extend((65000 + u16::from(direction)).to_be_bytes());
        body.extend(90u16.to_be_bytes());
        body.extend([192, 0, 2, 1 + direction, 0]);
        decode(
            &message(1, &body),
            Some(direction),
            900 + u64::from(direction),
            &mut state,
        );
    }
    state
}
fn get<'a>(value: &'a Json, key: &str) -> &'a Json {
    let Json::Object(fields) = value else {
        panic!("expected object")
    };
    &fields
        .iter()
        .find(|(name, _)| *name == key)
        .unwrap_or_else(|| panic!("missing {key}"))
        .1
}
fn array(value: &Json) -> &[Json] {
    let Json::Array(items) = value else {
        panic!("expected array")
    };
    items
}
fn ranges(value: &Json) -> &[Json] {
    array(get(get(value, "message_detail"), "attribute_ranges"))
}

fn as4_transition_update(as4_path: &[u8], base_aggregator: u16) -> Vec<u8> {
    let mut attrs = attribute(0x40, 1, &[0]);
    attrs.extend(attribute(
        0x40,
        2,
        &[2, 3, 0xfd, 0xe8, 0x5b, 0xa0, 0xfc, 0x00],
    ));
    attrs.extend(attribute(0x40, 3, &[192, 0, 2, 9]));
    attrs.extend(attribute(0xc0, 17, as4_path));
    let mut aggregator = base_aggregator.to_be_bytes().to_vec();
    aggregator.extend([192, 0, 2, 7]);
    attrs.extend(attribute(0xc0, 7, &aggregator));
    attrs.extend(attribute(0xc0, 18, &[0, 1, 0x11, 0x70, 192, 0, 2, 7]));
    update(&attrs, &[24, 203, 0, 113])
}

fn old_new_state() -> SessionState {
    let mut state = SessionState::default();
    decode(
        &opened(23456, &[capability(65, &70000u32.to_be_bytes())]),
        Some(0),
        1,
        &mut state,
    );
    decode(&opened(64512, &[]), Some(1), 2, &mut state);
    state
}

mod as4_reconstruction;
mod message_framing;
mod multiprotocol;
mod open_capabilities;
mod path_attributes;
