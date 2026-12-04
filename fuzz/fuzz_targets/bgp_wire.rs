#![no_main]
//! BGP message decoding from captured TCP payload: never panics, and decoding
//! the same bytes twice from a fresh session gives the same result.
use libfuzzer_sys::fuzz_target;
use pcap_evidence_bgp::session::{decode::decode_message, layout::SessionState};
use pcap_evidence_bgp::wire::PcapMetadata;
use pcap_evidence_core::depth::Limits;
use pcap_evidence_core::provenance::{EvidenceBytes, PacketId};

fn metadata() -> PcapMetadata {
    PcapMetadata {
        source_id: "fuzz".into(),
        record_id: "0".into(),
        observed_at_ns: Some(0),
        session: Some(1),
        direction: Some(0),
        peer: None,
        local: None,
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 8192 {
        return;
    }
    let id = PacketId { capture: [0; 32], frame: 1, record_offset: 0 };
    let bytes = EvidenceBytes::from_packet(data, id, 0);
    let limits = Limits::default();
    // Two messages through one session exercise the OPEN-derived layout state.
    let mut state = SessionState::default();
    let first = decode_message(&bytes, metadata(), &mut state, &limits);
    let _ = decode_message(&bytes, metadata(), &mut state, &limits);
    let mut fresh = SessionState::default();
    let again = decode_message(&bytes, metadata(), &mut fresh, &limits);
    match (first, again) {
        (Ok(a), Ok(b)) => assert_eq!(
            a.into_route_evidence_v1(),
            b.into_route_evidence_v1()
        ),
        (Err(a), Err(b)) => assert_eq!(a.to_string(), b.to_string()),
        _ => panic!("nondeterministic BGP decode outcome"),
    }
});
