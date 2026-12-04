#![allow(dead_code)]
use pcap_evidence_core::provenance::{EvidenceBytes, PacketId};
use pcap_evidence_core::tcp::{OverlapPolicy, StreamAssembler, StreamResult};
use pcap_evidence_core::wire::{Checksum, Endpoint, Scope, TcpSegment};
use pcap_evidence_core::Limits;
use std::path::Path;
pub(crate) fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name),
    )
    .unwrap()
}
pub(crate) fn id(frame: u64) -> PacketId {
    PacketId {
        capture: [7; 32],
        frame,
        record_offset: frame * 100,
    }
}
pub(crate) fn evidence(data: &[u8], frame: u64) -> EvidenceBytes {
    EvidenceBytes::from_packet(data, id(frame), 54)
}
pub(crate) fn scope() -> Scope {
    Scope {
        section: 0,
        interface: 0,
        link_interface: None,
        vlans: vec![],
        tunnel: Default::default(),
    }
}
pub(crate) fn endpoint(ip: &str, port: u16) -> Endpoint {
    Endpoint {
        address: ip.parse().unwrap(),
        port,
    }
}
pub(crate) fn segment(seq: u32, ack: u32, flags: u8, data: &[u8], frame: u64) -> TcpSegment {
    TcpSegment {
        source: endpoint("10.0.0.1", 40000),
        destination: endpoint("10.0.0.2", 20000),
        sequence: seq,
        acknowledgement: ack,
        flags,
        checksum: Checksum::Valid,
        payload: evidence(data, frame),
    }
}
/// A Modbus/TCP ADU with transaction 42 and unit 1.
pub(crate) fn adu(pdu: &[u8]) -> Vec<u8> {
    pcap_evidence_testkit::modbus::adu(42, 1, pdu)
}
pub(crate) fn stream(data: &[u8]) -> StreamResult {
    let mut s = StreamAssembler::new(Some(1000), Limits::default()).unwrap();
    s.push(1001, evidence(data, 1)).unwrap();
    s.finish(OverlapPolicy::RejectConflict).unwrap()
}
