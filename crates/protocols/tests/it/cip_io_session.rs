//! Explicit CIP I/O binding objects (DEPTH_CONTRACT: "explicit I/O binding
//! objects"). Connected data is interpreted only under a caller binding.
use pcap_evidence_core::provenance::{EvidenceBytes, PacketId};
use pcap_evidence_core::ErrorCode;
use pcap_evidence_protocols::cip::depth::{Binding, IoSession};
use pcap_evidence_protocols::depth::{Limits, Report, Status};

fn evidence(bytes: &[u8]) -> EvidenceBytes {
    EvidenceBytes::from_packet(
        bytes,
        PacketId {
            capture: [3; 32],
            frame: 9,
            record_offset: 24,
        },
        42,
    )
}
/// CPF: sequenced address item (0x8002) and connected data item (0xb1).
fn io(connection: u32, sequence: u32, data: &[u8]) -> EvidenceBytes {
    let mut b = vec![2, 0, 0x02, 0x80, 8, 0];
    b.extend_from_slice(&connection.to_le_bytes());
    b.extend_from_slice(&sequence.to_le_bytes());
    b.extend_from_slice(&[0xb1, 0]);
    b.extend_from_slice(&(data.len() as u16).to_le_bytes());
    b.extend_from_slice(data);
    evidence(&b)
}
fn binding(connection_id: u32) -> Binding {
    Binding {
        connection_id,
        max_payload: 8,
        run_idle_header: true,
        class1_sequence: true,
        producer_evidence_sha256: [7; 32],
    }
}
fn field<'a>(r: &'a Report, name: &str) -> Option<&'a pcap_evidence_protocols::depth::Field> {
    r.fields.iter().find(|f| f.name == name)
}
fn has_note(r: &Report, status: Status, code: &str) -> bool {
    r.notes.iter().any(|n| n.status == status && n.code == code)
}

#[test]
fn bound_connected_data_reports_headers_and_payload() {
    let l = Limits::default();
    let mut s = IoSession::new(4).unwrap();
    s.bind("gen0", binding(0x1234)).unwrap();
    let r = s
        .observe("gen0", &io(0x1234, 1, &[5, 0, 1, 0, 0, 0, 0xaa, 0xbb]), &l)
        .unwrap();
    assert_eq!(r.protocol, "cip.implicit_io");
    // Data starts after 2 + 12 + 4 octets.
    assert_eq!(field(&r, "class1_sequence").unwrap().range, 18..20);
    assert_eq!(field(&r, "run_idle_header").unwrap().range, 20..24);
    assert_eq!(field(&r, "process_data").unwrap().range, 24..26);
    assert!(field(&r, "binding_evidence_sha256").is_some());
    assert!(r.notes.is_empty());
    // The next sequence continues; a skipped one is ambiguous, not rejected.
    let next = s
        .observe("gen0", &io(0x1234, 2, &[6, 0, 1, 0, 0, 0]), &l)
        .unwrap();
    assert!(next.notes.is_empty());
    let gap = s
        .observe("gen0", &io(0x1234, 9, &[7, 0, 1, 0, 0, 0]), &l)
        .unwrap();
    assert!(has_note(
        &gap,
        Status::Ambiguous,
        "io_sequence_duplicate_reorder_or_loss"
    ));
}

#[test]
fn connected_data_without_a_binding_stays_unsupported() {
    let l = Limits::default();
    let mut s = IoSession::new(4).unwrap();
    s.bind("gen0", binding(1)).unwrap();
    // Same connection ID in another scope (transport generation) is unbound.
    let r = s.observe("gen1", &io(1, 1, &[0; 6]), &l).unwrap();
    assert!(has_note(
        &r,
        Status::Unsupported,
        "connection_binding_missing"
    ));
    assert!(field(&r, "process_data").is_none());
}

#[test]
fn bindings_are_explicit_bounded_and_closed_before_reuse() {
    let l = Limits::default();
    let mut s = IoSession::new(2).unwrap();
    s.bind("gen0", binding(1)).unwrap();
    let rebind = s.bind("gen0", binding(1)).unwrap_err();
    assert_eq!(rebind.field, "cip_binding");
    assert_eq!(rebind.code, ErrorCode::ProtocolFraming);
    s.bind("gen0", binding(2)).unwrap();
    let full = s.bind("gen0", binding(3)).unwrap_err();
    assert_eq!(full.code, ErrorCode::LimitExceeded);
    let oversized = s.observe("gen0", &io(1, 1, &[0; 9]), &l).unwrap_err();
    assert_eq!(oversized.field, "negotiated_io_size");
    s.close("gen0", 1);
    s.bind("gen0", binding(1)).unwrap();
    assert!(IoSession::new(0).is_err());
}

#[test]
fn malformed_io_items_are_rejected_with_their_fields() {
    let l = Limits::default();
    let mut s = IoSession::new(1).unwrap();
    let truncated = s.observe("gen0", &evidence(&[1, 0, 0xb1, 0, 4, 0, 1]), &l);
    assert_eq!(truncated.unwrap_err().field, "io_cpf");
    let short_header = s.observe("gen0", &evidence(&[1, 0, 0xb1]), &l);
    assert_eq!(short_header.unwrap_err().field, "u16");
    let anonymous = s.observe("gen0", &evidence(&[1, 0, 0xb1, 0, 0, 0]), &l);
    assert_eq!(anonymous.unwrap_err().detail, "missing connection identity");
}

#[test]
fn a_refused_packet_does_not_move_sequence_continuity() {
    let l = Limits::default();
    let mut s = IoSession::new(4).unwrap();
    s.bind("gen0", binding(0x1234)).unwrap();
    s.observe("gen0", &io(0x1234, 1, &[5, 0, 1, 0, 0, 0]), &l)
        .unwrap();
    // Sequence 99 with one octet of connected data: the class 1 sequence
    // cannot be read, so the packet is refused.
    let refused = s.observe("gen0", &io(0x1234, 99, &[5]), &l).unwrap_err();
    assert_eq!(refused.code, ErrorCode::Truncated);
    // Sequence 2 still continues from 1.
    let next = s
        .observe("gen0", &io(0x1234, 2, &[6, 0, 1, 0, 0, 0]), &l)
        .unwrap();
    assert!(next.notes.is_empty(), "{:?}", next.notes);
}
