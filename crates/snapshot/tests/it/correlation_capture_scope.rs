//! Identical numeric transaction/flow IDs remain scoped to source captures.
use pcap_evidence::{
    correlate,
    engine::{ApplicationAnalysis, ApplicationData},
};
use pcap_evidence_core::{
    provenance::{EvidenceBytes, PacketId},
    tcp::{StreamChunk, StreamResult},
    Limits,
};
use pcap_evidence_protocols::modbus::{self, Role};

fn source(bytes: &[u8], capture: [u8; 32], frame: u64) -> EvidenceBytes {
    EvidenceBytes::from_packet(
        bytes,
        PacketId {
            capture,
            frame,
            record_offset: 100 * frame,
        },
        54,
    )
}
fn application(role: Role, capture: [u8; 32]) -> ApplicationAnalysis {
    let bytes: &[u8] = if role == Role::Request {
        &[0, 42, 0, 0, 0, 6, 1, 3, 0, 0, 0, 1]
    } else {
        &[0, 42, 0, 0, 0, 5, 1, 3, 2, 0, 9]
    };
    let input = StreamResult {
        base_sequence: Some(0),
        anchored_by_syn: true,
        chunks: vec![StreamChunk {
            offset: 0,
            bytes: source(bytes, capture, 1),
        }],
        gaps: vec![],
        conflicts: vec![],
        duplicate_observed_bytes: 0,
    };
    ApplicationAnalysis {
        flow: 0,
        direction: usize::from(role == Role::Response),
        protocol: "modbus",
        data: ApplicationData::Modbus(modbus::decode(&input, role, &Limits::default()).unwrap()),
    }
}

#[test]
fn modbus_transaction_candidates_separate_capture_identity_from_flow_numbers() {
    let request_a = application(Role::Request, [7; 32]);
    let response_a = application(Role::Response, [7; 32]);
    let request_b = application(Role::Request, [8; 32]);
    let response_b = application(Role::Response, [8; 32]);
    let cross = correlate::transactions(
        &[request_a.clone(), response_b.clone()],
        &Limits::default(),
        correlate::BoundaryEvidence::AttestedByCaller,
    )
    .unwrap();
    assert_eq!(cross.len(), 2);
    assert!(cross
        .iter()
        .all(|row| row.verdict != pcap_evidence::correlate::Verdict::Pair));
    let same = correlate::transactions(
        &[request_a, response_a, request_b, response_b],
        &Limits::default(),
        correlate::BoundaryEvidence::AttestedByCaller,
    )
    .unwrap();
    assert_eq!(same.len(), 2);
    assert!(same
        .iter()
        .all(|row| row.verdict == pcap_evidence::correlate::Verdict::Pair));
}

#[test]
fn mixed_modbus_capture_scope_is_unclassified() {
    // A message's capture scope comes from its bytes' sources; one whose bytes
    // come from two captures has none. (A message with no source bytes cannot
    // be built: `ModbusMessage::from_adu` needs a complete frame.)
    {
        let mut request = application(Role::Request, [7; 32]);
        let ApplicationData::Modbus(result) = &mut request.data else {
            unreachable!()
        };
        let original = result.messages[0].raw().data().to_vec();
        let mut raw = EvidenceBytes::default();
        raw.append(&source(&original[..8], [7; 32], 1), 64).unwrap();
        raw.append(&source(&original[8..], [8; 32], 2), 64).unwrap();
        result.messages[0] = modbus::ModbusMessage::from_adu(raw, Role::Request, 0, true).unwrap();
        let rows = correlate::transactions(
            &[request, application(Role::Response, [7; 32])],
            &Limits::default(),
            correlate::BoundaryEvidence::AttestedByCaller,
        )
        .unwrap();
        assert!(rows
            .iter()
            .all(|row| row.verdict != pcap_evidence::correlate::Verdict::Pair));
        assert!(rows
            .iter()
            .any(|row| row.verdict.reason() == "modbus_transaction_capture_scope_invalid"));
    }
}

#[test]
fn modbus_pairing_requires_consistent_application_metadata() {
    let request = application(Role::Request, [7; 32]);
    let response = application(Role::Response, [7; 32]);
    for direction in [0, 1] {
        let mut request = request.clone();
        let mut response = response.clone();
        request.direction = direction;
        response.direction = 1 - direction;
        let valid = correlate::transactions(
            &[request.clone(), response.clone()],
            &Limits::default(),
            pcap_evidence::correlate::BoundaryEvidence::AttestedByCaller,
        )
        .unwrap();
        assert_eq!(valid[0].verdict, pcap_evidence::correlate::Verdict::Pair);
        response.direction = direction;
        let same = correlate::transactions(
            &[request, response],
            &Limits::default(),
            pcap_evidence::correlate::BoundaryEvidence::AttestedByCaller,
        )
        .unwrap();
        assert_eq!(same[0].verdict.status().as_str(), "ambiguous");
        assert_eq!(
            same[0].verdict.reason(),
            "request_response_capture_directions_not_opposite"
        );
    }
    for request_side in [false, true] {
        for wrong_protocol in [false, true] {
            let mut pair = [request.clone(), response.clone()];
            let invalid = &mut pair[usize::from(!request_side)];
            if wrong_protocol {
                invalid.protocol = "dnp3";
            } else {
                invalid.direction = 2;
            }
            let rows = correlate::transactions(
                &pair,
                &Limits::default(),
                pcap_evidence::correlate::BoundaryEvidence::AttestedByCaller,
            )
            .unwrap();
            assert!(rows
                .iter()
                .all(|row| row.verdict != pcap_evidence::correlate::Verdict::Pair));
            assert!(rows
                .iter()
                .any(|row| row.verdict.status().as_str() == "unsupported"));
        }
    }
}
