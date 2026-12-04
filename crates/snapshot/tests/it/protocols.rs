use crate::common;
use common::*;
use pcap_evidence::correlate;
use pcap_evidence::engine::{analyze, ApplicationAnalysis, ApplicationData, Config, Disposition};
use pcap_evidence_core::tcp::{OverlapPolicy, StreamAssembler};
use pcap_evidence_core::{ErrorCode, Limits};
use pcap_evidence_protocols::dnp3::{self, MessageClass};
use pcap_evidence_protocols::modbus::{self, Role};
use pcap_evidence_testkit::dnp3::{crc as independent_crc, user_data_frame as dnp_frame};

#[test]
fn dnp_crc_matches_external_check_vector() {
    assert_eq!(dnp3::crc16_dnp(b"123456789"), 0xea82);
}
#[test]
fn dnp_function_catalog_names_non_secure_and_auth_boundaries() {
    assert_eq!(dnp3::function_code(0x01).as_str(), "read");
    assert_eq!(
        dnp3::function_code(0x06).as_str(),
        "direct_operate_no_response"
    );
    assert_eq!(dnp3::function_code(0x1c).as_str(), "get_file_info");
    assert_eq!(dnp3::function_code(0x20).as_str(), "auth_request");
    assert_eq!(dnp3::function_code(0x83).as_str(), "auth_response");
    assert_eq!(dnp3::function_code(0xfe).as_str(), "unknown");
}
#[test]
fn dnp_link_control_exposes_primary_and_secondary_semantics() {
    let primary = dnp3::link_control(0xf3);
    assert!(primary.direction);
    assert!(primary.primary);
    assert_eq!(primary.fcb, Some(true));
    assert_eq!(primary.fcv, Some(true));
    assert_eq!(primary.dfc, None);
    assert_eq!(primary.reserved, None);
    assert_eq!(primary.function, 3);
    assert_eq!(primary.function_name, "confirmed_user_data");

    let secondary = dnp3::link_control(0x9b);
    assert!(secondary.direction);
    assert!(!secondary.primary);
    assert_eq!(secondary.fcb, None);
    assert_eq!(secondary.fcv, None);
    assert_eq!(secondary.dfc, Some(true));
    assert_eq!(secondary.reserved, Some(false));
    assert_eq!(secondary.function, 11);
    assert_eq!(secondary.function_name, "link_status");
    assert_eq!(
        dnp3::link_control(0x8f).function_name,
        "link_service_not_implemented"
    );
}
#[test]
fn dnp_transport_sequence_63_to_0_reassembles() {
    let parsed = dnp3::decode(
        &stream(&fixture("dnp3_transport_wrap.bin")),
        &Limits::default(),
    )
    .unwrap();
    assert_eq!(parsed.frames().len(), 2);
    assert_eq!(parsed.fragments().len(), 1);
    assert_eq!(parsed.messages().len(), 1);
    assert_eq!(parsed.messages()[0].objects().data(), &[0x3c, 2, 6]);
    assert!(parsed.messages()[0].complete());
    assert_eq!(parsed.messages()[0].class(), MessageClass::Request);
    assert!(parsed.issues().is_empty());
}
#[test]
fn dnp_application_sequence_15_to_0_keeps_fragment_boundaries() {
    let parsed = dnp3::decode(
        &stream(&fixture("dnp3_application_wrap.bin")),
        &Limits::default(),
    )
    .unwrap();
    assert_eq!(parsed.fragments().len(), 2);
    assert_eq!(parsed.messages().len(), 1);
    assert_eq!(parsed.messages()[0].objects().data(), b"AB");
    assert!(parsed.messages()[0].complete());
    assert_eq!(parsed.messages()[0].first_sequence(), 15);
    assert_eq!(parsed.messages()[0].fragments(), vec![0, 1]);
}
#[test]
fn bad_link_between_application_fragments_cannot_bridge_to_success() {
    let parsed = dnp3::decode(
        &stream(&fixture("dnp3_interrupted.bin")),
        &Limits::default(),
    )
    .unwrap();
    assert!(parsed.messages().iter().all(|m| !m.complete()));
    assert!(parsed.issues().iter().any(|i| i.code == "dnp3_crc_failure"));
    assert!(parsed
        .issues()
        .iter()
        .any(|i| i.code == "dnp3_link_boundary_lost_no_resynchronization"));
    assert!(!parsed
        .issues()
        .iter()
        .any(|i| i.code == "orphan_dnp3_application_fragment"));
}
#[test]
fn tcp_gap_never_crosses_a_dnp_transport_assembly() {
    let data = fixture("dnp3_transport_wrap.bin");
    let (_, first_length) = dnp3::parse_link(&evidence(&data, 1), 0, 0).unwrap();
    let mut s = StreamAssembler::new(Some(1000), Limits::default()).unwrap();
    s.push(1001, evidence(&data[..first_length], 1)).unwrap();
    s.push(
        1002 + first_length as u32,
        evidence(&data[first_length..], 2),
    )
    .unwrap();
    let parsed = dnp3::decode(
        &s.finish(OverlapPolicy::RejectConflict).unwrap(),
        &Limits::default(),
    )
    .unwrap();
    assert!(parsed.messages().is_empty());
    assert!(parsed
        .issues()
        .iter()
        .any(|i| i.code == "incomplete_dnp3_transport_at_gap_or_eof"));
}
#[test]
fn end_to_end_dnp_reorders_tcp_deduplicates_and_separates_unsolicited() {
    let analysis = analyze(&fixture("dnp3_tcp.pcap"), Config::default()).unwrap();
    assert_eq!(analysis.packets.len(), 10);
    assert_eq!(analysis.flows().len(), 1);
    assert!(analysis
        .packets
        .iter()
        .all(|p| matches!(p.disposition, Disposition::Tcp { flow: 0, .. })));
    assert_eq!(analysis.flows()[0].packets.len(), 10);
    assert!(analysis.flows()[0].reconstruction_errors.is_empty());
    let messages: Vec<_> = analysis
        .applications()
        .iter()
        .filter_map(|a| match &a.data {
            ApplicationData::Dnp3(d) => Some(d.messages()),
            _ => None,
        })
        .flatten()
        .collect();
    assert_eq!(messages.len(), 3);
    assert_eq!(
        messages
            .iter()
            .filter(|m| m.class() == MessageClass::Unsolicited)
            .count(),
        1
    );
    assert_eq!(
        messages
            .iter()
            .find(|m| m.class() == MessageClass::Request)
            .unwrap()
            .objects()
            .data(),
        &[0x3c, 2, 6]
    );
    assert_eq!(
        analysis
            .transactions
            .iter()
            .filter(|t| t.verdict == pcap_evidence::correlate::Verdict::Pair)
            .count(),
        1
    );
    assert_eq!(
        analysis
            .transactions
            .iter()
            .filter(|t| t.verdict.reason() == "no_request_required")
            .count(),
        1
    );
}
#[test]
fn crc_failure_report_does_not_reject_unrelated_valid_unsolicited_message() {
    let analysis = analyze(&fixture("dnp3_bad_crc.pcap"), Config::default()).unwrap();
    assert!(analysis.has_diagnostics());
    let mut unsolicited = 0;
    let mut responses = 0;
    for a in analysis.applications() {
        if let ApplicationData::Dnp3(d) = &a.data {
            unsolicited += d
                .messages()
                .iter()
                .filter(|m| m.class() == MessageClass::Unsolicited)
                .count();
            responses += d
                .messages()
                .iter()
                .filter(|m| m.class() == MessageClass::Response)
                .count();
        }
    }
    assert_eq!(unsolicited, 1);
    assert_eq!(responses, 0);
}
#[test]
fn modbus_coalesced_pdus_and_function_shapes() {
    let result = modbus::decode(
        &stream(&fixture("modbus_messages.bin")),
        Role::Request,
        &Limits::default(),
    )
    .unwrap();
    assert_eq!(result.messages.len(), 2);
    assert!(result.issues.is_empty());
    assert_eq!(result.messages[0].transaction(), 42);
    assert_eq!(result.messages[1].transaction(), 43);
    assert!(result
        .messages
        .iter()
        .all(|m| m.shape_valid() && m.boundary_verified()));
}
#[test]
fn modbus_server_initiated_tcp_does_not_invert_protocol_roles() {
    let analysis = analyze(&fixture("modbus_tcp.pcap"), Config::default()).unwrap();
    assert_eq!(analysis.flows().len(), 1);
    let messages: Vec<_> = analysis
        .applications()
        .iter()
        .filter_map(|a| match &a.data {
            ApplicationData::Modbus(m) => Some(&m.messages),
            _ => None,
        })
        .flatten()
        .collect();
    assert_eq!(messages.len(), 2);
    assert_eq!(
        messages
            .iter()
            .filter(|m| m.role() == Role::Request)
            .count(),
        1
    );
    assert_eq!(
        messages
            .iter()
            .filter(|m| m.role() == Role::Response)
            .count(),
        1
    );
    assert_eq!(
        analysis.transactions[0].verdict,
        pcap_evidence::correlate::Verdict::Pair
    );
}
#[test]
fn modbus_inconsistent_mbap_stops_not_speculatively_resynchronizes() {
    let mut bytes = fixture("modbus_messages.bin");
    bytes[4..6].copy_from_slice(&1u16.to_be_bytes());
    let result = modbus::decode(&stream(&bytes), Role::Request, &Limits::default()).unwrap();
    assert!(result.messages.is_empty());
    assert_eq!(result.issues[0].code, "modbus_framing_lost");
}
#[test]
fn modbus_midstream_boundary_is_not_claimed_verified() {
    let mut input = stream(&fixture("modbus_messages.bin"));
    input.anchored_by_syn = false;
    let result = modbus::decode(&input, Role::Request, &Limits::default()).unwrap();
    assert_eq!(result.messages.len(), 2);
    assert!(result.messages.iter().all(|m| !m.boundary_verified()));
}
#[test]
fn end_to_end_fragmentation_keeps_all_packet_dispositions_terminal() {
    let analysis = analyze(&fixture("ipv4_fragments.pcap"), Config::default()).unwrap();
    assert_eq!(analysis.packets.len(), 2);
    assert!(analysis
        .packets
        .iter()
        .all(|p| matches!(p.disposition, Disposition::Udp)));
    assert!(analysis.fragment_notices.is_empty());
    assert_eq!(analysis.packets[0].source, analysis.packets[1].source);
    assert!(analysis.packets[0].source.is_some());
}
#[test]
fn unsupported_link_is_retained_as_evidence_not_dropped() {
    let analysis = analyze(&fixture("unknown_link.pcap"), Config::default()).unwrap();
    assert_eq!(analysis.packets.len(), 1);
    assert!(matches!(
        &analysis.packets[0].disposition,
        Disposition::Rejected {
            reason: "link_decode_rejected",
            error: Some(error),
        } if error.code.as_str() == "unsupported_link"
    ));
    assert!(analysis.has_diagnostics());
}
#[test]
fn independent_tcp_conflict_fixture_reaches_real_pipeline() {
    let analysis = analyze(&fixture("conflicting_tcp.pcap"), Config::default()).unwrap();
    let stream = analysis.flows()[0].streams[0].as_ref().unwrap();
    assert_eq!(stream.chunks[0].bytes.data(), b"abc");
    assert_eq!((stream.conflicts[0].start, stream.conflicts[0].end), (3, 6));
    assert!(analysis.has_diagnostics());
}

#[test]
fn independent_dnp_builder_matches_published_crc_check_value() {
    assert_eq!(independent_crc(b"123456789"), 0xea82);
}

#[test]
fn malformed_modbus_quantities_counts_and_values_are_not_validated() {
    let cases: &[(Role, &[u8])] = &[
        (Role::Request, &[3, 0, 0, 0, 0]),
        (Role::Request, &[3, 0, 0, 0, 126]),
        (Role::Request, &[3, 0xff, 0xff, 0, 2]),
        (Role::Request, &[5, 0, 0, 0x12, 0x34]),
        (Role::Request, &[15, 0, 0, 0, 9, 1, 0xff]),
        (Role::Request, &[16, 0, 0, 0, 2, 2, 0, 0]),
        (Role::Response, &[3, 3, 0, 1, 2]),
        (Role::Response, &[1, 0]),
        (Role::Response, &[0x83, 0]),
    ];
    for (role, pdu) in cases {
        let result = modbus::decode(&stream(&adu(pdu)), *role, &Limits::default()).unwrap();
        assert_eq!(result.messages.len(), 1);
        assert!(!result.messages[0].shape_valid(), "{pdu:?}");
    }
}

#[test]
fn valid_modbus_boundary_quantities_still_pass() {
    for pdu in [
        vec![3, 0, 0, 0, 125],
        vec![3, 0xff, 0xff, 0, 1],
        vec![1, 0, 0, 7, 0xd0],
        vec![5, 0, 0, 0xff, 0],
    ] {
        let result =
            modbus::decode(&stream(&adu(&pdu)), Role::Request, &Limits::default()).unwrap();
        assert!(result.messages[0].shape_valid(), "{pdu:?}");
        assert!(result.issues.is_empty());
    }
}

#[test]
fn modbus_budget_includes_issues_and_messages_before_emitting() {
    let limits = Limits {
        max_protocol_messages: 1,
        ..Limits::default()
    };
    assert!(modbus::decode(&stream(&adu(&[0x41])), Role::Request, &limits).is_err());
    assert!(modbus::decode(&stream(&adu(&[6, 0, 0, 0, 1])), Role::Request, &limits).is_ok());
    let limits = Limits {
        max_protocol_messages: 2,
        ..limits
    };
    let result = modbus::decode(&stream(&adu(&[0x41])), Role::Request, &limits).unwrap();
    assert_eq!(result.messages.len() + result.issues.len(), 2);
}

#[test]
fn modbus_adu_respects_application_byte_limit() {
    let bytes = adu(&[6, 0, 0, 0, 1]);
    assert!(modbus::decode(
        &stream(&bytes),
        Role::Request,
        &Limits {
            max_application_bytes: 11,
            ..Limits::default()
        }
    )
    .is_err());
    assert!(modbus::decode(
        &stream(&bytes),
        Role::Request,
        &Limits {
            max_application_bytes: 12,
            ..Limits::default()
        }
    )
    .is_ok());
}

#[test]
fn modbus_pairing_checks_response_size_not_just_transaction_id() {
    let req = modbus::decode(
        &stream(&adu(&[3, 0, 0, 0, 2])),
        Role::Request,
        &Limits::default(),
    )
    .unwrap();
    let rsp = modbus::decode(
        &stream(&adu(&[3, 2, 0, 1])),
        Role::Response,
        &Limits::default(),
    )
    .unwrap();
    assert!(!modbus::response_matches(
        &req.messages[0],
        &rsp.messages[0]
    ));
    let apps = vec![
        ApplicationAnalysis {
            flow: 0,
            direction: 0,
            protocol: "modbus",
            data: ApplicationData::Modbus(req),
        },
        ApplicationAnalysis {
            flow: 0,
            direction: 1,
            protocol: "modbus",
            data: ApplicationData::Modbus(rsp),
        },
    ];
    assert_eq!(
        correlate::transactions(
            &apps,
            &Limits::default(),
            pcap_evidence::correlate::BoundaryEvidence::AttestedByCaller
        )
        .unwrap()[0]
            .verdict,
        correlate::Verdict::Inconsistent
    );
}

#[test]
fn invalid_modbus_request_does_not_become_a_response_reference() {
    let parsed = modbus::decode(
        &stream(&adu(&[3, 0, 0, 0, 0])),
        Role::Request,
        &Limits::default(),
    )
    .unwrap();
    let apps = [ApplicationAnalysis {
        flow: 0,
        direction: 0,
        protocol: "modbus",
        data: ApplicationData::Modbus(parsed),
    }];
    let transactions = correlate::transactions(
        &apps,
        &Limits::default(),
        correlate::BoundaryEvidence::AttestedByCaller,
    )
    .unwrap();
    assert_eq!(transactions[0].requests.len(), 1);
    assert!(transactions[0].responses.is_empty());
}

#[test]
fn dnp_transport_gap_cannot_bridge_application_fragments() {
    let mut bytes = dnp_frame(&[0xc0, 0x8f, 0x81, 0, 0, b'A'], 2, 1);
    bytes.extend(dnp_frame(&[0x41, 0x40, 0x81], 2, 1));
    bytes.extend(dnp_frame(&[0x83, 0, 0, b'X'], 2, 1)); // missing transport sequence 2
    bytes.extend(dnp_frame(&[0xc4, 0x40, 0x81, 0, 0, b'B'], 2, 1));
    let parsed = dnp3::decode(&stream(&bytes), &Limits::default()).unwrap();
    assert!(parsed.messages().iter().all(|m| !m.complete()));
    assert!(parsed
        .issues()
        .iter()
        .any(|i| i.code == "orphan_dnp3_application_fragment"));
}

#[test]
fn valid_dnp_application_wrap_and_other_address_pair_survive() {
    let mut bytes = dnp_frame(&[0xc0, 0x8f, 0x81, 0, 0, b'A'], 2, 1);
    bytes.extend(dnp_frame(&[0x41, 0x40, 0x81], 4, 3));
    bytes.extend(dnp_frame(&[0x83, 0, 0, b'X'], 4, 3));
    bytes.extend(dnp_frame(&[0xc4, 0x40, 0x81, 0, 0, b'B'], 2, 1));
    let parsed = dnp3::decode(&stream(&bytes), &Limits::default()).unwrap();
    assert!(parsed
        .messages()
        .iter()
        .any(|m| m.complete() && m.objects().data() == b"AB"));
}

#[test]
fn first_dnp_transport_segment_obeys_application_limit() {
    let bytes = dnp_frame(&[0xc0, 0xc0, 0x81, 0, 0, b'A'], 2, 1);
    assert!(dnp3::decode(
        &stream(&bytes),
        &Limits {
            max_application_bytes: 4,
            ..Limits::default()
        }
    )
    .is_err());
    assert!(dnp3::decode(
        &stream(&bytes),
        &Limits {
            max_application_bytes: 5,
            ..Limits::default()
        }
    )
    .is_ok());
}

#[test]
fn dnp_public_stream_offset_overflow_is_typed_not_a_panic() {
    let mut bytes = vec![0];
    bytes.extend(dnp_frame(&[0xc0, 0xc0, 1], 1, 2));
    let error = dnp3::parse_link(&evidence(&bytes, 1), 1, i64::MAX)
        .err()
        .unwrap();
    assert_eq!(error.code, ErrorCode::LimitExceeded);
}

#[test]
fn dnp_reserved_and_unknown_link_controls_remain_explicit_diagnostics() {
    let mut primary = dnp_frame(&[], 1, 2);
    primary[3] = 0xc5; // primary function 5 is outside the defined link catalog
    let primary_crc = independent_crc(&primary[..8]);
    primary[8..10].copy_from_slice(&primary_crc.to_le_bytes());

    let mut secondary = dnp_frame(&[], 2, 1);
    secondary[3] = 0xa2; // secondary reserved bit plus unknown function 2
    let secondary_crc = independent_crc(&secondary[..8]);
    secondary[8..10].copy_from_slice(&secondary_crc.to_le_bytes());

    let mut bytes = primary;
    bytes.extend_from_slice(&secondary);
    let parsed = dnp3::decode(&stream(&bytes), &Limits::default()).unwrap();

    assert_eq!(parsed.frames().len(), 2);
    assert!(parsed
        .issues()
        .iter()
        .any(|issue| issue.code == "dnp3_reserved_link_control_bit"));
    assert_eq!(
        parsed
            .issues()
            .iter()
            .filter(|issue| issue.code == "dnp3_reserved_link_control_bit")
            .count(),
        1
    );
    assert_eq!(
        parsed
            .issues()
            .iter()
            .filter(|issue| issue.code == "unsupported_dnp3_link_function")
            .count(),
        2
    );
    assert!(parsed.messages().is_empty());
}

#[test]
fn valid_modbus_response_matches_but_forged_flags_do_not_authorize_unknown_functions() {
    let req = modbus::decode(
        &stream(&adu(&[3, 0, 0, 0, 2])),
        Role::Request,
        &Limits::default(),
    )
    .unwrap();
    let rsp = modbus::decode(
        &stream(&adu(&[3, 4, 0, 1, 0, 2])),
        Role::Response,
        &Limits::default(),
    )
    .unwrap();
    assert!(modbus::response_matches(&req.messages[0], &rsp.messages[0]));
    let unknown_req =
        modbus::decode(&stream(&adu(&[0x41])), Role::Request, &Limits::default()).unwrap();
    let unknown_rsp = modbus::decode(
        &stream(&adu(&[0xc1, 2])),
        Role::Response,
        &Limits::default(),
    )
    .unwrap();
    // The flags are read-only and fixed by the decoder: an unknown function is
    // never supported, so it never pairs.
    assert!(!unknown_req.messages[0].semantics_supported());
    assert!(!unknown_rsp.messages[0].semantics_supported());
    assert!(!modbus::response_matches(
        &unknown_req.messages[0],
        &unknown_rsp.messages[0]
    ));
    // Another transaction identifier is another frame, decoded from its bytes.
    let mut bytes = req.messages[0].raw().data().to_vec();
    bytes[..2].copy_from_slice(&99u16.to_be_bytes());
    let raw = pcap_evidence_core::provenance::EvidenceBytes::from_packet(
        &bytes,
        req.messages[0].raw().spans()[0].packet,
        54,
    );
    let other = modbus::ModbusMessage::from_adu(raw, Role::Request, 0, true).unwrap();
    assert_eq!(other.transaction(), 99);
    assert!(!modbus::response_matches(&other, &rsp.messages[0]));
}

fn modbus_pdu_parses(snapshot: &pcap_evidence::engine::Analysis) -> usize {
    snapshot
        .applications()
        .iter()
        .map(|application| match &application.data {
            ApplicationData::Modbus(result) => result.stats().pdu_parses,
            _ => 0,
        })
        .sum()
}

/// The grammar runs once per configured role (twice for an unknown role),
/// counted at the grammar itself through decoding, correlation and report
/// rendering, and the reported statistic agrees.
#[test]
fn snapshot_parses_each_configured_role_once() {
    use pcap_evidence_protocols::modbus::instrumentation::take_pdu_parses;
    let capture = include_bytes!("../../../../fixtures/semantics/modbus_fc23_split.pcap");
    take_pdu_parses();
    let snapshot = analyze(capture, Config::default()).unwrap();
    assert!(pcap_evidence::report::analysis(&snapshot, false)
        .encode()
        .contains("read_mapping"));
    assert_eq!(take_pdu_parses(), 2);
    assert_eq!(modbus_pdu_parses(&snapshot), 2);
    let ambiguous = Config {
        modbus_ports: vec![41000, 502],
        ..Config::default()
    };
    let snapshot = analyze(capture, ambiguous).unwrap();
    assert!(pcap_evidence::report::analysis(&snapshot, false)
        .encode()
        .contains("unresolved_role"));
    assert_eq!(take_pdu_parses(), 4);
    assert_eq!(modbus_pdu_parses(&snapshot), 4);
}
