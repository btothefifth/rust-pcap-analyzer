//! Fixed independent wire fixtures and genuinely invalid decoded evidence. Forged
//! decoder fields are compile errors; see `pcap_evidence_protocols::dnp3::opacity`.
//! These tests do not use the candidate implementation to compute expected keys.
use pcap_evidence::{
    correlate::{self, Dnp3ConfirmationCandidate, FragmentRef},
    engine::{self, ApplicationAnalysis, ApplicationData, Config},
    report,
};
use pcap_evidence_core::{
    json::Json,
    provenance::{EvidenceBytes, PacketId, SourceSpan},
    sha256,
    tcp::{StreamChunk, StreamResult},
    ErrorCode, Limits,
};
use pcap_evidence_protocols::dnp3::workflow;
use pcap_evidence_protocols::dnp3::{self, Dnp3Result};
use pcap_evidence_protocols::report as semantics;
use pcap_evidence_testkit::{cli, dnp3::link_frame, hex, json, scratch};

/// The synthetic applications have no reconstructed flows; their fixtures
/// start at a verified boundary without transport loss.
const ATTESTED: correlate::BoundaryEvidence<'static> =
    correlate::BoundaryEvidence::AttestedByCaller;
const WIRES: &str = include_str!("../fixtures/dnp3_confirmations.hex");
fn wire(name: &str) -> Vec<u8> {
    hex::decode(
        WIRES
            .lines()
            .find_map(|line| {
                let mut words = line.split_whitespace();
                (words.next() == Some(name)).then(|| words.next().unwrap())
            })
            .unwrap(),
    )
}
fn id(frame: u64) -> PacketId {
    PacketId {
        capture: [42; 32],
        frame,
        record_offset: frame * 100,
    }
}
fn app_at(names: &[&str], direction: usize, first_frame: u64, flow: usize) -> ApplicationAnalysis {
    let mut raw = EvidenceBytes::default();
    for (i, name) in names.iter().enumerate() {
        raw.append(
            &EvidenceBytes::from_packet(&wire(name), id(first_frame + i as u64), 54),
            1024 * 1024,
        )
        .unwrap();
    }
    let stream = StreamResult {
        base_sequence: Some(1000),
        anchored: true,
        chunks: vec![StreamChunk {
            offset: 0,
            bytes: raw,
        }],
        gaps: Vec::new(),
        conflicts: Vec::new(),
        duplicate_observed_bytes: 0,
    };
    ApplicationAnalysis {
        flow,
        direction,
        protocol: "dnp3",
        data: ApplicationData::Dnp3(dnp3::decode(&stream, &Limits::default()).unwrap()),
    }
}
fn app(names: &[&str], direction: usize) -> ApplicationAnalysis {
    app_at(names, direction, if direction == 0 { 10 } else { 20 }, 0)
}
fn data(a: &ApplicationAnalysis) -> &Dnp3Result {
    let ApplicationData::Dnp3(result) = &a.data else {
        panic!("DNP3 fixture")
    };
    result
}
fn pair() -> Vec<ApplicationAnalysis> {
    vec![
        app(&["solicited_confirm"], 0),
        app(&["solicited_target"], 1),
    ]
}
fn candidates(apps: &[ApplicationAnalysis]) -> Vec<Dnp3ConfirmationCandidate> {
    correlate::dnp3_confirmation_candidates(apps, &Limits::default(), ATTESTED).unwrap()
}
fn no_candidate(rows: &[Dnp3ConfirmationCandidate]) {
    assert!(rows
        .iter()
        .all(|r| r.verdict.status().as_str() != "candidate"));
}
fn capture() -> Vec<u8> {
    let text = include_str!("../fixtures/dnp3_confirmations_capture.hex");
    hex::decode(
        text.lines()
            .find(|line| !line.starts_with('#') && !line.is_empty())
            .unwrap(),
    )
}
fn field<'a>(json: &'a Json, key: &str) -> &'a Json {
    let Json::Object(fields) = json else {
        panic!("expected object")
    };
    &fields.iter().find(|(name, _)| *name == key).unwrap().1
}
fn array(json: &Json) -> &[Json] {
    let Json::Array(items) = json else {
        panic!("expected array")
    };
    items
}

#[test]
fn solicited_candidate_has_exact_fragment_and_crc_checked_header_witnesses() {
    let rows = candidates(&pair());
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.verdict.status().as_str(), "candidate");
    assert_eq!(
        row.verdict.reason(),
        "unique_verified_fragment_identifiers_not_receipt_or_causality"
    );
    assert_eq!(row.flow, 0);
    assert_eq!(row.confirms.len(), 1);
    assert_eq!(row.targets.len(), 1);
    assert_eq!(
        row.confirms[0].reference,
        FragmentRef {
            application: 0,
            fragment: 0
        }
    );
    assert_eq!(
        row.targets[0].reference,
        FragmentRef {
            application: 1,
            fragment: 0
        }
    );
    let confirm = &row.confirms[0].witness;
    let target = &row.targets[0].witness;
    assert_eq!((confirm.source(), confirm.destination()), (1, 1024));
    assert_eq!((target.source(), target.destination()), (1024, 1));
    assert!(confirm.link_direction());
    assert!(!target.link_direction());
    assert_eq!(confirm.header_bytes().data(), &[0xc5, 0]);
    assert_eq!(target.header_bytes().data(), &[0xe5, 0x81, 0, 0]);
    assert_eq!(confirm.header().sequence(), 5);
    assert!(!confirm.header().confirm_requested());
    assert!(!confirm.header().unsolicited());
    assert!(target.header().confirm_requested());
    assert_eq!(
        confirm.header_bytes().spans(),
        &[SourceSpan {
            start: 0,
            end: 2,
            packet: id(10),
            packet_start: 65,
        }]
    );
    assert_eq!(
        target.header_bytes().spans(),
        &[SourceSpan {
            start: 0,
            end: 4,
            packet: id(20),
            packet_start: 65,
        }]
    );
    assert_eq!(confirm.packets(), vec![id(10)]);
    assert_eq!(target.packets(), vec![id(20)]);
    assert_eq!(
        confirm.links()[0].header().data(),
        &hex::decode("056408c4000401009a19")
    );
    assert_eq!(
        target.links()[0].header().data(),
        &hex::decode("05640a44010000046788")
    );
    assert_eq!(confirm.links()[0].header().spans()[0].packet_start, 54);
    assert_eq!(
        confirm.links()[0].transport_header().spans()[0].packet_start,
        64
    );
    assert_eq!(confirm.links()[0].transport_header().data(), &[0xc0]);
    assert_eq!(
        sha256::hex(&confirm.links()[0].frame_sha256()),
        "e7649410719699401bdec5959d3f8f3dce8cbe010b6f9dc10f040ed862c14cda"
    );
    assert_eq!(
        sha256::hex(&target.links()[0].frame_sha256()),
        "4d97abd4e5103d92ed4f68c269cc063a32cdbd9d129001e067670806596ad698"
    );
    assert!(row.error.is_none());
}

#[test]
fn unsolicited_confirm_pairs_only_inside_its_separate_namespace() {
    let apps = vec![
        app(&["solicited_confirm", "unsolicited_confirm"], 0),
        app(&["solicited_target", "unsolicited_target"], 1),
    ];
    let rows = candidates(&apps);
    assert_eq!(rows.len(), 2);
    for (i, row) in rows.iter().enumerate() {
        assert_eq!(row.verdict.status().as_str(), "candidate");
        assert_eq!(row.confirms[0].witness.header().unsolicited(), i == 1);
        assert_eq!(row.targets[0].witness.header().unsolicited(), i == 1);
        assert_eq!(
            row.targets[0].witness.header().function(),
            if i == 1 { 0x82 } else { 0x81 }
        );
    }
}

#[test]
fn unmatched_confirm_is_retained_and_legacy_transaction_output_is_unchanged() {
    let apps = [app(&["solicited_confirm"], 0)];
    let rows = candidates(&apps);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].verdict.status().as_str(), "incomplete");
    assert_eq!(rows[0].confirms.len(), 1);
    assert!(rows[0].targets.is_empty());
    let old = correlate::transactions(
        &apps,
        &Limits::default(),
        correlate::BoundaryEvidence::AttestedByCaller,
    )
    .unwrap();
    assert_eq!(old.len(), 1);
    assert_eq!(old[0].verdict.status().as_str(), "observed");
    assert_eq!(
        old[0].verdict.reason(),
        "fragment_confirmation_observed_pairing_not_implemented"
    );
}

#[test]
fn equal_not_reversed_addresses_and_other_flows_do_not_match() {
    for target in [
        app(&["target_unreversed"], 1),
        app_at(&["solicited_target"], 1, 20, 1),
    ] {
        let rows = candidates(&[app(&["solicited_confirm"], 0), target]);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].verdict.status().as_str(), "incomplete");
        assert!(rows[0].targets.is_empty());
    }
}

#[test]
fn same_capture_direction_or_same_link_dir_is_not_a_candidate() {
    for (target, reason) in [
        (
            app_at(&["solicited_target"], 0, 20, 0),
            "captured_application_directions_not_opposite",
        ),
        (app(&["target_same_dir"], 1), "link_dir_not_opposite"),
    ] {
        let rows = candidates(&[app(&["solicited_confirm"], 0), target]);
        assert_eq!(rows[0].verdict.status().as_str(), "incomplete");
        assert!(rows[0].targets.is_empty());
        assert_eq!(rows[0].excluded_targets[0].reason, reason);
    }
}

#[test]
fn observed_opposite_dir_is_used_without_inventing_a_role_mapping() {
    let rows = candidates(&[
        app(&["confirm_inverse_dir"], 0),
        app(&["target_same_dir"], 1),
    ]);
    assert_eq!(rows[0].verdict.status().as_str(), "candidate");
    assert!(!rows[0].confirms[0].witness.link_direction());
    assert!(rows[0].targets[0].witness.link_direction());
}

#[test]
fn target_without_con_is_excluded_not_promoted() {
    let rows = candidates(&[app(&["solicited_confirm"], 0), app(&["target_no_con"], 1)]);
    assert_eq!(rows[0].verdict.status().as_str(), "incomplete");
    assert_eq!(
        rows[0].excluded_targets[0].reason,
        "target_does_not_request_confirmation"
    );
    assert!(!rows[0].excluded_targets[0]
        .fragment
        .witness
        .header()
        .confirm_requested());
}

#[test]
fn sequence_and_uns_namespace_mismatches_remain_unmatched() {
    for (confirm, target) in [
        ("solicited_confirm", "target_sequence6"),
        ("solicited_confirm", "unsolicited_target"),
        ("unsolicited_confirm", "solicited_target"),
    ] {
        let rows = candidates(&[app(&[confirm], 0), app(&[target], 1)]);
        assert_eq!(rows[0].verdict.status().as_str(), "incomplete");
        assert!(rows[0].targets.is_empty());
    }
}

#[test]
fn duplicate_targets_are_all_retained_without_selecting_one() {
    let rows = candidates(&[
        app(&["solicited_confirm"], 0),
        app(&["solicited_target", "solicited_target"], 1),
    ]);
    assert_eq!(rows[0].verdict.status().as_str(), "ambiguous");
    assert_eq!(
        rows[0].verdict.reason(),
        "duplicate_or_reused_response_identifier"
    );
    assert_eq!(rows[0].targets.len(), 2);
    assert_eq!(rows[0].targets[0].witness.packets(), vec![id(20)]);
    assert_eq!(rows[0].targets[1].witness.packets(), vec![id(21)]);
}

#[test]
fn duplicate_confirms_remain_ambiguous_even_without_a_target() {
    for with_target in [false, true] {
        let mut apps = vec![app(&["solicited_confirm", "solicited_confirm"], 0)];
        if with_target {
            apps.push(app(&["solicited_target"], 1));
        }
        let rows = candidates(&apps);
        assert_eq!(rows[0].verdict.status().as_str(), "ambiguous");
        assert_eq!(
            rows[0].verdict.reason(),
            "duplicate_or_reused_confirmation_identifier"
        );
        assert_eq!(rows[0].confirms.len(), 2);
    }
}

#[test]
fn conflicting_con_or_direction_headers_cannot_make_a_unique_target_win() {
    for extra in ["target_no_con", "target_same_dir"] {
        let rows = candidates(&[
            app(&["solicited_confirm"], 0),
            app(&["solicited_target", extra], 1),
        ]);
        assert_eq!(rows[0].verdict.status().as_str(), "ambiguous");
        assert_eq!(rows[0].targets.len(), 1);
        assert_eq!(rows[0].excluded_targets.len(), 1);
    }
}

#[test]
fn multiple_outstations_remain_separate() {
    let rows = candidates(&[
        app(&["solicited_confirm", "confirm_other_outstation"], 0),
        app(&["target_other_outstation", "solicited_target"], 1),
    ]);
    assert_eq!(rows.len(), 2);
    for row in rows {
        assert_eq!(row.verdict.status().as_str(), "candidate");
        assert_eq!(
            row.confirms[0].witness.destination(),
            row.targets[0].witness.source()
        );
    }
}

#[test]
fn confirmation_targets_one_application_fragment_not_the_message_first_sequence() {
    let apps = [
        app(&["confirm_0"], 0),
        app(&["target_first_15", "target_final_0"], 1),
    ];
    let result = data(&apps[1]);
    assert_eq!(result.messages().len(), 1);
    assert!(result.messages()[0].complete());
    assert_eq!(result.messages()[0].first_sequence(), 15);
    assert_eq!(result.fragments().len(), 2);
    let rows = candidates(&apps);
    assert_eq!(rows[0].verdict.status().as_str(), "candidate");
    assert_eq!(rows[0].targets[0].reference.fragment, 1);
    assert_eq!(rows[0].targets[0].witness.header().sequence(), 0);
    assert_eq!(
        rows[0].targets[0].witness.header_bytes().data(),
        &[0x60, 0x81, 0, 0]
    );
    assert_eq!(rows[0].targets[0].witness.packets(), vec![id(21)]);
    for fragment in result.fragments() {
        let json = json::document(
            pcap_evidence_protocols::dnp3::objects::fragment_json(
                fragment,
                semantics::Limits::default(),
            )
            .encode(),
        );
        assert!(json.any_member("status", "incomplete"));
        assert!(!json.any_member("kind", "object_value"));
    }
}

#[test]
fn a_transport_complete_target_does_not_require_a_complete_application_message() {
    for (target, confirm) in [
        ("target_first_15", "confirm_15"),
        ("target_final_0", "confirm_0"),
    ] {
        let apps = [app(&[confirm], 0), app(&[target], 1)];
        assert!(data(&apps[1]).messages().iter().all(|m| !m.complete()));
        let rows = candidates(&apps);
        assert_eq!(rows[0].verdict.status().as_str(), "candidate");
        assert_eq!(rows[0].targets[0].reference.fragment, 0);
    }
}

#[test]
fn sequence_rollover_is_not_an_invented_transaction_epoch() {
    let rows = candidates(&[
        app(&["confirm_15", "confirm_0", "confirm_15"], 0),
        app(
            &[
                "target_complete_15",
                "target_complete_0",
                "target_complete_15",
            ],
            1,
        ),
    ]);
    assert_eq!(rows.len(), 2);
    let zero = rows
        .iter()
        .find(|r| r.confirms[0].witness.header().sequence() == 0)
        .unwrap();
    let fifteen = rows
        .iter()
        .find(|r| r.confirms[0].witness.header().sequence() == 15)
        .unwrap();
    assert_eq!(zero.verdict.status().as_str(), "candidate");
    assert_eq!(fifteen.verdict.status().as_str(), "ambiguous");
    assert_eq!(fifteen.confirms.len(), 2);
    assert_eq!(fifteen.targets.len(), 2);
}

#[test]
fn malformed_confirm_controls_broadcast_and_bad_uns_remain_unclassified() {
    for bad in [
        "confirm_con_set",
        "confirm_nonfinal",
        "confirm_trailing_body",
        "confirm_broadcast",
    ] {
        let rows = candidates(&[app(&[bad], 0), app(&["solicited_target"], 1)]);
        no_candidate(&rows);
        assert!(
            rows.iter()
                .any(|r| r.verdict.status().as_str() == "unsupported"),
            "{bad}"
        );
    }
    let rows = candidates(&[app(&["solicited_confirm"], 0), app(&["target_bad_uns"], 1)]);
    no_candidate(&rows);
    assert!(rows
        .iter()
        .any(|r| r.verdict.reason() == "dnp3_application_control_function_conflict"));
}

#[test]
fn truncated_wire_prefixes_decode_to_no_witness_and_no_candidate() {
    // Forged truncated `raw` fields are compile errors (`dnp3::opacity`); a
    // capture that genuinely carries only a prefix must not yield a witness.
    for participant in 0..2 {
        let name = ["solicited_confirm", "solicited_target"][participant];
        let full = wire(name);
        for n in 0..full.len() {
            let raw = EvidenceBytes::from_packet(&full[..n], id(40), 54);
            let stream = StreamResult {
                base_sequence: Some(1000),
                anchored: true,
                chunks: vec![StreamChunk {
                    offset: 0,
                    bytes: raw,
                }],
                gaps: vec![],
                conflicts: vec![],
                duplicate_observed_bytes: 0,
            };
            let mut apps = pair();
            apps[participant].data =
                ApplicationData::Dnp3(dnp3::decode(&stream, &Limits::default()).unwrap());
            assert!(
                data(&apps[participant]).fragments().is_empty(),
                "{name}/{n}"
            );
            no_candidate(&candidates(&apps));
        }
    }
}

#[test]
fn transport_wrap_and_reordered_duplicates_preserve_selected_header_and_all_packets() {
    let apps = [
        app(&["solicited_confirm"], 0),
        app(
            &[
                "transport_first",
                "transport_middle",
                "transport_first",
                "transport_final",
            ],
            1,
        ),
    ];
    let rows = candidates(&apps);
    assert_eq!(rows[0].verdict.status().as_str(), "candidate");
    let w = &rows[0].targets[0].witness;
    assert_eq!(w.header_bytes().data(), &[0xe5, 0x81, 0, 0]);
    assert_eq!(w.packets(), vec![id(20), id(21), id(22), id(23)]);
    assert_eq!(w.links().len(), 4);
    assert_eq!(
        w.header_bytes().spans(),
        &[
            SourceSpan {
                start: 0,
                end: 2,
                packet: id(20),
                packet_start: 65
            },
            SourceSpan {
                start: 2,
                end: 3,
                packet: id(21),
                packet_start: 65
            },
            SourceSpan {
                start: 3,
                end: 4,
                packet: id(23),
                packet_start: 65
            },
        ]
    );
    assert!(data(&apps[1])
        .issues()
        .iter()
        .any(|i| i.code == "reordered_duplicate_dnp3_transport_segment"));
}

#[test]
fn missing_or_conflicting_transport_bytes_never_create_a_target() {
    for parts in [
        vec!["transport_first", "transport_final"],
        vec![
            "transport_first",
            "transport_middle",
            "transport_middle_conflict",
            "transport_final",
        ],
    ] {
        let apps = [app(&["solicited_confirm"], 0), app(&parts, 1)];
        assert!(data(&apps[1]).fragments().is_empty());
        assert!(!data(&apps[1]).issues().is_empty());
        let rows = candidates(&apps);
        assert_eq!(rows[0].verdict.status().as_str(), "incomplete");
    }
}

#[test]
fn invalid_witness_taints_only_its_flow_without_using_its_forged_key() {
    let mut apps = pair();
    // UNS on a solicited response is a genuine application-control conflict,
    // so this target has no verified identifier to choose a bucket with.
    apps.push(app_at(&["target_bad_uns"], 1, 30, 0));
    let rows = candidates(&apps);
    no_candidate(&rows);
    assert!(rows
        .iter()
        .any(|r| r.verdict.status().as_str() == "ambiguous"));
    apps[2].flow = 1;
    let rows = candidates(&apps);
    assert!(rows
        .iter()
        .any(|r| r.flow == 0 && r.verdict.status().as_str() == "candidate"));
    assert!(rows
        .iter()
        .any(|r| r.flow == 1 && r.verdict.status().as_str() == "unsupported"));
}

#[test]
fn unsupported_secure_context_is_not_silently_removed_from_the_identifier_pool() {
    let mut apps = pair();
    apps.push(app_at(&["secure_function"], 1, 30, 0));
    let rows = candidates(&apps);
    no_candidate(&rows);
    assert!(rows
        .iter()
        .any(|r| r.verdict.reason() == "dnp3_authentication_workflow_opaque"));
}

#[test]
fn object_payload_does_not_become_a_decoded_value_through_confirmation_correlation() {
    let apps = [
        app(&["solicited_confirm"], 0),
        app(&["target_unknown_objects"], 1),
    ];
    let rows = candidates(&apps);
    assert_eq!(rows[0].verdict.status().as_str(), "candidate");
    assert_eq!(
        rows[0].targets[0].witness.header_bytes().data(),
        &[0xe5, 0x81, 0, 0]
    );
    let objects = json::document(
        pcap_evidence_protocols::dnp3::objects::fragment_json(
            &data(&apps[1]).fragments()[0],
            semantics::Limits::default(),
        )
        .encode(),
    );
    assert!(!objects.any_member("kind", "object_value"));
}

#[test]
fn fcb_and_fcv_do_not_select_a_partner_or_infer_link_state() {
    for (confirm, target) in [
        ("confirm_fcb", "target_fcb"),
        ("confirm_link_confirmed", "target_link_confirmed"),
    ] {
        let rows = candidates(&[app(&[confirm], 0), app(&[target], 1)]);
        assert_eq!(rows[0].verdict.status().as_str(), "candidate");
    }
}

#[test]
fn invalid_capture_direction_and_outer_protocol_label_are_explicit() {
    for direction in [2, usize::MAX] {
        let mut apps = pair();
        apps[0].direction = direction;
        let rows = candidates(&apps);
        no_candidate(&rows);
        assert!(rows
            .iter()
            .any(|r| r.verdict.reason() == "dnp3_confirmation_application_scope_invalid"));
    }
    let mut apps = pair();
    apps[1].protocol = "modbus";
    no_candidate(&candidates(&apps));
}

#[test]
fn the_same_numeric_flow_from_different_captures_cannot_pair() {
    let mut apps = pair();
    // Re-decode a genuinely internally-consistent target from a different capture.
    let raw = EvidenceBytes::from_packet(
        &wire("solicited_target"),
        PacketId {
            capture: [43; 32],
            ..id(20)
        },
        54,
    );
    let stream = StreamResult {
        base_sequence: Some(1000),
        anchored: true,
        chunks: vec![StreamChunk {
            offset: 0,
            bytes: raw,
        }],
        gaps: vec![],
        conflicts: vec![],
        duplicate_observed_bytes: 0,
    };
    apps[1].data = ApplicationData::Dnp3(dnp3::decode(&stream, &Limits::default()).unwrap());
    let rows = candidates(&apps);
    assert_eq!(rows[0].verdict.status().as_str(), "incomplete");
}

#[test]
fn budget_exhaustion_is_typed_and_never_returns_partial_candidates() {
    for limits in [
        Limits {
            max_correlation_checks: 1,
            ..Limits::default()
        },
        Limits {
            max_protocol_messages: 1,
            ..Limits::default()
        },
        Limits {
            max_application_bytes: 1,
            ..Limits::default()
        },
    ] {
        assert_eq!(
            correlate::dnp3_confirmation_candidates(&pair(), &limits, ATTESTED)
                .unwrap_err()
                .code,
            ErrorCode::LimitExceeded
        );
    }
    let apps = pair();
    let d = data(&apps[0]);
    let mut work = usize::MAX;
    assert_eq!(
        workflow::fragment_witness(d, 0, &Limits::default(), &mut work)
            .unwrap_err()
            .code,
        ErrorCode::LimitExceeded
    );
}

#[test]
fn all_budget_values_below_the_first_success_are_explicit_limits() {
    let apps = pair();
    let first = (1..4096)
        .find(|&n| {
            let limits = Limits {
                max_correlation_checks: n,
                ..Limits::default()
            };
            match correlate::dnp3_confirmation_candidates(&apps, &limits, ATTESTED) {
                Ok(rows) => {
                    assert_eq!(rows[0].verdict.status().as_str(), "candidate");
                    true
                }
                Err(error) => {
                    assert_eq!(error.code, ErrorCode::LimitExceeded);
                    false
                }
            }
        })
        .expect("small fixed fixture must fit a small bounded query");
    assert!(first > 32);
}

#[test]
fn the_adapter_refuses_more_applications_than_checks_with_the_correlators_error() {
    // The correlator charges one check per application first; the adapter
    // refuses before building one input per application, with the same error.
    let apps = pair();
    for checks in [0, apps.len() - 1, apps.len()] {
        let limits = Limits {
            max_correlation_checks: checks,
            ..Limits::default()
        };
        let error = correlate::dnp3_confirmation_candidates(&apps, &limits, ATTESTED).unwrap_err();
        assert_eq!(error.code, ErrorCode::LimitExceeded);
        // With exactly one check per application the adapter proceeds and the
        // first fragment's witness check exhausts the budget instead.
        let field = if checks < apps.len() {
            "dnp3_confirmation_correlation_work"
        } else {
            "dnp3_correlation_work"
        };
        assert_eq!(error.field, field);
    }
}

#[test]
fn response_only_and_unrelated_read_do_not_create_confirmation_rows() {
    assert!(candidates(&[app(&["solicited_target"], 1), app(&["read_unrelated"], 0)]).is_empty());
    assert!(candidates(&[]).is_empty());
}

#[test]
fn application_list_order_does_not_change_candidate_selection() {
    let mut apps = pair();
    let a = candidates(&apps);
    apps.reverse();
    let b = candidates(&apps);
    assert_eq!(
        a[0].verdict.status().as_str(),
        b[0].verdict.status().as_str()
    );
    assert_eq!(a[0].confirms[0].witness, b[0].confirms[0].witness);
    assert_eq!(a[0].targets[0].witness, b[0].targets[0].witness);
    assert_eq!(b[0].confirms[0].reference.application, 1);
}

#[test]
fn fixed_capture_reaches_engine_and_deterministic_root_json_with_exact_timestamps() {
    let input = capture();
    assert_eq!(
        sha256::hex(&sha256::digest(&input)),
        "12b5d3ee1f979749a4c52c20fc5962b83410d9ddf6287d2e360d1637ef32fe92"
    );
    let a = engine::analyze(&input, Config::default()).unwrap();
    let b = engine::analyze(&input, Config::default()).unwrap();
    assert!(a.dnp3_confirmation_error.is_none());
    assert_eq!(a.dnp3_confirmation_candidates.len(), 1);
    let row = &a.dnp3_confirmation_candidates[0];
    assert_eq!(row.verdict.status().as_str(), "candidate");
    assert_eq!(row.targets[0].witness.packets()[0].frame, 4);
    assert_eq!(row.confirms[0].witness.packets()[0].frame, 5);
    assert_eq!(row.targets[0].witness.packets()[0].record_offset, 234);
    assert_eq!(row.confirms[0].witness.packets()[0].record_offset, 321);
    assert_eq!(
        row.confirms[0].witness.header_bytes().spans()[0].packet_start,
        65
    );
    assert_eq!(a.packets[3].metadata.timestamp.unwrap().ticks, 4_000_000);
    assert_eq!(a.packets[4].metadata.timestamp.unwrap().ticks, 5_000_000);
    assert!(a
        .transactions
        .iter()
        .any(|t| t.verdict.status().as_str() == "observed"
            && t.verdict.reason() == "fragment_confirmation_observed_pairing_not_implemented"));
    let json = report::analysis(&a, false);
    assert_eq!(json, report::analysis(&b, false));
    let encoded = json::document(json.encode());
    assert!(encoded.any_member("hex", "c500"));
    assert!(encoded.any_member("hex", "e5810000"));
    let item = &array(field(&json, "dnp3_confirmation_candidates"))[0];
    assert_eq!(field(item, "acceptance_established"), &Json::Bool(false));
    assert_eq!(field(item, "device_effect_established"), &Json::Bool(false));
    assert_eq!(
        field(item, "normative_conformance_certified"),
        &Json::Bool(false)
    );
    assert_eq!(field(&json, "dnp3_confirmation_error"), &Json::Null);
    assert!(json.encode_bounded(32).is_err());
}

#[test]
fn timestamps_and_capture_order_are_not_confirmation_matching_inputs() {
    let input = capture();
    let baseline = engine::analyze(&input, Config::default()).unwrap();
    let mut changed = input.clone();
    // Exact record offsets in the independent fixture; only timestamps change.
    changed[234..238].copy_from_slice(&9u32.to_le_bytes());
    changed[321..325].copy_from_slice(&1u32.to_le_bytes());
    let reversed = engine::analyze(&changed, Config::default()).unwrap();
    assert_eq!(
        baseline.dnp3_confirmation_candidates[0]
            .verdict
            .status()
            .as_str(),
        reversed.dnp3_confirmation_candidates[0]
            .verdict
            .status()
            .as_str()
    );
    assert_eq!(
        reversed.dnp3_confirmation_candidates[0]
            .verdict
            .status()
            .as_str(),
        "candidate"
    );
}

#[test]
fn engine_limit_error_is_separate_and_survives_json_projection() {
    let a = engine::analyze(
        &capture(),
        Config {
            limits: Limits {
                max_correlation_checks: 1,
                ..Limits::default()
            },
            ..Config::default()
        },
    )
    .unwrap();
    assert!(a.dnp3_confirmation_candidates.is_empty());
    assert_eq!(
        a.dnp3_confirmation_error.as_ref().unwrap().code,
        ErrorCode::LimitExceeded
    );
    assert!(a.has_diagnostics());
    let json = report::analysis(&a, false);
    assert_eq!(
        field(field(&json, "dnp3_confirmation_error"), "code"),
        &Json::from("limit_exceeded")
    );
}

#[test]
fn real_cli_emits_the_additive_section_without_changing_the_capture() {
    let temp = scratch!("snapshot");
    let path = temp.join("confirmations.pcap");
    let bytes = capture();
    std::fs::write(&path, &bytes).unwrap();
    let output = cli::run(
        env!("CARGO_BIN_EXE_pcap-evidence"),
        [std::ffi::OsStr::new("analyze"), path.as_os_str()],
    );
    output.expect_success();
    let report = json::document(&output.stdout);
    assert_eq!(
        report.str_at("dnp3_confirmation_candidates[0].status"),
        "candidate"
    );
    report.array_at("transaction_candidates");
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
}

fn app_from_capture(name: &str, direction: usize, capture: [u8; 32]) -> ApplicationAnalysis {
    let stream = StreamResult {
        base_sequence: Some(1000),
        anchored: true,
        chunks: vec![StreamChunk {
            offset: 0,
            bytes: EvidenceBytes::from_packet(&wire(name), PacketId { capture, ..id(30) }, 54),
        }],
        gaps: vec![],
        conflicts: vec![],
        duplicate_observed_bytes: 0,
    };
    ApplicationAnalysis {
        flow: 0,
        direction,
        protocol: "dnp3",
        data: ApplicationData::Dnp3(dnp3::decode(&stream, &Limits::default()).unwrap()),
    }
}

#[test]
fn invalid_fragment_taints_only_its_capture_and_numeric_flow() {
    let mut apps = pair();
    apps.push(app_from_capture("target_bad_uns", 1, [43; 32]));
    let rows = candidates(&apps);
    assert_eq!(
        rows.iter()
            .filter(|row| row.verdict.status().as_str() == "candidate")
            .count(),
        1
    );
    assert_eq!(
        rows.iter()
            .filter(|row| row.verdict.status().as_str() == "unsupported")
            .count(),
        1
    );
    assert!(rows
        .iter()
        .find(|row| row.verdict.status().as_str() == "candidate")
        .unwrap()
        .unclassified_fragments
        .is_empty());
}

#[test]
fn invalid_fragment_with_unknown_capture_scope_is_explicit_and_conservative() {
    let mut apps = pair();
    // The transport segments of one target arrive in packets from two captures,
    // so the reassembled fragment has no coherent source scope.
    let mut raw = EvidenceBytes::default();
    for (i, name) in ["transport_first", "transport_middle", "transport_final"]
        .into_iter()
        .enumerate()
    {
        let capture = if i == 0 { [43; 32] } else { [44; 32] };
        let packet = PacketId {
            capture,
            ..id(30 + i as u64)
        };
        raw.append(
            &EvidenceBytes::from_packet(&wire(name), packet, 54),
            1024 * 1024,
        )
        .unwrap();
    }
    let stream = StreamResult {
        base_sequence: Some(1000),
        anchored: true,
        chunks: vec![StreamChunk {
            offset: 0,
            bytes: raw,
        }],
        gaps: vec![],
        conflicts: vec![],
        duplicate_observed_bytes: 0,
    };
    let bad = ApplicationAnalysis {
        flow: 0,
        direction: 1,
        protocol: "dnp3",
        data: ApplicationData::Dnp3(dnp3::decode(&stream, &Limits::default()).unwrap()),
    };
    assert_eq!(data(&bad).fragments().len(), 1);
    assert!(data(&bad).fragments()[0].raw().capture_scope().is_none());
    apps.push(bad);
    let rows = candidates(&apps);
    no_candidate(&rows);
    assert!(rows.iter().any(
        |row| row.verdict.reason() == "unverified_fragment_capture_scope_unknown_in_same_flow"
    ));
    assert!(rows
        .iter()
        .any(|row| row.verdict.status().as_str() == "unsupported" && row.error.is_some()));
}

#[test]
fn without_its_flow_a_confirmation_context_is_ambiguous() {
    let rows = correlate::dnp3_confirmation_candidates(
        &pair(),
        &Limits::default(),
        correlate::BoundaryEvidence::Flows(&[]),
    )
    .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].verdict.status().as_str(), "ambiguous");
    no_candidate(&rows);
}

#[test]
fn a_supplied_flow_counts_only_for_the_application_whose_bytes_it_carried() {
    let analysis = engine::analyze(&capture(), Config::default()).unwrap();
    let own = correlate::dnp3_confirmation_candidates(
        analysis.applications(),
        &Limits::default(),
        correlate::BoundaryEvidence::Flows(analysis.flows()),
    )
    .unwrap();
    assert_eq!(own[0].verdict.status().as_str(), "candidate");
    // The same flow index from another capture (a SYN-anchored flow without
    // loss) is no evidence about these applications' boundary or context.
    let foreign = correlate::dnp3_confirmation_candidates(
        &pair(),
        &Limits::default(),
        correlate::BoundaryEvidence::Flows(analysis.flows()),
    )
    .unwrap();
    assert_eq!(foreign.len(), 1);
    assert_eq!(foreign[0].verdict.status().as_str(), "ambiguous");
    no_candidate(&foreign);
    // Its own applications with the directions swapped are not bound either.
    let swapped: Vec<_> = analysis
        .applications()
        .iter()
        .cloned()
        .map(|mut application| {
            application.direction ^= 1;
            application
        })
        .collect();
    let rows = correlate::dnp3_confirmation_candidates(
        &swapped,
        &Limits::default(),
        correlate::BoundaryEvidence::Flows(analysis.flows()),
    )
    .unwrap();
    no_candidate(&rows);
}

#[test]
fn binding_applications_to_their_flows_counts_against_the_correlation_checks() {
    // Binding reads every carried span and cited packet of each application;
    // that work is charged before the packet sets are built, so the smallest
    // budget that succeeds with flows is larger than with attested boundaries.
    let analysis = engine::analyze(&capture(), Config::default()).unwrap();
    let least = |boundaries: correlate::BoundaryEvidence<'_>, transactions: bool| {
        (0..4096)
            .find(|&n| {
                let limits = Limits {
                    max_correlation_checks: n,
                    ..Limits::default()
                };
                let result = if transactions {
                    correlate::transactions(analysis.applications(), &limits, boundaries).map(drop)
                } else {
                    correlate::dnp3_confirmation_candidates(
                        analysis.applications(),
                        &limits,
                        boundaries,
                    )
                    .map(drop)
                };
                match result {
                    Ok(()) => true,
                    Err(error) => {
                        assert_eq!(error.code, ErrorCode::LimitExceeded);
                        false
                    }
                }
            })
            .expect("a small fixture fits a small budget")
    };
    let flows = correlate::BoundaryEvidence::Flows(analysis.flows());
    assert!(least(flows, false) > least(ATTESTED, false));
    assert!(least(flows, true) > least(ATTESTED, true));
    // One check per application passes the confirmations' precheck; with
    // flows, binding then exhausts it and fails with the binding's error.
    let limits = Limits {
        max_correlation_checks: analysis.applications().len(),
        ..Limits::default()
    };
    let field = |boundaries| {
        correlate::dnp3_confirmation_candidates(analysis.applications(), &limits, boundaries)
            .err()
            .map(|error| error.field)
    };
    assert_eq!(field(flows), Some("dnp3_confirmation_correlation_work"));
    assert_ne!(field(ATTESTED), Some("dnp3_confirmation_correlation_work"));
    let error = correlate::transactions(analysis.applications(), &limits, flows).unwrap_err();
    assert_eq!(error.field, "correlation_checks");
}

/// A packet of a part of a connection that has others before it (`resumes`) or after it.
fn replayed(resumes: bool, continues: bool) -> engine::ReplayFrame {
    engine::ReplayFrame {
        section: 0,
        interface: 0,
        epoch: 0,
        pairing_epoch: 0,
        resumes,
        continues,
        cut: false,
        protocol: Some(pcap_evidence_protocols::ProtocolId::Dnp3),
    }
}

/// A replay whose caller knows the state of the connection before its first packet.
fn resumed(input: &[u8], sequences: [u32; 2]) -> engine::Analysis {
    let start = engine::Start {
        protocol: pcap_evidence_protocols::ProtocolId::Dnp3,
        sequences,
        open: Default::default(),
        reads: Default::default(),
    };
    let replay = engine::Replay {
        frames: &[replayed(true, false); 2],
        start: Some(&start),
    };
    engine::analyze_observing(input, Config::default(), Some(replay), |_, _, _, _| Ok(())).unwrap()
}

/// The sequence number of the TCP segment in the packet record at `offset`.
fn sequence(input: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(input[offset + 54..offset + 58].try_into().unwrap())
}

#[test]
fn a_confirmation_can_belong_to_a_response_before_the_replay() {
    let input = capture();
    let (target, confirm) = (sequence(&input, 234), sequence(&input, 321));
    let size = u32::from_le_bytes(input[329..333].try_into().unwrap()) as usize;
    let later = [&input[..24], &input[234..321 + 16 + size]].concat();
    let analysis = resumed(&later, [confirm, target]);
    assert!(analysis.flows()[0]
        .streams
        .iter()
        .flatten()
        .all(|s| s.anchored));
    let row = &analysis.dnp3_confirmation_candidates[0];
    assert_eq!(row.confirms[0].witness.packets()[0].frame, 2);
    assert_ne!(row.verdict.status().as_str(), "candidate");
    assert_eq!(row.verdict.reason(), "unverified_stream_boundary");
}

/// Where the caller knows that a message begins, bytes that are none are damage.
#[test]
fn damage_at_a_known_start_is_told() {
    use pcap_evidence_testkit::tiny_capture as tiny;
    let target = [&[7; 4][..], &wire("solicited_target")].concat();
    let input = tiny::capture(&[
        tiny::tcp(false, 100, 500, 0x18, &wire("solicited_confirm")),
        tiny::tcp(true, 500, 115, 0x18, &target),
    ]);
    let analysis = resumed(&input, [100, 500]);
    let unread: Vec<_> = analysis
        .applications()
        .iter()
        .map(|a| data(a).unread().to_vec())
        .collect();
    assert_eq!(unread, [vec![], vec![(0, 4)]]);
}

/// The part of a connection lacks the end of a second request, and the answer can be to that one.
/// One byte is enough, although a client that says that nothing follows counts it like one byte too.
#[test]
fn an_answer_can_be_to_a_request_without_its_last_byte() {
    use pcap_evidence_testkit::tiny_capture as tiny;
    let ask = link_frame(0xc4, 10, 1, &[0xc0, 0xc1, 1, 60, 2, 6]);
    let tell = link_frame(
        0x44,
        1,
        10,
        &[0xc0, 0xc1, 129, 0, 0, 30, 2, 0, 0, 0, 1, 7, 0],
    );
    let reason = |second: &[u8], flags: u8, got: u32| {
        let first = 101 + ask.len() as u32;
        let input = tiny::capture(&[
            tiny::tcp(false, 100, 0, 2, &[]),
            tiny::tcp(true, 500, 101, 0x12, &[]),
            tiny::tcp(false, 101, 501, 0x18, &ask),
            tiny::tcp(false, first, 501, flags, second),
            tiny::tcp(true, 501, first + got, 0x18, &tell),
        ]);
        let replay = engine::Replay {
            frames: &[replayed(false, true); 5],
            start: None,
        };
        let found =
            engine::analyze_observing(&input, Config::default(), Some(replay), |_, _, _, _| Ok(()));
        let found = found.unwrap();
        assert_eq!(found.transactions.len(), 1);
        found.transactions[0].verdict.reason()
    };
    let size = ask.len();
    for lost in [1, 2] {
        let cut = reason(&ask[..size - lost], 0x18, size as u32);
        assert_eq!(cut, "candidate_unverified_boundary", "{lost}");
    }
    // Here the client has nothing more to say, and the capture shows that.
    assert_eq!(reason(&[], 0x11, 1), "matching_identifiers_not_causality");
}

/// The network delivers the server's part of the handshake once more, long after it. By then the
/// server has sent more than a stream can hold, and what it sends now does not fit to that place.
#[test]
fn an_old_handshake_does_not_set_the_place_of_its_sender() {
    use pcap_evidence_testkit::tiny_capture as tiny;
    let ask = link_frame(0xc4, 10, 1, &[0xc0, 0xc1, 1, 60, 2, 6]);
    let answer = [0xc0, 0xc1, 129, 0, 0, 30, 2, 0, 0, 0, 1, 7, 0];
    let tell = link_frame(0x44, 1, 10, &answer);
    let now = 500 + 5_000_000;
    let input = tiny::capture(&[
        tiny::tcp(false, 7000, now, 0x18, &ask),
        tiny::tcp(true, 499, 101, 0x12, &[]),
        tiny::tcp(true, now, 7000 + ask.len() as u32, 0x18, &tell),
    ]);
    let start = engine::Start {
        protocol: pcap_evidence_protocols::ProtocolId::Dnp3,
        sequences: [7000, now],
        open: Default::default(),
        reads: Default::default(),
    };
    let replay = engine::Replay {
        frames: &[replayed(true, false); 3],
        start: Some(&start),
    };
    let observe = |_, _, _, _: &_| Ok(());
    let found =
        engine::analyze_observing(&input, Config::default(), Some(replay), observe).unwrap();
    let reasons = found.transactions.iter().map(|row| row.verdict.reason());
    assert_eq!(
        reasons.collect::<Vec<_>>(),
        ["matching_identifiers_not_causality"]
    );
}
