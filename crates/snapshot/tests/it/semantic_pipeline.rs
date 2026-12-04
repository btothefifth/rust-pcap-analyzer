use pcap_evidence::{
    engine::{self, Config},
    report,
};
use pcap_evidence_testkit::json;
fn capture(name: &str) -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/semantics")
            .join(name),
    )
    .unwrap()
}
#[test]
fn snapshot_modbus_semantic_fields_reach_actual_report() {
    let a = engine::analyze(&capture("modbus_bits_valid.pcap"), Config::default()).unwrap();
    assert!(a
        .transactions
        .iter()
        .any(|t| t.verdict == pcap_evidence::correlate::Verdict::Pair));
    let j = report::analysis(&a, false).encode();
    assert!(j.contains("pcap-evidence.modbus-alternatives.v2"));
    assert!(j.contains("starting_address_zero_based"));
    assert!(j.contains("packed_lsb_first"));
}
#[test]
fn snapshot_padding_bad_response_does_not_pair_as_consistent() {
    let a = engine::analyze(&capture("modbus_bits_bad_padding.pcap"), Config::default()).unwrap();
    assert!(a
        .transactions
        .iter()
        .any(|t| t.verdict.status().as_str() == "rejected"));
    assert!(!a
        .transactions
        .iter()
        .any(|t| t.verdict == pcap_evidence::correlate::Verdict::Pair));
}
#[test]
fn snapshot_dnp_split_reordered_duplicate_retains_semantic_objects() {
    let a = engine::analyze(&capture("dnp3_split_valid.pcap"), Config::default()).unwrap();
    let j = report::analysis(&a, false).encode();
    assert!(j.contains("object_semantic_subset"));
    assert!(j.contains("function_name"));
    assert!(j.contains("control_semantics"));
    assert!(j.contains("confirmed_user_data") || j.contains("unconfirmed_user_data"));
    let typed = json::document(&j);
    assert!(typed.any_member("broadcast", &false));
    assert!(j.contains("message_object_semantic_subset"));
    assert!(j.contains("lsb_zero_bit_position"));
    assert!(typed.any_member("value", "9"));
}
#[test]
fn snapshot_dnp_gap_or_conflict_cannot_create_response_values() {
    for name in ["dnp3_split_gap.pcap", "dnp3_split_conflict.pcap"] {
        let a = engine::analyze(&capture(name), Config::default()).unwrap();
        let j = report::analysis(&a, false).encode();
        assert!(!j.contains("lsb_zero_bit_position"));
        assert!(a.has_diagnostics());
    }
}
#[test]
fn snapshot_semantic_extension_output_is_deterministic() {
    let b = capture("dnp3_split_valid.pcap");
    let a = engine::analyze(&b, Config::default()).unwrap();
    let c = engine::analyze(&b, Config::default()).unwrap();
    assert_eq!(report::analysis(&a, false), report::analysis(&c, false));
}

#[test]
fn modbus_read_mapping_retains_conditional_boundary_and_both_witnesses() {
    let full = capture("modbus_bits_valid.pcap");
    // Omit the three handshake records and restore capture order by sequence
    // for the two response fragments, so midstream alignment is observable.
    let mut mid = [&full[..24], &full[234..316], &full[392..], &full[316..392]].concat();
    // Keep the original monotonic record timestamps after the permutation.
    mid[106..114].copy_from_slice(&full[316..324]);
    mid[181..189].copy_from_slice(&full[392..400]);
    for (bytes, reason) in [
        (&full, "matching_identifiers_not_causality"),
        (&mid, "candidate_unverified_boundary"),
    ] {
        let analysis = engine::analyze(bytes, Config::default()).unwrap();
        assert!(
            analysis
                .transactions
                .iter()
                .any(|t| t.verdict.reason() == reason),
            "{reason}"
        );
        let report = json::document(report::analysis(&analysis, false).encode());
        assert!(report
            .find_all("read_mapping")
            .iter()
            .any(|mapping| mapping.member_is("status", "candidate")
                && mapping.member_is("reason", reason)));
        assert!(report.any_member("quantity", &9u64));
        assert!(report.any_member("padding_checked", &true));
    }
}

#[test]
fn changed_modbus_references_cannot_retarget_a_mapping() {
    let mut analysis =
        engine::analyze(&capture("modbus_bits_valid.pcap"), Config::default()).unwrap();
    let index = analysis
        .transactions
        .iter()
        .position(|t| t.verdict == pcap_evidence::correlate::Verdict::Pair)
        .unwrap();
    let reference = analysis.transactions[index].requests[0];
    let response = analysis.transactions[index].responses[0];
    analysis.transactions[index].requests[0] = response;
    let report = report::analysis(&analysis, false).encode();
    assert!(!report.contains("read_mapping"));
    assert!(json::document(&report)
        .array_at("transaction_candidates")
        .is_empty());
    analysis.transactions[index].requests[0] = reference;
    assert!(report::analysis(&analysis, false)
        .encode()
        .contains("read_mapping"));
    let other = engine::analyze(&capture("modbus_bits_valid.pcap"), Config::default()).unwrap();
    analysis.transactions[index] = other.transactions[index].clone();
    assert!(!report::analysis(&analysis, false)
        .encode()
        .contains("read_mapping"));
}

#[test]
fn modbus_decoder_failure_applies_only_to_its_capture_and_generation() {
    use pcap_evidence::correlate::transactions;
    use pcap_evidence_core::{Error, Limits};
    let analysis = engine::analyze(&capture("modbus_bits_valid.pcap"), Config::default()).unwrap();
    let mut failure = engine::ApplicationAnalysis {
        flow: analysis.transactions[0].flow,
        direction: 0,
        protocol: "modbus",
        data: engine::ApplicationData::DecodeFailed {
            protocol: pcap_evidence_protocols::ProtocolId::Modbus,
            capture: [0; 32],
            error: Error::limit("test"),
        },
    };
    let mut observations = analysis.applications().to_vec();
    observations.push(failure.clone());
    assert!(transactions(
        &observations,
        &Limits::default(),
        pcap_evidence::correlate::BoundaryEvidence::AttestedByCaller
    )
    .unwrap()
    .iter()
    .any(|tx| tx.verdict == pcap_evidence::correlate::Verdict::Pair));
    failure.data = engine::ApplicationData::DecodeFailed {
        protocol: pcap_evidence_protocols::ProtocolId::Modbus,
        capture: analysis.capture_sha256,
        error: Error::limit("test"),
    };
    observations.push(failure);
    assert!(!transactions(
        &observations,
        &Limits::default(),
        pcap_evidence::correlate::BoundaryEvidence::AttestedByCaller
    )
    .unwrap()
    .iter()
    .any(|tx| tx.verdict == pcap_evidence::correlate::Verdict::Pair));
}

#[test]
fn moving_a_pair_to_another_flow_or_capture_invalidates_its_mapping() {
    let mut snapshot = engine::analyze(
        &capture("modbus_generation_overlap.pcap"),
        Default::default(),
    )
    .unwrap();
    let has_mapping =
        |s: &engine::Analysis| report::analysis(s, false).encode().contains("read_mapping");
    assert!(has_mapping(&snapshot));
    let original = snapshot.capture_sha256;
    snapshot.capture_sha256 = [1; 32];
    assert!(!has_mapping(&snapshot));
    snapshot.capture_sha256 = original;
    let pair = snapshot
        .transactions
        .iter_mut()
        .find(|t| t.verdict == pcap_evidence::correlate::Verdict::Pair)
        .unwrap();
    assert_ne!(pair.flow, 0);
    pair.flow = 0;
    assert!(!has_mapping(&snapshot));
}

#[test]
fn partial_mbap_requires_one_capture_to_compete_with_a_pair() {
    use pcap_evidence::correlate;
    use pcap_evidence_core::{
        provenance::{EvidenceBytes, PacketId},
        tcp::{StreamChunk, StreamResult},
        Limits,
    };
    use pcap_evidence_protocols::modbus;
    let snapshot = engine::analyze(&capture("modbus_bits_valid.pcap"), Default::default()).unwrap();
    let pair = snapshot
        .transactions
        .iter()
        .find(|t| t.verdict == pcap_evidence::correlate::Verdict::Pair)
        .unwrap();
    let app = &snapshot.applications()[pair.requests[0].application];
    let engine::ApplicationData::Modbus(data) = &app.data else {
        unreachable!()
    };
    let raw = &data.messages[pair.requests[0].message].raw;
    let first = raw.spans()[0].packet;
    for (capture, expect_pair) in [([7; 32], true), (first.capture, false)] {
        let mut bytes = raw.slice(0..2).unwrap();
        bytes
            .append(
                &EvidenceBytes::from_packet(&raw.data()[2..8], PacketId { capture, ..first }, 56),
                64,
            )
            .unwrap();
        let stream = StreamResult {
            base_sequence: None,
            anchored_by_syn: true,
            chunks: vec![StreamChunk { offset: 0, bytes }],
            gaps: vec![],
            conflicts: vec![],
            duplicate_observed_bytes: 0,
        };
        let result = modbus::decode(&stream, modbus::Role::Request, &Limits::default()).unwrap();
        assert_eq!(result.issues[0].code, "truncated_modbus_adu");
        let mut apps = snapshot.applications().to_vec();
        apps.push(engine::ApplicationAnalysis {
            data: engine::ApplicationData::Modbus(result),
            ..app.clone()
        });
        let groups = correlate::transactions(
            &apps,
            &Limits::default(),
            correlate::BoundaryEvidence::AttestedByCaller,
        )
        .unwrap();
        assert_eq!(
            groups
                .iter()
                .any(|t| t.verdict == pcap_evidence::correlate::Verdict::Pair),
            expect_pair
        );
    }
}

#[test]
fn snapshot_line_enforces_a_shared_byte_budget_across_decoded_messages() {
    use pcap_evidence::detection;
    use pcap_evidence_core::json::Json;
    for fixture in ["modbus_fc23_split.pcap", "dnp3_split_valid.pcap"] {
        let analysis = engine::analyze(&capture(fixture), Config::default()).unwrap();
        for include in [false, true] {
            let mut expected = report::analysis(&analysis, include);
            let snapshot = expected.encode_bounded_line(1 << 22).unwrap();
            assert_eq!(
                report::snapshot_line(&analysis, include, snapshot.len()).unwrap(),
                snapshot
            );
            assert_eq!(
                report::snapshot_line(&analysis, include, snapshot.len() - 1)
                    .unwrap_err()
                    .field,
                "report_bytes"
            );
            let Json::Object(fields) = &mut expected else {
                unreachable!()
            };
            fields.push((
                "protocol_detection",
                detection::analysis_json(&analysis).unwrap(),
            ));
            let line = expected.encode_bounded_line(1 << 22).unwrap();
            assert_eq!(
                report::analysis_line(&analysis, include, line.len()).unwrap(),
                line
            );
            assert_eq!(
                report::analysis_line(&analysis, include, line.len() - 1)
                    .unwrap_err()
                    .field,
                "report_bytes"
            );
            if fixture.starts_with("modbus") {
                let offsets: Vec<_> = line
                    .match_indices("\"semantic_subset\":")
                    .map(|(i, _)| i)
                    .collect();
                assert_eq!(offsets.len(), 2);
                // Both individual ADUs fit. The remaining capture-wide allowance
                // runs out while the second semantic report is being encoded.
                let limit = offsets[1] + 32;
                assert_eq!(
                    report::analysis_line(&analysis, include, limit)
                        .unwrap_err()
                        .field,
                    "report_bytes"
                );
            }
        }
    }
}

fn read_message(
    key: (u16, u8, u8),
    role: pcap_evidence_protocols::modbus::Role,
    frame: u64,
) -> pcap_evidence_protocols::modbus::ModbusMessage {
    use pcap_evidence_core::provenance::{EvidenceBytes, PacketId};
    use pcap_evidence_protocols::modbus::{ModbusMessage, Role};
    let (tx, unit, function) = key;
    let [hi, lo] = tx.to_be_bytes();
    let mut adu = vec![hi, lo, 0, 0, 0, 6, unit, function];
    if role == Role::Request {
        adu.extend([0, 9, 0, 1]);
    } else {
        adu[5] = 5;
        adu.extend([2, 0, 42]);
    }
    let packet = PacketId {
        capture: [7; 32],
        frame,
        record_offset: frame * 100,
    };
    ModbusMessage::from_adu(EvidenceBytes::from_packet(&adu, packet, 54), role, 0, true).unwrap()
}

#[test]
fn edited_mbap_fields_compete_under_the_observed_key() {
    use pcap_evidence::{
        correlate::{transactions, MessageRef},
        engine::{ApplicationAnalysis, ApplicationData},
    };
    use pcap_evidence_core::Limits;
    use pcap_evidence_protocols::modbus::{ModbusResult, Role};

    let wire = (1, 2, 3);
    for peer in [(11, 2, 3), (1, 12, 3), (1, 2, 4)] {
        for role in [Role::Request, Role::Response] {
            let mut apps = Vec::new();
            for (direction, side) in [Role::Request, Role::Response].into_iter().enumerate() {
                let mut result = ModbusResult::default();
                let frame = direction as u64 + 1;
                result.messages.push(read_message(wire, side, frame));
                result.messages.push(read_message(peer, side, frame + 2));
                if side == role {
                    let mut edited = read_message(wire, side, 5);
                    (edited.transaction, edited.unit, edited.function) = peer;
                    result.messages.push(edited);
                }
                apps.push(ApplicationAnalysis {
                    flow: 0,
                    direction,
                    protocol: "modbus",
                    data: ApplicationData::Modbus(result),
                });
            }
            let rows = transactions(
                &apps,
                &Limits::default(),
                pcap_evidence::correlate::BoundaryEvidence::AttestedByCaller,
            )
            .unwrap();
            let at = |application, message| MessageRef {
                application,
                message,
            };
            assert_eq!(rows.len(), 3);
            let pair = rows
                .iter()
                .find(|row| row.verdict == pcap_evidence::correlate::Verdict::Pair)
                .unwrap();
            assert_eq!(pair.requests, [at(0, 1)]);
            assert_eq!(pair.responses, [at(1, 1)]);
            let ambiguous = rows
                .iter()
                .find(|row| row.verdict.status().as_str() == "ambiguous")
                .unwrap();
            assert_eq!(ambiguous.verdict.reason(), "competing_observation");
            assert_eq!(ambiguous.requests, [at(0, 0)]);
            assert_eq!(ambiguous.responses, [at(1, 0)]);
            let edited = rows
                .iter()
                .find(|row| row.verdict.status().as_str() == "unsupported")
                .unwrap();
            assert_eq!(edited.verdict.reason(), "modbus_mbap_metadata_mismatch");
            let witness = at(usize::from(role == Role::Response), 2);
            assert_eq!(
                edited
                    .requests
                    .iter()
                    .chain(&edited.responses)
                    .copied()
                    .collect::<Vec<_>>(),
                [witness]
            );
        }
    }
}

#[test]
fn edited_pdu_shape_is_classified_like_a_fresh_observation() {
    use pcap_evidence::{
        correlate::transactions,
        engine::{ApplicationAnalysis, ApplicationData},
    };
    use pcap_evidence_core::{provenance::EvidenceBytes, Limits};
    use pcap_evidence_protocols::modbus::{ModbusMessage, ModbusResult, Role};
    let key = (1, 2, 3);
    for role in [Role::Request, Role::Response] {
        let good = read_message(key, role, 1);
        let mut bytes = good.raw.data().to_vec();
        match role {
            Role::Request => bytes[11] = 0, // Zero register quantity.
            Role::Response => bytes[8] = 4, // Only two register bytes follow.
            Role::Unknown => unreachable!(),
        }
        let raw = EvidenceBytes::from_packet(&bytes, good.raw.spans()[0].packet, 54);
        let fresh = ModbusMessage::from_adu(raw.clone(), role, 0, true).unwrap();
        let mut restored = fresh.clone();
        restored.raw = good.raw.clone();
        let matches_peer = |message: &ModbusMessage| match role {
            Role::Request => pcap_evidence_protocols::modbus::response_matches(
                message,
                &read_message(key, Role::Response, 2),
            ),
            Role::Response => pcap_evidence_protocols::modbus::response_matches(
                &read_message(key, Role::Request, 2),
                message,
            ),
            Role::Unknown => unreachable!(),
        };
        let mut edited = good;
        edited.raw = raw;
        assert!(!fresh.shape_valid && edited.shape_valid);
        assert!(!matches_peer(&edited));
        assert!(!restored.shape_valid && matches_peer(&restored));
        for peer_present in [false, true] {
            for observed in [&fresh, &edited] {
                let mut apps = Vec::new();
                for (direction, side) in [Role::Request, Role::Response].into_iter().enumerate() {
                    let mut result = ModbusResult::default();
                    result
                        .messages
                        .push(read_message((2, 2, 3), side, 3 + direction as u64));
                    if side == role {
                        result.messages.push(observed.clone());
                    } else if peer_present {
                        result.messages.push(read_message(key, side, 2));
                    }
                    apps.push(ApplicationAnalysis {
                        flow: 0,
                        direction,
                        protocol: "modbus",
                        data: ApplicationData::Modbus(result),
                    });
                }
                let rows = transactions(
                    &apps,
                    &Limits::default(),
                    pcap_evidence::correlate::BoundaryEvidence::AttestedByCaller,
                )
                .unwrap();
                let statuses: Vec<_> = rows.iter().map(|r| r.verdict.status().as_str()).collect();
                assert_eq!(statuses.iter().filter(|&&s| s == "unsupported").count(), 1);
                assert_eq!(
                    rows.iter()
                        .filter(|r| r.verdict == pcap_evidence::correlate::Verdict::Pair)
                        .count(),
                    1
                );
                let pair = rows
                    .iter()
                    .find(|r| r.verdict == pcap_evidence::correlate::Verdict::Pair)
                    .unwrap();
                assert_eq!(pair.requests[0].message, 0);
                assert_eq!(pair.responses[0].message, 0);
                assert_eq!(rows.len(), if peer_present { 3 } else { 2 });
                if peer_present {
                    assert!(rows
                        .iter()
                        .any(|r| r.verdict.reason() == "competing_observation"
                            && r.verdict.status().as_str() == "ambiguous"));
                }
            }
        }
    }
}

#[test]
fn a_failed_dnp3_direction_leaves_its_flow_without_verdicts() {
    use pcap_evidence::correlate::{dnp3_confirmation_candidates, transactions, Verdict};
    use pcap_evidence_core::{Error, Limits};
    use pcap_evidence_protocols::transaction::Ambiguity;
    let analysis = engine::analyze(&capture("dnp3_split_valid.pcap"), Config::default()).unwrap();
    let dnp3: Vec<usize> = (0..analysis.applications().len())
        .filter(|&i| {
            matches!(
                analysis.applications()[i].data,
                engine::ApplicationData::Dnp3(_)
            )
        })
        .collect();
    assert!(!dnp3.is_empty());
    let flows = pcap_evidence::correlate::BoundaryEvidence::Flows(analysis.flows());
    for failed in dnp3 {
        let mut applications = analysis.applications().to_vec();
        let flow = applications[failed].flow;
        applications[failed].data = engine::ApplicationData::DecodeFailed {
            protocol: pcap_evidence_protocols::ProtocolId::Dnp3,
            capture: analysis.capture_sha256,
            error: Error::limit("dnp3_frames"),
        };
        let rows = transactions(&applications, &Limits::default(), flows).unwrap();
        let groups: Vec<_> = rows
            .iter()
            .filter(|t| t.protocol == "dnp3" && t.flow == flow)
            .filter(|t| !matches!(t.verdict, Verdict::Single(_)))
            .collect();
        assert!(!groups.is_empty());
        for group in groups {
            assert_eq!(
                group.verdict,
                Verdict::Ambiguous(Ambiguity::CompetingObservation)
            );
        }
        // The flow's confirmation context is ambiguous: no candidate or
        // unmatched verdict.
        for candidate in dnp3_confirmation_candidates(&applications, &Limits::default(), flows)
            .unwrap()
            .iter()
            .filter(|c| c.flow == flow)
        {
            assert_eq!(candidate.verdict.status().as_str(), "ambiguous");
        }
    }
}

#[test]
fn a_dnp3_budget_failure_leaves_no_absence_verdict() {
    let mut config = Config::default();
    let full = engine::analyze(&capture("dnp3_split_valid.pcap"), config.clone()).unwrap();
    assert!(full
        .transactions
        .iter()
        .any(|t| t.protocol == "dnp3" && t.verdict.status().as_str() == "candidate"));
    // Seven application bytes: a direction's decoder fails on its budget.
    config.limits.max_application_bytes = 7;
    let cut = engine::analyze(&capture("dnp3_split_valid.pcap"), config).unwrap();
    assert!(cut.applications().iter().any(|a| matches!(
        &a.data,
        engine::ApplicationData::DecodeFailed { error, .. }
            if error.code == pcap_evidence_core::ErrorCode::LimitExceeded
    )));
    let dnp3: Vec<_> = cut
        .transactions
        .iter()
        .filter(|t| t.protocol == "dnp3")
        .collect();
    // The surviving direction's request is still reported, as ambiguous.
    assert!(dnp3
        .iter()
        .any(|t| t.verdict.reason() == "competing_observation"));
    for t in dnp3 {
        assert!(
            !matches!(
                t.verdict.reason(),
                "response_not_observed" | "request_not_observed" | "orphan_response"
            ),
            "{}",
            t.verdict.reason()
        );
    }
    assert!(cut
        .dnp3_confirmation_candidates
        .iter()
        .all(|c| c.verdict.status().as_str() != "candidate"));
}
