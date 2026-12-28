use pcap_evidence_core::{json::Json, sha256};
use pcap_evidence_stream::{
    analyze_reader, Event, EventKind, EventSink, EvidenceStatus, Registry, Result, StreamConfig,
};
use pcap_evidence_testkit::{cli, hex, json, tiny_capture};
/// An event with its `data` member as the v1 output renders it.
struct Recorded {
    event: Event,
    data: Json,
}
impl std::ops::Deref for Recorded {
    type Target = Event;
    fn deref(&self) -> &Event {
        &self.event
    }
}
#[derive(Default)]
struct Collect {
    events: Vec<Recorded>,
}
impl EventSink for Collect {
    fn run_id(&self) -> &str {
        "semantic-pipeline-test"
    }
    fn emit(&mut self, e: &Event) -> Result<u64> {
        self.events.push(Recorded {
            event: e.clone(),
            data: e.data_json(),
        });
        Ok(self.events.len() as u64)
    }
}
fn capture(name: &str) -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/semantics")
            .join(name),
    )
    .unwrap()
}
fn confirmation_capture() -> Vec<u8> {
    let text = include_str!("../../../snapshot/tests/fixtures/dnp3_confirmations_capture.hex");
    hex::decode(text.lines().find(|line| !line.starts_with('#')).unwrap())
}
/// The read mappings in `document` that no transport loss qualifies. A pair after lost
/// bytes, or in a connection that may have lost some anywhere, keeps its mapping under
/// `candidate_unverified_boundary`.
fn unqualified_mappings(document: impl AsRef<[u8]>) -> usize {
    json::document(document)
        .find_all("read_mapping")
        .iter()
        .filter(|mapping| mapping.member_is("reason", "matching_identifiers_not_causality"))
        .count()
}
/// The read mappings of connections that no lost payload is attributed to. Unlike
/// [`unqualified_mappings`], it also tells loss from a start that was never
/// captured, which qualifies a mapping the same way. A connection with a loss that has no
/// known place may not have an unqualified one.
fn lossless_mappings(events: &[Recorded]) -> usize {
    let sessions = |of: &dyn Fn(&Recorded) -> bool| -> std::collections::BTreeSet<_> {
        events.iter().filter(|e| of(e)).map(|e| e.session).collect()
    };
    let unplaced = sessions(&|e| {
        let data = e.data_json().encode();
        data.contains("tcp_generation_payload_uncertain")
    });
    for e in events.iter().filter(|e| unplaced.contains(&e.session)) {
        assert_eq!(unqualified_mappings(e.data_json().encode()), 0);
    }
    let mut lossy = sessions(&|e| e.kind() == EventKind::StreamGap);
    lossy.extend(unplaced);
    events
        .iter()
        .filter(|e| e.kind() == EventKind::Transaction && !lossy.contains(&e.session))
        .map(|e| e.data_json().encode())
        .filter(|data| data.contains("read_mapping") && !data.contains("matched_by_order"))
        .count()
}
/// [`lossless_mappings`] of a snapshot.
fn lossless_pairs(root: &pcap_evidence::engine::Analysis) -> usize {
    use pcap_evidence::correlate::Verdict;
    let lossy = |flow: usize| root.flows()[flow].has_transport_loss();
    let clean = |t: &pcap_evidence::correlate::Transaction| t.verdict == Verdict::Pair;
    let unplaced = |flow: usize| root.flows()[flow].missing().is_none();
    let sure = |t: &&pcap_evidence::correlate::Transaction| clean(t) && unplaced(t.flow);
    assert_eq!(root.transactions.iter().find(sure).map(|t| t.flow), None);
    root.transactions
        .iter()
        .filter(|t| matches!(t.verdict, Verdict::Pair | Verdict::PairUnverifiedBoundary))
        .filter(|t| !lossy(t.flow))
        .count()
}
fn run(b: &[u8], c: StreamConfig) -> Collect {
    let registry = Registry::builtins(&c).unwrap();
    let mut out = Collect::default();
    let summary = analyze_reader(b, c, &registry, &mut out).unwrap();
    assert_eq!(summary.source_sha256, sha256::digest(b));
    out
}
#[test]
fn streaming_semantics_and_terminal_source_binding() {
    let b = capture("modbus_bits_valid.pcap");
    let out = run(&b, StreamConfig::default());
    assert_eq!(
        out.events.last().unwrap().kind(),
        EventKind::CaptureComplete
    );
    assert!(out
        .events
        .iter()
        .any(|e| e.kind() == EventKind::Message
            && e.data_json().encode().contains("semantic_subset")));
    assert!(out
        .events
        .iter()
        .any(|e| e.kind() == EventKind::Transaction && e.status == EvidenceStatus::Candidate));
}
#[test]
fn streaming_and_snapshot_padding_decisions_agree() {
    let out = run(
        &capture("modbus_bits_bad_padding.pcap"),
        StreamConfig::default(),
    );
    assert!(out.events.iter().any(|e| e.kind() == EventKind::Transaction
        && e.status == EvidenceStatus::Rejected
        && e.data_json().encode().contains("inconsistent_response")));
    assert!(!out
        .events
        .iter()
        .any(|e| e.kind() == EventKind::Transaction && e.status == EvidenceStatus::Candidate));
}
#[test]
fn streaming_dnp_fragment_semantics_survive_tcp_segmentation() {
    let out = run(&capture("dnp3_split_valid.pcap"), StreamConfig::default());
    assert!(out.events.iter().any(|e| e.kind() == EventKind::Message
        && e.protocol.as_deref() == Some("dnp3")
        && e.data_json().encode().contains("lsb_zero_bit_position")));
}
#[test]
fn streaming_dnp_conflicts_are_not_cleaned_up_by_semantics() {
    let out = run(
        &capture("dnp3_split_conflict.pcap"),
        StreamConfig::default(),
    );
    assert!(out
        .events
        .iter()
        .any(|e| e.kind() == EventKind::StreamConflict));
    assert!(!out.events.iter().any(|e| e.kind() == EventKind::Message
        && e.data_json().encode().contains("lsb_zero_bit_position")));
    assert!(!out.events.iter().any(|e| {
        e.kind() == EventKind::Dnp3Confirmation && e.status == EvidenceStatus::Candidate
    }));
}

/// The response's two internal-indication octets straddle a TCP segment boundary:
/// IIN1 (0x90) ends frame 5's payload and IIN2 (0x08) starts frame 6's. The decoded
/// field cites one byte in each frame, and each citation resolves to that byte in the
/// capture file itself (a classic pcap record's data starts 16 bytes after its offset).
#[test]
fn streaming_dnp3_iin_split_across_segments_cites_a_byte_in_each_frame() {
    let bytes = capture("dnp3_iin_split.pcap");
    let out = run(&bytes, StreamConfig::default());
    let documents: Vec<_> = out
        .events
        .iter()
        .map(|e| json::document(e.data.encode()))
        .collect();
    let iin: Vec<_> = documents
        .iter()
        .flat_map(|d| d.descendants())
        .filter(|v| v.member_is("name", "iin"))
        .collect();
    assert_eq!(iin.len(), 1, "one decoded response carries iin");
    let iin = iin[0];
    assert_eq!(iin.dec_at("value"), 0x0890);
    assert_eq!(iin.dec_at("range.start"), 2);
    assert_eq!(iin.dec_at("range.end"), 4);
    assert!(iin.member_is("basis", "direct_wire_field"));
    let spans = iin.array_at("evidence.spans");
    let cited: Vec<(u64, u8)> = spans
        .iter()
        .map(|s| {
            assert_eq!(s.dec_at("end") - s.dec_at("start"), 1);
            let at = s.dec_at("record_offset") + 16 + s.dec_at("packet_start");
            (s.dec_at("frame"), bytes[at as usize])
        })
        .collect();
    assert_eq!(cited, [(5, 0x90), (6, 0x08)]);
    assert_eq!(
        iin.str_at("evidence.reconstructed_sha256"),
        pcap_evidence_testkit::sha256::hex(&[0x90, 0x08])
    );
}

#[test]
fn streaming_dnp3_confirmation_projection_is_source_bound_and_additive() {
    let out = run(&confirmation_capture(), StreamConfig::default());
    let candidate = out
        .events
        .iter()
        .find(|e| e.kind() == EventKind::Dnp3Confirmation)
        .expect("streaming DNP3 confirmation projection");
    assert_eq!(candidate.status, EvidenceStatus::Candidate);
    assert!(candidate
        .data_json()
        .encode()
        .contains("generic_transaction_untouched"));
    assert!(candidate.related_events.len() >= 2);
    assert!(out
        .events
        .iter()
        .any(|e| e.kind() == EventKind::CaptureComplete
            && e.data_json().encode().contains("source_sha256")));
    assert!(!out.events.iter().any(|e| {
        e.kind() == EventKind::Transaction
            && e.data_json()
                .encode()
                .contains("dnp3_confirmation_candidate")
    }));
}
#[test]
fn streaming_default_provenance_still_reconstructs_original_message_bytes() {
    let b = capture("modbus_bits_valid.pcap");
    let out = run(&b, StreamConfig::default());
    let mut packets = std::collections::BTreeMap::new();
    for rec in pcap_evidence_core::capture::CaptureIter::new(
        &b,
        pcap_evidence_core::Limits::default(),
        pcap_evidence_core::capture::ParseMode::Strict,
    )
    .unwrap()
    {
        let rec = rec.unwrap();
        if let Some((m, bytes)) = rec.packet() {
            packets.insert(m.frame, bytes.to_vec());
        }
    }
    for e in out.events.iter().filter(|e| e.kind() == EventKind::Message) {
        let mut raw = Vec::new();
        for s in &e.evidence.spans {
            raw.extend_from_slice(
                &packets[&s.packet.frame][s.packet_start..s.packet_start + s.end - s.start],
            );
        }
        assert_eq!(e.evidence.reconstructed_sha256, Some(sha256::digest(&raw)));
        assert!(!matches!(e.data, Json::Null));
    }
}
#[test]
fn streaming_window_cut_remains_explicit_no_cross_cut_semantic_values() {
    let c = StreamConfig {
        window_packets: 1,
        ..StreamConfig::default()
    };
    let out = run(&capture("dnp3_split_valid.pcap"), c);
    assert!(out
        .events
        .iter()
        .any(|e| e.kind() == EventKind::Boundary && e.status == EvidenceStatus::Incomplete));
    assert!(!out.events.iter().any(|e| e.kind() == EventKind::Message
        && e.data_json().encode().contains("lsb_zero_bit_position")));
}

#[test]
fn bytes_in_another_window_are_not_reported_as_a_gap() {
    use tiny_capture::{capture, tcp};
    // Two answers, and then only the client, which acknowledges one after the other.
    let answers = [500, 511].map(|at| tcp(true, at, 100, 0x18, &[7; 11]));
    let client = |numbers: [u32; 2]| numbers.map(|n| tcp(false, 100, n, 0x10, &[]));
    let gaps = |frames: &[Vec<u8>], payload| {
        let c = StreamConfig {
            window_payload: payload,
            ..StreamConfig::default()
        };
        let out = run(&capture(frames), c);
        let windows = out.events.iter().filter(|e| {
            let reason = e.data_json().encode();
            e.kind() == EventKind::Boundary && reason.contains("reconstruction_window_budget")
        });
        let gaps = out
            .events
            .iter()
            .filter(|e| e.kind() == EventKind::StreamGap);
        (windows.count(), gaps.count())
    };
    let request = tcp(false, 100, 522, 0x18, &[1; 12]);
    let seen = [&answers[..], &client([511, 522]), &[request.clone()]].concat();
    assert_eq!(gaps(&seen, 1 << 20), (0, 0));
    assert_eq!(gaps(&seen, 22), (1, 0));
    // Here the first window did not have the answers either.
    let unseen = [&client([511, 522])[..], &[request]].concat();
    assert_eq!(gaps(&unseen, 1 << 20), (0, 1));
    // The client's acknowledgment was captured before the bytes that it acknowledges.
    let early = [&answers[..1], &client([511, 522]), &answers[1..]].concat();
    assert_eq!(gaps(&early, 1 << 20), (0, 0));
    assert_eq!(gaps(&early, 11), (1, 0));
}

#[test]
fn modbus_gap_qualifies_what_comes_after_it() {
    let bytes = capture("modbus_setpoint_timeline.pcap");
    let out = run(&bytes, StreamConfig::default());
    // The pressure connection loses two exchanges after two complete ones.
    let session = out
        .events
        .iter()
        .find(|e| e.kind() == EventKind::StreamGap)
        .unwrap()
        .session
        .unwrap();
    let mut alignment = [Vec::new(), Vec::new()];
    let mut mapped = Vec::new();
    for event in out.events.iter().filter(|e| e.session == Some(session)) {
        match event.kind() {
            EventKind::Message => {
                let data = json::document(event.data.encode());
                let verified = data.member_is("boundary_verified", &true);
                assert!(verified || data.member_is("boundary_verified", &false));
                alignment[usize::from(event.direction.unwrap())].push(verified);
            }
            EventKind::Transaction => {
                // The lost bytes may hold another message with the identifiers of a later
                // one. An earlier one had its response before them.
                let data = json::document(event.data.encode());
                for mapping in data.find_all("read_mapping") {
                    mapped.push(mapping.str_at("reason").to_owned());
                }
            }
            _ => {}
        }
    }
    for direction in alignment {
        assert_eq!(direction, [true, true, false, false]);
    }
    let [before, after] = [
        "matching_identifiers_not_causality",
        "candidate_unverified_boundary",
    ];
    assert_eq!(mapped, [before, before, after, after]);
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
        let out = run(bytes, StreamConfig::default());
        let tx = out
            .events
            .iter()
            .find(|e| e.kind() == EventKind::Transaction && e.status == EvidenceStatus::Candidate)
            .unwrap();
        assert_eq!(tx.related_events.len(), 2);
        let json = json::document(tx.data_json().encode());
        assert!(json
            .find_all("read_mapping")
            .iter()
            .any(|mapping| mapping.member_is("status", "candidate")
                && mapping.member_is("reason", reason)));
        assert!(json.any_member("quantity", &9u64));
        assert!(json.any_member("padding_checked", &true));
    }
}

#[test]
fn competing_modbus_observations_withhold_only_the_affected_group() {
    for (fixture, paired) in [
        ("modbus_partial_same.pcap", false),
        ("modbus_partial_sibling.pcap", true),
        ("modbus_mei_exception_reuse.pcap", false),
    ] {
        let bytes = capture(fixture);
        let root = pcap_evidence::engine::analyze(&bytes, Default::default()).unwrap();
        assert!(
            root.transactions.iter().any(|tx| if paired {
                tx.verdict == pcap_evidence::correlate::Verdict::Pair
            } else {
                tx.verdict.reason() == "competing_observation"
            }),
            "{fixture}"
        );
        let stream = run(&bytes, StreamConfig::default());
        // Unpairable messages are one-message `unsupported` transactions.
        let tx = stream
            .events
            .iter()
            .find(|e| e.kind() == EventKind::Transaction && e.status != EvidenceStatus::Unsupported)
            .unwrap();
        assert_eq!(
            tx.status,
            if paired {
                EvidenceStatus::Candidate
            } else {
                EvidenceStatus::Ambiguous
            },
            "{fixture}"
        );
        assert_eq!(tx.data_json().encode().contains("read_mapping"), paired);
        assert_eq!(
            unqualified_mappings(pcap_evidence::report::analysis(&root, false).encode()) > 0,
            paired
        );
    }
}

fn field<'a>(value: &'a Json, name: &str) -> &'a Json {
    let Json::Object(fields) = value else {
        panic!("expected object with {name}")
    };
    &fields.iter().find(|(key, _)| *key == name).unwrap().1
}

#[test]
fn modbus_mapping_references_resolve_to_both_wire_values() {
    use pcap_evidence::engine::{self, ApplicationData};
    use pcap_evidence_core::{
        capture::{CaptureIter, ParseMode},
        provenance::SourceSpan,
    };
    let bytes = capture("modbus_bits_valid.pcap");
    let mut packets = std::collections::BTreeMap::new();
    for record in CaptureIter::new(&bytes, Default::default(), ParseMode::Strict).unwrap() {
        let record = record.unwrap();
        if let Some((m, data)) = record.packet() {
            packets.insert(m.frame, data.to_vec());
        }
    }
    let snapshot = engine::analyze(&bytes, Default::default()).unwrap();
    let report = pcap_evidence::report::analysis(&snapshot, false);
    let Json::Array(transactions) = field(&report, "transaction_candidates") else {
        panic!("missing transactions")
    };
    let streaming = run(&bytes, Default::default());
    let tx = &streaming
        .events
        .iter()
        .find(|e| e.kind() == EventKind::Transaction)
        .unwrap()
        .data;
    for (mapping, stream) in [
        (field(&transactions[0], "read_mapping"), false),
        (field(tx, "read_mapping"), true),
    ] {
        for (role, offset_key, expected) in [
            ("request", "request_address_adu_offset", &[0, 0][..]),
            ("request", "request_quantity_adu_offset", &[0, 9]),
            ("response", "response_values_adu_offset", &[255, 1]),
        ] {
            let reference = field(mapping, role);
            let spans: &[SourceSpan] = if stream {
                let Json::String(sequence) = reference else {
                    panic!("missing event id")
                };
                let event = &streaming.events[sequence.parse::<usize>().unwrap() - 1];
                assert_eq!(event.kind(), EventKind::Message);
                assert_eq!(field(&event.data, "role"), &Json::from(role));
                &event.evidence.spans
            } else {
                let Json::String(app) = field(reference, "application") else {
                    panic!("missing application")
                };
                let Json::String(index) = field(reference, "message") else {
                    panic!("missing message")
                };
                let (app, index): (usize, usize) = (app.parse().unwrap(), index.parse().unwrap());
                let ApplicationData::Modbus(data) = &snapshot.applications()[app].data else {
                    panic!("wrong protocol")
                };
                let message = &data.messages[index];
                assert_eq!(message.role().as_str(), role);
                message.raw().spans()
            };
            let reconstructed: Vec<_> = spans
                .iter()
                .flat_map(|s| {
                    packets[&s.packet.frame][s.packet_start..s.packet_start + s.end - s.start]
                        .iter()
                        .copied()
                })
                .collect();
            let Json::Number(offset) = field(mapping, offset_key) else {
                panic!("missing wire offset")
            };
            let start = *offset as usize;
            assert_eq!(&reconstructed[start..start + expected.len()], expected);
        }
    }
}

#[test]
fn uncertain_tcp_data_blocks_affected_generations_and_preserves_a_successor() {
    let bytes = capture("modbus_generation_overlap.pcap");
    let snapshot = pcap_evidence::engine::analyze(&bytes, Default::default()).unwrap();
    assert_eq!(
        snapshot
            .flows()
            .iter()
            .filter(|flow| flow.uncertain_payload.is_some())
            .count(),
        2
    );
    let pairs: Vec<_> = snapshot
        .transactions
        .iter()
        .filter(|tx| tx.verdict == pcap_evidence::correlate::Verdict::Pair)
        .collect();
    assert_eq!(pairs.len(), 1);
    assert_eq!(
        snapshot.flows()[pairs[0].flow]
            .packets
            .last()
            .unwrap()
            .frame,
        12
    );
    let out = run(&bytes, Default::default());
    assert_eq!(
        out.events
            .iter()
            .filter(|e| unqualified_mappings(e.data_json().encode()) > 0)
            .count(),
        1
    );

    // Remove the reset and the competing SYN, then snap the last four payload bytes on frame 6.
    let mut records = Vec::new();
    let mut offset = 24;
    while offset < bytes.len() {
        let n = u32::from_le_bytes(bytes[offset + 8..offset + 12].try_into().unwrap()) as usize;
        records.push(&bytes[offset..offset + 16 + n]);
        offset += 16 + n;
    }
    let mut snapped = bytes[..24].to_vec();
    for record in &records[..5] {
        snapped.extend_from_slice(record);
    }
    let mut tail = records[7][..records[7].len() - 4].to_vec();
    let captured = (tail.len() - 16) as u32;
    tail[8..12].copy_from_slice(&captured.to_le_bytes());
    snapped.extend(tail);
    let snapshot = pcap_evidence::engine::analyze(&snapped, Default::default()).unwrap();
    assert_eq!(snapshot.flows()[0].uncertain_payload.unwrap().frame, 6);
    let report = pcap_evidence::report::analysis(&snapshot, false).encode();
    assert_eq!(unqualified_mappings(report), 0);
    assert!(!run(&snapped, Default::default())
        .events
        .iter()
        .any(|e| unqualified_mappings(e.data_json().encode()) > 0));
}

#[test]
fn device_competitors_and_echo_disagreements_reach_both_correlators() {
    let bytes = capture("modbus_interleaved.pcap");
    let root = pcap_evidence::engine::analyze(&bytes, Default::default()).unwrap();
    let root_report = pcap_evidence::report::analysis(&root, false);
    let Json::Array(root_txs) = field(&root_report, "transaction_candidates") else {
        unreachable!()
    };
    let root_groups: Vec<_> = root_txs
        .iter()
        .filter(|t| field(t, "status") != &Json::from("unsupported"))
        .collect();
    let stream = run(&bytes, Default::default());
    let groups: Vec<_> = stream
        .events
        .iter()
        .filter(|e| e.kind() == EventKind::Transaction && e.status != EvidenceStatus::Unsupported)
        .collect();
    assert_eq!((root_groups.len(), groups.len()), (8, 8));
    for (index, name) in [
        "starting_address_zero_based",
        "register_u16",
        "read_category",
        "first_object_id",
    ]
    .into_iter()
    .enumerate()
    {
        let expected = Json::array([Json::from(name)]);
        assert_eq!(field(root_groups[index], "disagreeing_fields"), &expected);
        assert_eq!(field(&groups[index].data, "disagreeing_fields"), &expected);
    }
    for i in [4, 5, 7] {
        assert_eq!(
            field(root_groups[i], "reason"),
            &Json::from("matching_identifiers_not_causality")
        );
        assert_eq!(groups[i].status, EvidenceStatus::Candidate);
    }
    assert_eq!(groups[6].status, EvidenceStatus::Ambiguous);
    assert_eq!(groups[6].related_events.len(), 3);
    let opaque = groups[6]
        .related_events
        .iter()
        .filter(|id| {
            let event = &stream.events[**id as usize - 1];
            field(&event.data, "semantics_supported") == &Json::Bool(false)
        })
        .count();
    assert_eq!(opaque, 1);
    let Json::Array(blockers) = field(root_groups[6], "competing_observations") else {
        unreachable!()
    };
    assert_eq!(blockers.len(), 1);
}

#[test]
fn snapped_headers_follow_their_tunnel_and_later_tcp_generation() {
    use tiny_capture::{capture, tcp, tunneled};
    let req = [0, 72, 0, 0, 0, 6, 3, 3, 0, 9, 0, 1];
    let rsp = [0, 72, 0, 0, 0, 5, 3, 3, 2, 0x12, 0x34];
    for kind in ["plain", "gre", "vxlan", "geneve"] {
        let wrap = |vni, reverse, bytes: Vec<u8>| {
            if kind == "plain" {
                bytes
            } else {
                tunneled(kind, vni, reverse, &bytes)
            }
        };
        for (same_path, same_sequence, snap, expected) in [
            (true, true, true, 0),
            (true, true, false, 0),
            (true, false, true, 1),
            (false, true, true, 1),
        ] {
            if kind == "plain" && !same_path {
                continue;
            }
            let seq = if same_sequence { 1013 } else { 1_000_000_001 };
            let mut first = wrap(
                if same_path { 7 } else { 8 },
                false,
                tcp(false, 1001, 5001, 0x18, &req),
            );
            let original = first.len() as u32;
            if snap {
                first.truncate(first.len() - 4);
            }
            let mut bytes = capture(&[
                first,
                wrap(7, false, tcp(false, seq, 5001, 0x18, &req)),
                wrap(7, true, tcp(true, 5001, seq + 12, 0x18, &rsp)),
            ]);
            bytes[36..40].copy_from_slice(&original.to_le_bytes());
            let mut config = StreamConfig::default();
            config.base.modbus_ports = vec![2000];
            if kind == "plain" {
                let root = pcap_evidence::engine::analyze(&bytes, config.base.clone()).unwrap();
                assert_eq!(lossless_pairs(&root), expected);
            }
            let out = run(&bytes, config);
            assert!(
                out.events
                    .iter()
                    .any(|e| e.kind() == EventKind::Message
                        && e.protocol.as_deref() == Some("modbus"))
            );
            let count = lossless_mappings(&out.events);
            assert_eq!(
                count, expected,
                "{kind} same_path={same_path} same_sequence={same_sequence} snap={snap}"
            );
        }
    }
}

#[test]
fn dropped_tcp_data_qualifies_only_plausible_modbus_generations() {
    use tiny_capture::{capture, tcp};
    let request = [0, 1, 0, 0, 0, 6, 1, 3, 0, 9, 0, 1];
    let response = [0, 1, 0, 0, 0, 5, 1, 3, 2, 0x12, 0x34];
    let exchange = |seq, peer| {
        vec![
            tcp(false, seq, 0, 2, &[]),
            tcp(true, peer, seq + 1, 0x12, &[]),
            tcp(false, seq + 1, peer + 1, 0x18, &request),
            tcp(true, peer + 1, seq + 13, 0x18, &response),
        ]
    };
    let mut config = StreamConfig::default();
    config.base.modbus_ports = vec![2000];
    config.window_payload = 32;
    for (case, expected) in [
        ("control", 2),
        ("future", 1),
        ("tcp-options", 1),
        ("ack-options", 2),
        // The gap has a place, which is after the first exchange.
        ("fin-gap", 2),
        ("fin-gap-snapped", 1),
        ("fin-contiguous", 2),
        ("fin-contiguous-snapped", 2),
        ("first-fragment", 1),
        ("noninitial-fragment", 2),
        ("incomplete-reassembly", 1),
        ("split-header", 1),
        ("split-header-reversed", 1),
        ("split-header-gap", 2),
        ("oversized", 1),
    ] {
        let mut frames = exchange(1000, 5000);
        let index = frames.len();
        let start = 1_000_000_000;
        let peer = 2_000_000_000;
        let mut tail = tcp(false, 1013, 5012, 0x18, &request);
        let mut snapped_length = None;
        match case {
            "split-header" | "split-header-reversed" | "split-header-gap" => {
                let first = tiny_capture::ipv4_fragment(&tail, 0..8, true);
                let second_start = if case == "split-header-gap" { 16 } else { 8 };
                let second =
                    tiny_capture::ipv4_fragment(&tail, second_start..second_start + 8, true);
                tail = if case == "split-header-reversed" {
                    frames.push(second);
                    first
                } else {
                    frames.push(first);
                    second
                };
            }
            name if name.starts_with("fin-") => {
                let end = if name.starts_with("fin-gap") {
                    1018
                } else {
                    1013
                };
                tail = tiny_capture::tcp_with_options(false, end, 5012, 0x11, &[1; 4], &[]);
                if name.ends_with("snapped") {
                    snapped_length = Some(tail.len() as u32);
                    tail.truncate(54);
                }
            }
            "incomplete-reassembly" => tail = tiny_capture::ipv4_fragment(&tail, 0..24, true),
            "future" => tail = tcp(false, start + 13, peer + 12, 0x18, &request),
            "oversized" => tail = tcp(false, 1013, 5012, 0x18, &request.repeat(3)),
            "tcp-options" | "ack-options" | "first-fragment" | "noninitial-fragment" => {
                if case.ends_with("options") {
                    let (flags, data) = if case == "ack-options" {
                        (0x10, &[][..])
                    } else {
                        (0x18, &request[..])
                    };
                    tail = tiny_capture::tcp_with_options(false, 1013, 5012, flags, &[1; 4], data);
                } else {
                    tail.truncate(58);
                    let bits = if case == "first-fragment" {
                        0x2000u16
                    } else {
                        3
                    };
                    tail[20..22].copy_from_slice(&bits.to_be_bytes());
                }
                let total = (tail.len() - 14) as u16;
                tail[16..18].copy_from_slice(&total.to_be_bytes());
                tail[24..26].fill(0);
                let sum = pcap_evidence_core::wire::internet_checksum(&tail[14..34]);
                tail[24..26].copy_from_slice(&sum.to_be_bytes());
                snapped_length = Some(tail.len() as u32);
                tail.truncate(54);
            }
            _ => {}
        }
        if case != "control" {
            frames.push(tail);
        }
        frames.extend(exchange(start, peer));
        let mut raw = capture(&frames);
        if let Some(original) = snapped_length {
            let record = 24 + frames[..index].iter().map(|f| f.len() + 16).sum::<usize>();
            raw[record + 12..record + 16].copy_from_slice(&original.to_le_bytes());
        }
        // Keep each exchange in one window. Only the deliberate oversized
        // segment exceeds it; the successor starts a fresh window as needed.
        let mut limits = config.clone();
        if case != "oversized" {
            limits.window_payload = 4096;
        }
        if case.starts_with("fin-") || case.ends_with("options") {
            limits.base.checksum_policy = pcap_evidence_core::wire::ChecksumPolicy::RequireValid;
        }
        let snapshot = pcap_evidence::engine::analyze(&raw, limits.base.clone()).unwrap();
        assert_eq!(
            unqualified_mappings(pcap_evidence::report::analysis(&snapshot, false).encode()),
            expected,
            "snapshot {case}"
        );
        if matches!(
            case,
            "split-header" | "split-header-reversed" | "split-header-gap"
        ) {
            let mut tight = limits.clone();
            tight.base.limits.max_fragments_per_set = 1;
            let events = run(&raw, tight).events;
            assert!(events
                .iter()
                .any(|e| e.data_json().encode().contains("fragment_context_reset")));
            assert_eq!(
                events
                    .iter()
                    .filter(|e| unqualified_mappings(e.data_json().encode()) > 0)
                    .count(),
                expected,
                "refused {case}"
            );
        }
        let events = run(&raw, limits).events;
        let lossless = expected - usize::from(case == "fin-gap");
        assert_eq!(lossless_mappings(&events), lossless, "stream {case}");
    }
}

/// The addresses of the read mappings that no transport loss qualifies.
fn mapping_addresses<'a>(rows: impl Iterator<Item = &'a Json>) -> Vec<u64> {
    rows.filter_map(|row| {
        let Json::Object(fields) = row else {
            panic!("expected a transaction")
        };
        let (_, mapping) = fields.iter().find(|(name, _)| *name == "read_mapping")?;
        if !matches!(field(mapping, "reason"), Json::String(reason) if reason == "matching_identifiers_not_causality")
        {
            return None;
        }
        let Json::Number(address) = field(mapping, "starting_address_zero_based") else {
            panic!("expected a numeric address")
        };
        Some(*address)
    })
    .collect()
}

#[test]
fn tunneled_control_uses_the_fragment_set_disposition_in_both_orders() {
    use tiny_capture::{capture, ipv4_fragment, tcp, tcp_with_options, tunneled};

    let exchange = |key, address| {
        let request = [0, 1, 0, 0, 0, 6, 1, 3, 0, address, 0, 1];
        [
            (false, tcp(false, 100, 0, 2, &[])),
            (true, tcp(true, 500, 101, 0x12, &[])),
            (false, tcp(false, 101, 501, 0x18, &request)),
            (
                true,
                tcp(true, 501, 113, 0x18, &[0, 1, 0, 0, 0, 5, 1, 3, 2, 0, 7]),
            ),
        ]
        .map(|(reverse, p)| tunneled("gre", key, reverse, &p))
    };
    for flags in [0x10, 0x11] {
        let control = tunneled(
            "gre",
            7,
            false,
            &tcp_with_options(false, 113, 512, flags, &[1; 28], &[]),
        );
        let head = ipv4_fragment(&control, 0..56, true);
        let tail = ipv4_fragment(&control, 48..control.len() - 34, false);
        let mut conflicting = tail.clone();
        conflicting[34] ^= 1;
        for (pieces, eligible, cap) in [
            (vec![head.clone()], true, 4),
            (vec![head.clone(), tail.clone()], true, 4),
            (vec![tail.clone(), head.clone()], true, 4),
            (vec![head.clone(), conflicting.clone()], false, 4),
            (vec![conflicting.clone(), head.clone()], false, 4),
            (vec![conflicting.clone(), head.clone()], false, 1),
            (vec![head.clone(), conflicting.clone()], false, 1),
            (
                vec![tail.clone(), conflicting.clone(), head.clone()],
                false,
                4,
            ),
            (
                vec![tail.clone(), conflicting.clone(), head.clone()],
                false,
                2,
            ),
        ] {
            let mut frames = exchange(7, 9).to_vec();
            let witness_frame = pieces.iter().position(|p| p == &head).unwrap() as u64 + 5;
            frames.extend(pieces);
            frames.extend(exchange(17, 17));
            let mut config = StreamConfig::default();
            config.base.modbus_ports = vec![2000];
            config.base.checksum_policy = pcap_evidence_core::wire::ChecksumPolicy::RequireValid;
            config.base.limits.max_fragments_per_set = cap;
            let out = run(&capture(&frames), config);
            let addresses = mapping_addresses(
                out.events
                    .iter()
                    .filter(|e| e.kind() == EventKind::Transaction)
                    .map(|e| &e.data),
            );
            let expected: &[u64] = if eligible { &[9, 17] } else { &[17] };
            assert_eq!(
                addresses, expected,
                "head at {witness_frame}, cap {cap}, flags {flags}"
            );
            let witness = out.events.iter().find(|e| {
                e.data_json()
                    .encode()
                    .contains("tcp_generation_payload_uncertain")
            });
            assert_eq!(
                witness.map(|e| e.evidence.packets[0].frame),
                (!eligible).then_some(witness_frame)
            );
        }
    }
}

#[test]
fn fragmented_fin_extent_matches_the_retained_stream_end() {
    use tiny_capture::{capture, ipv4_fragment, tcp, tcp_with_options};
    let exchange = |address, seq, peer| {
        let request = [0, 1, 0, 0, 0, 6, 1, 3, 0, address, 0, 1];
        let response = [0, 1, 0, 0, 0, 5, 1, 3, 2, 0, 7];
        vec![
            tcp(false, seq, 0, 2, &[]),
            tcp(true, peer, seq + 1, 0x12, &[]),
            tcp(false, seq + 1, peer + 1, 0x18, &request),
            tcp(true, peer + 1, seq + 13, 0x18, &response),
        ]
    };
    for (flags, end) in [(0x11, 1013), (0x11, 1018), (0x10, 1013)] {
        let fin = tcp_with_options(false, end, 5012, flags, &[1; 28], &[]);
        let head = ipv4_fragment(&fin, 0..24, true);
        let tail = ipv4_fragment(&fin, 40..48, false);
        let longer_fin = tcp_with_options(false, end, 5012, flags, &[1; 28], &[0; 8]);
        let longer = ipv4_fragment(&longer_fin, 40..56, false);
        let all: Vec<_> = (0..48)
            .step_by(8)
            .map(|i| ipv4_fragment(&fin, i..i + 8, i + 8 != 48))
            .collect();
        for (case, fragments, slots, known_end) in [
            ("unknown end", vec![head.clone()], 32, false),
            (
                "short terminal first",
                vec![head.clone(), tail.clone(), longer.clone()],
                32,
                false,
            ),
            (
                "long terminal first",
                vec![head.clone(), longer.clone(), tail.clone()],
                32,
                false,
            ),
            (
                "duplicate after dispute",
                vec![head.clone(), tail.clone(), longer.clone(), head.clone()],
                32,
                false,
            ),
            (
                "conflict after duplicate",
                vec![head.clone(), tail.clone(), head.clone(), longer.clone()],
                32,
                false,
            ),
            (
                "terminals before header",
                vec![tail.clone(), longer.clone(), head.clone()],
                32,
                false,
            ),
            (
                "terminals reversed before header",
                vec![longer.clone(), tail.clone(), head.clone()],
                32,
                false,
            ),
            (
                "conflict at fragment limit",
                vec![head.clone(), tail.clone(), longer.clone()],
                32,
                false,
            ),
            (
                "consistent duplicate terminal",
                vec![head.clone(), tail.clone(), tail.clone()],
                32,
                true,
            ),
            ("head first", vec![head.clone(), tail.clone()], 32, true),
            ("tail first", vec![tail.clone(), head.clone()], 32, true),
            (
                "repeated head",
                vec![head.clone(), head.clone(), tail.clone()],
                32,
                true,
            ),
            (
                "duplicate after extent",
                vec![head.clone(), tail.clone(), head.clone()],
                32,
                true,
            ),
            ("six fragments, five references", all.clone(), 5, true),
            ("all fragments admitted", all.clone(), 32, true),
        ] {
            let mut frames = exchange(9, 1000, 5000);
            let witness_frame = fragments
                .iter()
                .position(|f| f == &head)
                .map(|i| (frames.len() + i + 1) as u64);
            frames.extend(fragments);
            // The other exchange uses a distinct VLAN and has its own window.
            for mut packet in exchange(17, 100, 800) {
                packet.splice(12..12, [0x81, 0, 0, 7]);
                frames.push(packet);
            }
            let bytes = capture(&frames);
            let mut config = StreamConfig::default();
            config.base.modbus_ports = vec![2000];
            config.base.checksum_policy = pcap_evidence_core::wire::ChecksumPolicy::RequireValid;
            config.window_packets = slots;
            let root = pcap_evidence::engine::analyze(&bytes, config.base.clone()).unwrap();
            let report = pcap_evidence::report::analysis(&root, false);
            let Json::Array(rows) = field(&report, "transaction_candidates") else {
                panic!("transactions array")
            };
            if case == "conflict at fragment limit" {
                config.base.limits.max_fragments_per_set = 2;
            }
            let out = run(&bytes, config);
            if !known_end {
                let frame = witness_frame.expect("incomplete set has a TCP header");
                assert_eq!(
                    root.flows()[0].uncertain_payload.unwrap().frame,
                    frame,
                    "{case}"
                );
                let diagnostic = out
                    .events
                    .iter()
                    .find(|e| {
                        e.kind() == EventKind::Diagnostic
                            && e.data_json()
                                .encode()
                                .contains("tcp_generation_payload_uncertain")
                    })
                    .unwrap();
                assert_eq!(diagnostic.evidence.packets[0].frame, frame, "{case}");
            }
            if case == "conflict at fragment limit" {
                assert!(out
                    .events
                    .iter()
                    .any(|e| e.data_json().encode().contains("fragment_context_reset")));
            }
            // The bytes before the end are lost at a known place only if the packet is whole.
            let expected = |whole: bool| -> &[u64] {
                if known_end && (end == 1013 || whole) {
                    &[9, 17]
                } else {
                    &[17]
                }
            };
            let whole = matches!(
                case,
                "all fragments admitted" | "six fragments, five references"
            );
            let stream = out
                .events
                .iter()
                .filter(|e| e.kind() == EventKind::Transaction)
                .map(|e| &e.data);
            assert_eq!(
                mapping_addresses(rows.iter()),
                expected(whole),
                "snapshot {case}, flags {flags}, sequence {end}"
            );
            assert_eq!(
                mapping_addresses(stream),
                // Here the window has no room for the last fragment.
                expected(whole && slots != 5),
                "stream {case}, flags {flags}, sequence {end}"
            );
            assert_eq!(
                out.events.iter().any(|e| e
                    .data_json()
                    .encode()
                    .contains("segment_or_fragment_provenance_exceeds_window_budget")),
                slots == 5
            );
        }
    }
}

#[test]
fn successfully_reassembled_tcp_releases_its_provisional_header() {
    use tiny_capture::{capture, ipv4_fragment, tcp, tunneled};
    let request = tcp(false, 101, 501, 0x18, &[0, 1, 0, 0, 0, 6, 1, 3, 0, 9, 0, 1]);
    let response = tcp(
        true,
        501,
        113,
        0x18,
        &[0, 1, 0, 0, 0, 5, 1, 3, 2, 0x12, 0x34],
    );
    let mut config = StreamConfig::default();
    config.base.modbus_ports = vec![2000];
    for tunnel in [false, true] {
        let wrap = |p: Vec<u8>, reverse| {
            if tunnel {
                tunneled("gre", 7, reverse, &p)
            } else {
                p
            }
        };
        let req = wrap(request.clone(), false);
        let length = req.len() - 34;
        let start = if tunnel { 48 } else { 24 };
        let first = ipv4_fragment(&req, 0..start, true);
        let last = ipv4_fragment(&req, start..length, false);
        let mut cases = vec![
            vec![first.clone(), last.clone()],
            vec![last.clone(), first.clone()],
            vec![first.clone(), first.clone(), last.clone()],
            vec![last.clone(), last, first],
        ];
        if tunnel {
            let inner_first = wrap(ipv4_fragment(&request, 0..24, true), false);
            let inner_last = wrap(ipv4_fragment(&request, 24..32, false), false);
            let outer_first = ipv4_fragment(&inner_first, 0..24, true);
            let outer_last = ipv4_fragment(&inner_first, 24..inner_first.len() - 34, false);
            cases.push(vec![
                outer_first.clone(),
                outer_last.clone(),
                inner_last.clone(),
            ]);
            cases.push(vec![outer_last, outer_first, inner_last]);
        }
        for fragments in cases {
            let mut frames = vec![
                wrap(tcp(false, 100, 0, 2, &[]), false),
                wrap(tcp(true, 500, 101, 0x12, &[]), true),
            ];
            frames.extend(fragments);
            frames.push(wrap(response.clone(), true));
            let bytes = capture(&frames);
            if !tunnel {
                let analysis = pcap_evidence::engine::analyze(&bytes, config.base.clone()).unwrap();
                assert!(analysis.flows()[0].uncertain_payload.is_none());
                assert_eq!(
                    unqualified_mappings(
                        pcap_evidence::report::analysis(&analysis, false).encode()
                    ),
                    1
                );
            }
            assert_eq!(
                run(&bytes, config.clone())
                    .events
                    .iter()
                    .filter(|e| unqualified_mappings(e.data_json().encode()) > 0)
                    .count(),
                1
            );
        }
    }
}

#[test]
fn window_cut_accounts_for_pending_and_omitted_tcp_headers() {
    use tiny_capture::{capture, ipv4_fragment, tcp};
    let req = [0, 1, 0, 0, 0, 6, 1, 3, 0, 9, 0, 1];
    let rsp = [0, 1, 0, 0, 0, 5, 1, 3, 2, 0x12, 0x34];
    let pair = vec![
        tcp(false, 100, 0, 2, &[]),
        tcp(true, 500, 101, 0x12, &[]),
        tcp(false, 101, 501, 0x10, &[]),
        tcp(false, 101, 501, 0x18, &req),
        tcp(true, 501, 113, 0x18, &rsp),
    ];
    let tail = tcp(false, 113, 512, 0x18, &req);
    let mut config = StreamConfig::default();
    config.base.modbus_ports = vec![2000];
    config.window_packets = pair.len();
    for count in [0, 1, 5, 6] {
        let mut frames = pair.clone();
        for _ in 0..count {
            frames.push(ipv4_fragment(&tail, 0..24, true));
        }
        let events = run(&capture(&frames), config.clone()).events;
        assert_eq!(
            events
                .iter()
                .any(|e| unqualified_mappings(e.data_json().encode()) > 0),
            count == 0
        );
    }
    config.base.checksum_policy = pcap_evidence_core::wire::ChecksumPolicy::RequireValid;
    for valid in [true, false] {
        let mut segment = tail.clone();
        if !valid {
            segment[50] ^= 1;
        }
        let mut whole = pair.clone();
        whole.push(segment.clone());
        let mut fragmented = pair.clone();
        fragmented.push(ipv4_fragment(&segment, 24..32, false));
        fragmented.push(ipv4_fragment(&segment, 0..24, true));
        for frames in [whole, fragmented] {
            let events = run(&capture(&frames), config.clone()).events;
            assert_eq!(
                events
                    .iter()
                    .filter(|e| unqualified_mappings(e.data_json().encode()) > 0)
                    .count(),
                1
            );
        }
    }
    let mut frames = pair.clone();
    frames.push(tail[..54].to_vec());
    let mut raw = capture(&frames);
    let record = capture(&pair).len();
    raw[record + 12..record + 16].copy_from_slice(&(tail.len() as u32).to_le_bytes());
    let events = run(&raw, config).events;
    assert!(!events
        .iter()
        .any(|e| unqualified_mappings(e.data_json().encode()) > 0));
}

#[test]
fn strict_checksum_adjudication_releases_only_completed_reassembly() {
    use tiny_capture::{capture, ipv4_fragment, tcp};
    let req = [0, 1, 0, 0, 0, 6, 1, 3, 0, 9, 0, 1];
    let mut tail = tcp(false, 113, 512, 0x18, &req);
    tail[50] ^= 1;
    let mut config = StreamConfig::default();
    config.base.modbus_ports = vec![2000];
    config.base.checksum_policy = pcap_evidence_core::wire::ChecksumPolicy::RequireValid;
    let first = ipv4_fragment(&tail, 0..24, true);
    let last = ipv4_fragment(&tail, 24..32, false);
    let routed_first = tiny_capture::routed_ipv4(&first);
    let routed_last = tiny_capture::routed_ipv4(&last);
    let mut bad_ip = tail.clone();
    bad_ip[24] ^= 1;
    let original = tail.len() as u32;
    for (extra, original_length, paired) in [
        (vec![tail.clone()], None, true),
        (vec![first.clone(), last], None, true),
        (vec![first], None, false),
        (vec![ipv4_fragment(&tail, 0..16, true)], None, false),
        (vec![tail[..48].to_vec()], Some(original), false),
        (vec![bad_ip[..48].to_vec()], Some(original), true),
        (vec![routed_first, routed_last], None, true),
    ] {
        let mut frames = vec![
            tcp(false, 100, 0, 2, &[]),
            tcp(true, 500, 101, 0x12, &[]),
            tcp(false, 101, 501, 0x18, &req),
            tcp(
                true,
                501,
                113,
                0x18,
                &[0, 1, 0, 0, 0, 5, 1, 3, 2, 0x12, 0x34],
            ),
        ];
        let record = capture(&frames).len();
        frames.extend(extra);
        let mut raw = capture(&frames);
        if let Some(original) = original_length {
            raw[record + 12..record + 16].copy_from_slice(&original.to_le_bytes());
        }
        let snapshot = pcap_evidence::engine::analyze(&raw, config.base.clone()).unwrap();
        assert_eq!(
            unqualified_mappings(pcap_evidence::report::analysis(&snapshot, false).encode()) > 0,
            paired
        );
        let events = run(&raw, config.clone()).events;
        assert_eq!(
            events
                .iter()
                .any(|e| unqualified_mappings(e.data_json().encode()) > 0),
            paired
        );
        if !paired {
            let loss = events
                .iter()
                .find(|e| {
                    e.data_json()
                        .encode()
                        .contains("tcp_generation_payload_uncertain")
                })
                .unwrap();
            let request = events
                .iter()
                .find(|e| e.kind() == EventKind::Message)
                .unwrap();
            assert!(loss.session.is_some());
            assert_eq!(loss.session, request.session);
            assert!(loss.data_json().encode().contains("\"window\""));
        }
    }
}

#[test]
fn native_modbus_limits_apply_across_stream_directions() {
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/semantics/modbus_fc23_split.pcap");
    for (bytes, messages, issue) in [
        ("19", "2", None),
        ("18", "2", Some("modbus_application_bytes")),
        ("19", "1", Some("modbus_protocol_messages")),
    ] {
        let output = cli::run(
            env!("CARGO_BIN_EXE_pcap-stream"),
            [
                "analyze",
                fixture.to_str().unwrap(),
                "--source-bytes",
                "4096",
                "--window-bytes",
                "512",
                "--window-packets",
                "32",
                "--event-bytes",
                "262144",
                "--application-bytes",
                bytes,
                "--native-messages",
                messages,
            ],
        );
        output.expect_success();
        let events = json::lines(&output.stdout);
        assert_eq!(
            events.last().unwrap().str_at("event.kind"),
            "capture.complete"
        );
        let mapped = events
            .iter()
            .any(|event| !event.find_all("read_mapping").is_empty());
        assert_eq!(mapped, issue.is_none());
        if let Some(code) = issue {
            assert!(events.iter().any(|event| event.any_member("reason", code)));
            assert_eq!(json::count_members(&events, "kind", "protocol.message"), 1);
        }
    }
}

#[test]
fn native_message_budget_admits_earliest_completed_exchange() {
    use tiny_capture::{capture, tcp};
    let req = [0, 1, 0, 0, 0, 6, 1, 3, 0, 9, 0, 1];
    let rsp = [0, 1, 0, 0, 0, 5, 1, 3, 2, 0x12, 0x34];
    for (second_id, limit, expected_pairs) in [(2, 2, 1), (1, 2, 0), (2, 4, 2)] {
        let mut next_req = req;
        next_req[1] = second_id;
        next_req[9] = 17;
        let mut next_rsp = rsp;
        next_rsp[1] = second_id;
        let raw = capture(&[
            tcp(false, 100, 0, 2, &[]),
            tcp(true, 500, 101, 0x12, &[]),
            tcp(false, 101, 501, 0x18, &req),
            tcp(true, 501, 113, 0x18, &rsp),
            tcp(false, 113, 512, 0x18, &next_req),
            tcp(true, 512, 125, 0x18, &next_rsp),
        ]);
        let mut config = StreamConfig::default();
        config.base.modbus_ports = vec![2000];
        config.base.limits.max_protocol_messages = limit;
        let events = run(&raw, config).events;
        let frames: Vec<_> = events
            .iter()
            .filter(|e| e.kind() == EventKind::Message)
            .map(|e| e.evidence.packets[0].frame)
            .collect();
        assert_eq!(frames, (3..3 + limit as u64).collect::<Vec<_>>());
        let mappings: Vec<_> = events
            .iter()
            .filter(|e| unqualified_mappings(e.data_json().encode()) > 0)
            .collect();
        assert_eq!(mappings.len(), expected_pairs);
        if limit == 2 && second_id == 2 {
            assert!(json::document(mappings[0].data_json().encode())
                .any_member("starting_address_zero_based", &9u64));
        }
    }
}

#[test]
fn ipv6_tunnel_loss_survives_fragment_set_refusal() {
    // Frame 6 occupies a fragment slot. Frame 7 contains the start of a GRE
    // tunnel after IPv6 destination options, including the inner TCP header.
    let capture = include_bytes!("../../../snapshot/tests/fixtures/ipv6_gre_fragment.pcap");
    for slots in [1, 2] {
        let mut config = StreamConfig {
            max_tunnel_contexts: 1,
            ..StreamConfig::default()
        };
        config.base.limits.max_fragment_sets = slots;
        config.base.checksum_policy = pcap_evidence_core::wire::ChecksumPolicy::RequireValid;
        // The pair is on the untunnelled flow to port 1502; a Modbus role comes
        // from configuration only.
        config.base.modbus_ports = vec![502, 1502];
        let events = run(capture, config).events;
        let refused = events.iter().any(|e| {
            e.data_json()
                .encode()
                .contains("\"field\":\"fragment_sets\"")
        });
        assert_eq!(refused, slots == 1);
        let mappings: Vec<_> = events
            .iter()
            .filter(|e| e.kind() == EventKind::Transaction)
            .map(|e| e.data_json().encode())
            .filter(|data| unqualified_mappings(data) > 0)
            .collect();
        assert_eq!(mappings.len(), 1);
        assert!(json::document(&mappings[0]).any_member("starting_address_zero_based", &17u64));
        let losses: Vec<_> = events
            .iter()
            .filter(|e| {
                e.data_json()
                    .encode()
                    .contains("tcp_generation_payload_uncertain")
            })
            .flat_map(|e| e.evidence.packets.iter().map(|packet| packet.frame))
            .collect();
        assert_eq!(losses, [7]);
    }
}

#[test]
fn gre_checksum_rejection_resolves_only_completed_fragment_sets() {
    use pcap_evidence_core::wire::internet_checksum;
    use tiny_capture::{capture, ipv4_fragment, tcp, tunneled};
    let req = [0, 1, 0, 0, 0, 6, 1, 3, 0, 9, 0, 1];
    let rsp = [0, 1, 0, 0, 0, 5, 1, 3, 2, 0x12, 0x34];
    let wrap = |frame: Vec<u8>, reverse| tunneled("gre", 7, reverse, &frame);
    let pair = [
        wrap(tcp(false, 100, 0, 2, &[]), false),
        wrap(tcp(true, 500, 101, 0x12, &[]), true),
        wrap(tcp(false, 101, 501, 0x18, &req), false),
        wrap(tcp(true, 501, 113, 0x18, &rsp), true),
    ];
    let mut good = wrap(tcp(false, 113, 512, 0x18, &req), false);
    good[34] |= 0x80;
    good.splice(38..38, [0; 4]);
    let payload_len = good.len() - 34;
    good[16..18].copy_from_slice(&((20 + payload_len) as u16).to_be_bytes());
    good[24..26].fill(0);
    let ip_checksum = internet_checksum(&good[14..34]);
    good[24..26].copy_from_slice(&ip_checksum.to_be_bytes());
    let gre_checksum = internet_checksum(&good[34..]);
    good[38..40].copy_from_slice(&gre_checksum.to_be_bytes());
    let mut bad = good.clone();
    bad[38] ^= 1;
    let first = ipv4_fragment(&bad, 0..56, true);
    let last = ipv4_fragment(&bad, 56..payload_len, false);
    for (tail, paired) in [
        (vec![good], false),
        (vec![bad], true),
        (vec![first.clone()], false),
        (vec![first, last], true),
    ] {
        let mut frames = pair.to_vec();
        frames.extend(tail);
        let mut config = StreamConfig::default();
        config.base.modbus_ports = vec![2000];
        config.base.checksum_policy = pcap_evidence_core::wire::ChecksumPolicy::RequireValid;
        let events = run(&capture(&frames), config).events;
        assert_eq!(
            events
                .iter()
                .any(|e| unqualified_mappings(e.data_json().encode()) > 0),
            paired
        );
    }
}

#[test]
fn snapped_opening_syn_uses_the_observed_initial_sequence_number() {
    use tiny_capture::{capture, tcp};
    let req = [0, 1, 0, 0, 0, 6, 1, 3, 0, 9, 0, 1];
    let rsp = [0, 1, 0, 0, 0, 5, 1, 3, 2, 0x12, 0x34];
    let prior = [
        tcp(false, 100, 0, 2, &[]),
        tcp(true, 500, 101, 0x12, &[]),
        tcp(false, 101, 501, 0x18, &req),
        tcp(true, 501, 113, 0x18, &rsp),
    ];
    for (syn, prior_eligible) in [(100, false), (110, true)] {
        let mut frames = prior.to_vec();
        let opening = tcp(false, syn, 0, 2, &req);
        frames.push(opening[..54].to_vec());
        let mut raw = capture(&frames);
        let record = capture(&prior).len();
        raw[record + 12..record + 16].copy_from_slice(&(opening.len() as u32).to_le_bytes());
        let mut config = StreamConfig::default();
        config.base.modbus_ports = vec![2000];
        let root = pcap_evidence::engine::analyze(&raw, config.base.clone()).unwrap();
        assert_eq!(
            unqualified_mappings(pcap_evidence::report::analysis(&root, false).encode()) > 0,
            prior_eligible
        );
        assert_eq!(
            run(&raw, config)
                .events
                .iter()
                .any(|e| unqualified_mappings(e.data_json().encode()) > 0),
            prior_eligible
        );
    }
}

#[test]
fn snapped_vxlan_respects_the_outer_ipv6_udp_checksum_policy() {
    use pcap_evidence_core::wire::{internet_checksum, ChecksumPolicy};
    use tiny_capture::{capture, tcp, tunneled};
    let wrap = |reverse, inner: Vec<u8>| {
        let outer = tunneled("vxlan", 7, reverse, &inner);
        let mut udp = outer[34..].to_vec();
        let mut ip = vec![0; 40];
        ip[0] = 0x60;
        ip[4..6].copy_from_slice(&(udp.len() as u16).to_be_bytes());
        ip[6] = 17;
        ip[7] = 64;
        ip[23] = if reverse { 2 } else { 1 };
        ip[39] = if reverse { 1 } else { 2 };
        let mut pseudo = ip[8..].to_vec();
        pseudo.extend_from_slice(&(udp.len() as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 17]);
        pseudo.extend_from_slice(&udp);
        let sum = internet_checksum(&pseudo);
        udp[6..8].copy_from_slice(&(if sum == 0 { u16::MAX } else { sum }).to_be_bytes());
        let mut frame = vec![0; 12];
        frame.extend_from_slice(&[0x86, 0xdd]);
        frame.extend(ip);
        frame.extend(udp);
        frame
    };
    let req = [0, 1, 0, 0, 0, 6, 1, 3, 0, 9, 0, 1];
    let rsp = [0, 1, 0, 0, 0, 5, 1, 3, 2, 0x12, 0x34];
    let pair = [
        wrap(false, tcp(false, 100, 0, 2, &[])),
        wrap(true, tcp(true, 500, 101, 0x12, &[])),
        wrap(false, tcp(false, 101, 501, 0x18, &req)),
        wrap(true, tcp(true, 501, 113, 0x18, &rsp)),
    ];
    for zero in [true, false] {
        let mut tail = wrap(false, tcp(false, 113, 512, 0x18, &req));
        if zero {
            tail[60..62].fill(0);
        }
        let full = tail.len() as u32;
        tail.truncate(tail.len() - req.len());
        let mut frames = pair.to_vec();
        frames.push(tail);
        let mut raw = capture(&frames);
        let at = capture(&pair).len();
        raw[at + 12..at + 16].copy_from_slice(&full.to_le_bytes());
        for policy in [ChecksumPolicy::Observe, ChecksumPolicy::RequireValid] {
            let mut config = StreamConfig::default();
            config.base.modbus_ports = vec![2000];
            config.base.checksum_policy = policy;
            let events = run(&raw, config).events;
            assert_eq!(
                events
                    .iter()
                    .any(|e| unqualified_mappings(e.data_json().encode()) > 0),
                zero && policy == ChecksumPolicy::RequireValid
            );
        }
    }
}

#[test]
fn future_syn_bounds_an_earlier_omitted_payload_across_wraparound() {
    use tiny_capture::{capture, tcp};
    let req = [0, 1, 0, 0, 0, 6, 1, 3, 0, 9, 0, 1];
    let rsp = [0, 1, 0, 0, 0, 5, 1, 3, 2, 0x12, 0x34];
    for (sequence, paired) in [(u32::MAX, true), (0, false), (1, false)] {
        let omitted = tcp(false, sequence, 501, 0x18, &req);
        let mut raw = capture(&[
            omitted[..54].to_vec(),
            tcp(false, u32::MAX, 0, 2, &[]),
            tcp(true, 500, 0, 0x12, &[]),
            tcp(false, 0, 501, 0x18, &req),
            tcp(true, 501, 12, 0x18, &rsp),
        ]);
        raw[36..40].copy_from_slice(&(omitted.len() as u32).to_le_bytes());
        let mut config = StreamConfig::default();
        config.base.modbus_ports = vec![2000];
        let root = pcap_evidence::engine::analyze(&raw, config.base.clone()).unwrap();
        assert_eq!(
            unqualified_mappings(pcap_evidence::report::analysis(&root, false).encode()) > 0,
            paired
        );
        assert_eq!(
            run(&raw, config)
                .events
                .iter()
                .any(|e| unqualified_mappings(e.data_json().encode()) > 0),
            paired
        );
    }
}

#[test]
fn udp_tunnel_loss_respects_enclosing_lengths() {
    use tiny_capture::{capture, ipv4_fragment, tcp, tunneled};
    let req = [0, 1, 0, 0, 0, 6, 1, 3, 0, 9, 0, 1];
    let rsp = [0, 1, 0, 0, 0, 5, 1, 3, 2, 0x12, 0x34];
    let wrap = |reverse, frame: Vec<u8>| tunneled("vxlan", 7, reverse, &frame);
    let pair = [
        wrap(false, tcp(false, 100, 0, 2, &[])),
        wrap(true, tcp(true, 500, 101, 0x12, &[])),
        wrap(false, tcp(false, 101, 501, 0x18, &req)),
        wrap(true, tcp(true, 501, 113, 0x18, &rsp)),
    ];
    let mut tail = wrap(false, tcp(false, 113, 512, 0x18, &req));
    let ip_len = tail.len() - 34;
    let mut config = StreamConfig::default();
    config.base.modbus_ports = vec![2000];
    for udp_len in [ip_len, ip_len + 1, ip_len - 1] {
        tail[38..40].copy_from_slice(&(udp_len as u16).to_be_bytes());
        let first = ipv4_fragment(&tail, 0..72, true);
        let last = ipv4_fragment(&tail, 72..ip_len, false);
        let before_gap = ipv4_fragment(&tail, 0..64, true);
        for (suffix, snapped, paired) in [
            (vec![tail.clone()], false, udp_len != ip_len),
            (
                vec![tail[..tail.len() - 8].to_vec()],
                true,
                udp_len != ip_len,
            ),
            (vec![first.clone()], false, udp_len < ip_len),
            (
                vec![before_gap.clone(), last.clone()],
                false,
                udp_len != ip_len,
            ),
            (vec![last.clone(), before_gap], false, udp_len != ip_len),
            (vec![first.clone(), last.clone()], false, udp_len != ip_len),
            (vec![last, first], false, udp_len != ip_len),
        ] {
            let mut frames = pair.to_vec();
            frames.extend(suffix);
            let mut bytes = capture(&frames);
            if snapped {
                let at = capture(&pair).len();
                bytes[at + 12..at + 16].copy_from_slice(&(tail.len() as u32).to_le_bytes());
            }
            let observed = run(&bytes, config.clone())
                .events
                .iter()
                .any(|e| unqualified_mappings(e.data_json().encode()) > 0);
            assert_eq!(
                observed,
                paired,
                "UDP length {udp_len}, {} frames, snapped {snapped}",
                frames.len()
            );
        }
    }
}

#[test]
fn late_predecessor_payload_does_not_belong_to_a_known_successor() {
    use tiny_capture::{capture, tcp};
    let request = [0, 1, 0, 0, 0, 6, 1, 3, 0, 9, 0, 1];
    let response = [0, 1, 0, 0, 0, 5, 1, 3, 2, 0x12, 0x34];
    let exchange = |syn: u32, peer: u32, addr: u8| {
        let mut query = request;
        query[9] = addr;
        vec![
            tcp(false, syn, 0, 2, &[]),
            tcp(true, peer, syn + 1, 0x12, &[]),
            tcp(false, syn + 1, peer + 1, 0x18, &query),
            tcp(true, peer + 1, syn + 13, 0x18, &response),
        ]
    };
    let old = 0xffff1000u32;
    let peer = 0xfffd1000u32;
    let next = old.wrapping_add(4 * 1024 * 1024 + 8);
    let other = peer.wrapping_add(4 * 1024 * 1024 + 8);
    for snap in [false, true] {
        let mut frames = exchange(old, peer, 9);
        frames.extend(exchange(next, other, 17));
        let record = capture(&frames).len();
        let late = tcp(false, old + 13, peer + 12, 0x18, &request);
        let len = late.len() as u32;
        frames.push(if snap { late[..48].to_vec() } else { late });
        let mut bytes = capture(&frames);
        bytes[record + 12..record + 16].copy_from_slice(&len.to_le_bytes());
        let mut config = StreamConfig::default();
        config.base.modbus_ports = vec![2000];
        let root = pcap_evidence::engine::analyze(&bytes, config.base.clone()).unwrap();
        let report = pcap_evidence::report::analysis(&root, false).encode();
        // The late payload affects its own connection only. Whole, it is a second
        // request with the same identifier, and only their order tells which one
        // the response answers. Cut short, it qualifies the pair.
        let mappings: Vec<_> = json::document(&report)
            .find_all("read_mapping")
            .iter()
            .map(|m| {
                let clean = m.member_is("reason", "matching_identifiers_not_causality");
                (m.any_member("starting_address_zero_based", &17u64), clean)
            })
            .collect();
        assert_eq!(mappings, [(false, false), (true, true)]);
        let mapped: Vec<_> = run(&bytes, config)
            .events
            .into_iter()
            .filter(|e| unqualified_mappings(e.data_json().encode()) > 0)
            .collect();
        assert_eq!(mapped.len(), 1);
        assert!(json::document(mapped[0].data_json().encode())
            .any_member("starting_address_zero_based", &17u64));
    }
}

/// A chunk that starts or ends inside a message has no header a probe can match.
/// The rest of its connection says what it carries.
#[test]
fn both_engines_read_modbus_chunks_that_do_not_start_at_a_message() {
    use pcap_evidence_testkit::modbus::adu;
    use tiny_capture::{capture, tcp};
    let ask = |id| adu(id, 1, &[3, 0, 9, 0, 2]);
    let answer = |id| adu(id, 1, &[3, 4, 0x12, 0x34, 0x56, 0x78]);
    // A write of eight registers. From byte 13 the values read as a header that
    // announces 100 bytes, and in `whole` as a complete message.
    let write = |values: [u8; 16]| {
        let mut pdu = vec![16, 0, 9, 0, 8, 16];
        pdu.extend(values);
        adu(7, 1, &pdu)
    };
    let plain = write([0x55; 16]);
    let cut = write([0, 5, 0, 0, 0, 100, 1, 3, 0, 1, 0, 2, 0, 3, 0, 4]);
    let whole = write([0, 5, 0, 0, 0, 10, 1, 3, 0, 1, 0, 2, 0, 3, 0, 4]);
    let done = adu(7, 1, &[16, 0, 9, 0, 8]);
    let open = [tcp(false, 100, 0, 2, &[]), tcp(true, 500, 101, 0x12, &[])];
    let midstream = |write: &[u8]| {
        vec![
            tcp(false, 101, 501, 0x18, &write[13..]),
            tcp(true, 501, 117, 0x18, &done),
        ]
    };
    let mut gap = open.to_vec();
    gap.extend([
        tcp(false, 101, 501, 0x18, &[ask(1), ask(2), ask(3)].concat()),
        // The first answer and seven bytes of the second are lost.
        tcp(
            true,
            501 + 20,
            137,
            0x18,
            &[&answer(2)[7..], &answer(3)].concat(),
        ),
    ]);
    let mut broken = open.to_vec();
    broken.extend([
        tcp(false, 101, 501, 0x18, &[0xff; 12]),
        tcp(true, 501, 113, 0x18, &answer(1)),
    ]);
    let mut unfinished = open.to_vec();
    unfinished.extend([
        tcp(false, 101, 501, 0x18, &ask(1)),
        tcp(true, 501, 113, 0x18, &answer(1)[..5]),
    ]);
    const PAIR: &str = "candidate_unverified_boundary";
    const NO_REQUEST: &str = "request_may_lie_in_transport_loss";
    const NO_RESPONSE: &str = "response_may_lie_in_transport_loss";
    for (name, frames, expected) in [
        ("write", midstream(&plain), &[NO_REQUEST][..]),
        ("cut header", midstream(&cut), &[NO_REQUEST]),
        (
            "false message",
            midstream(&whole),
            &[
                "invalid_or_unsupported_pdu_shape_or_endpoint_role",
                NO_REQUEST,
            ],
        ),
        ("gap", gap, &[PAIR, NO_RESPONSE, NO_RESPONSE]),
        ("broken", broken, &["competing_observation"]),
        ("unfinished", unfinished, &["competing_observation"]),
    ] {
        let source = capture(&frames);
        let mut config = StreamConfig::default();
        config.base.modbus_ports = vec![2000];
        let root = pcap_evidence::engine::analyze(&source, config.base.clone()).unwrap();
        let mut snapshot: Vec<_> = root
            .transactions
            .iter()
            .map(|t| t.verdict.reason())
            .collect();
        snapshot.sort_unstable();
        assert_eq!(snapshot, expected, "{name}");
        let events = run(&source, config).events;
        let mut stream: Vec<_> = events
            .iter()
            .filter(|e| e.kind() == EventKind::Transaction)
            .map(|e| {
                json::document(e.data_json().encode())
                    .str_at("reason")
                    .to_owned()
            })
            .collect();
        stream.sort_unstable();
        assert_eq!(stream, expected, "{name}");
        let resumed = |e: &Recorded| {
            e.kind() == EventKind::Detection
                && e.data_json()
                    .encode()
                    .contains(r#""selected_from_connection":["modbus"]"#)
        };
        // The probe matches the false message itself.
        let matches = usize::from(name != "false message");
        assert_eq!(
            events.iter().filter(|e| resumed(e)).count(),
            matches,
            "{name}"
        );
    }

    // An answer in two segments, with the analysis window ending between them.
    let mut frames = open.to_vec();
    let (mut seq, mut peer) = (101, 501);
    for id in 1..=3 {
        let (q, a) = (ask(id), answer(id));
        frames.push(tcp(false, seq, peer, 0x18, &q));
        seq += q.len() as u32;
        frames.push(tcp(true, peer, seq, 0x18, &a[..9]));
        frames.push(tcp(true, peer + 9, seq, 0x18, &a[9..]));
        peer += a.len() as u32;
    }
    let mut config = StreamConfig::default();
    config.base.modbus_ports = vec![2000];
    config.window_packets = 7;
    let reasons: Vec<_> = run(&capture(&frames), config)
        .events
        .iter()
        .filter(|e| e.kind() == EventKind::Transaction)
        .map(|e| {
            json::document(e.data_json().encode())
                .str_at("reason")
                .to_owned()
        })
        .collect();
    assert_eq!(
        reasons,
        [
            "matching_identifiers_not_causality",
            "competing_observation",
            PAIR
        ]
    );
}

/// A web server on the port of IEC 104. After a lost packet a piece of a page looks like
/// messages of that. It says nothing about the rest of the connection.
#[test]
fn a_connection_keeps_the_protocol_that_it_names_itself() {
    use pcap_evidence_testkit::talk::{Network, Random, Wire};
    let test = [0x68, 4, 0x43, 0, 0, 0];
    let page = [
        b"HTTP/1.1 200 OK\r\nContent-Length: 72\r\n\r\n",
        &[b'a'; 60][..],
        &test,
        &test,
    ]
    .concat();
    let mut wire = Wire::default();
    for lost in [false, true, false] {
        wire.send(0, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
        let (start, end) = page.split_at(page.len() - 12);
        wire.send(1, start);
        if lost {
            wire.lose();
        }
        wire.send(1, end);
    }
    let captured = wire.capture(2404, 0, Network::default(), &mut Random(1));
    let config = StreamConfig {
        allow_port_hints: true,
        ..StreamConfig::default()
    };
    let events = run(&captured.bytes, config).events;
    let http = events
        .iter()
        .filter(|e| e.protocol.as_deref() == Some("http1"));
    let http: Vec<_> = http.map(|e| (e.kind().as_str(), e.direction)).collect();
    let message = |direction| ("protocol.message", Some(direction));
    // The requests, the first page, and that the second one is cut.
    let expected = [
        message(0),
        message(1),
        ("protocol.issue", Some(1)),
        message(0),
        message(0),
    ];
    assert_eq!(http, expected);
}

#[test]
fn data_on_a_syn_ack_must_match_the_observed_server_isn() {
    use tiny_capture::{capture, tcp};
    let req = [0, 1, 0, 0, 0, 6, 1, 3, 0, 9, 0, 1];
    let rsp = [0, 1, 0, 0, 0, 5, 1, 3, 2, 0x12, 0x34];
    let pair = [
        tcp(false, 100, 0, 2, &[]),
        tcp(true, 500, 101, 0x12, &[]),
        tcp(false, 101, 501, 0x18, &req),
        tcp(true, 501, 113, 0x18, &rsp),
    ];
    let mut different = rsp;
    different[10] ^= 1;
    for isn in [500, 502] {
        for snapped in [false, true] {
            let extra = tcp(true, isn, 101, 0x12, &different);
            let len = extra.len() as u32;
            let mut frames = pair.to_vec();
            frames.push(if snapped { extra[..54].to_vec() } else { extra });
            let mut raw = capture(&frames);
            let at = capture(&pair).len();
            raw[at + 12..at + 16].copy_from_slice(&len.to_le_bytes());
            let mut c = StreamConfig::default();
            c.base.modbus_ports = vec![2000];
            let root = pcap_evidence::engine::analyze(&raw, c.base.clone()).unwrap();
            assert_eq!(
                unqualified_mappings(pcap_evidence::report::analysis(&root, false).encode()) > 0,
                isn != 500
            );
            assert_eq!(
                run(&raw, c)
                    .events
                    .iter()
                    .any(|e| unqualified_mappings(e.data_json().encode()) > 0),
                isn != 500
            );
        }
    }
    // The client SYN exists, but the server ISN is still unknown at observation.
    for isn in [500, 502] {
        let extra = tcp(true, isn, 101, 0x12, &different);
        let mut frames = pair.to_vec();
        frames.insert(1, extra[..54].to_vec());
        let mut bytes = capture(&frames);
        let at = capture(&pair[..1]).len();
        bytes[at + 12..at + 16].copy_from_slice(&(extra.len() as u32).to_le_bytes());
        let mut c = StreamConfig::default();
        c.base.modbus_ports = vec![2000];
        let root = pcap_evidence::engine::analyze(&bytes, c.base.clone()).unwrap();
        assert_eq!(
            unqualified_mappings(pcap_evidence::report::analysis(&root, false).encode()) > 0,
            isn != 500
        );
        assert_eq!(
            run(&bytes, c)
                .events
                .iter()
                .any(|e| unqualified_mappings(e.data_json().encode()) > 0),
            isn != 500
        );
    }
}

#[test]
fn rejected_reassembly_returns_the_window_slot_before_the_response() {
    use tiny_capture::{capture, ipv4_fragment, tcp};
    let req = [0, 1, 0, 0, 0, 6, 1, 3, 0, 9, 0, 1];
    let rsp = [0, 1, 0, 0, 0, 5, 1, 3, 2, 0x12, 0x34];
    let mut rejected = tcp(false, 113, 501, 0x18, &req);
    rejected[50] ^= 1;
    let first = ipv4_fragment(&rejected, 0..24, true);
    let last = ipv4_fragment(&rejected, 24..32, false);
    for (middle, eligible) in [
        (vec![rejected], true),
        (vec![first.clone(), last.clone()], true),
        (vec![last, first.clone()], true),
        (vec![first], false),
    ] {
        let mut frames = vec![
            tcp(false, 100, 0, 2, &[]),
            tcp(true, 500, 101, 0x12, &[]),
            tcp(false, 101, 501, 0x18, &req),
        ];
        frames.extend(middle);
        frames.push(tcp(true, 501, 113, 0x18, &rsp));
        let mut c = StreamConfig::default();
        c.base.modbus_ports = vec![2000];
        c.base.checksum_policy = pcap_evidence_core::wire::ChecksumPolicy::RequireValid;
        c.window_packets = 4;
        let events = run(&capture(&frames), c).events;
        assert_eq!(
            events
                .iter()
                .any(|e| unqualified_mappings(e.data_json().encode()) > 0),
            eligible
        );
    }
}

#[test]
fn definitive_fragment_rejection_restores_window_activity() {
    use tiny_capture::{capture, ipv4_fragment, tcp};
    let request = [0, 1, 0, 0, 0, 6, 1, 3, 0, 9, 0, 1];
    let response = [0, 1, 0, 0, 0, 5, 1, 3, 2, 0x12, 0x34];
    let mut rejected = tcp(false, 113, 501, 0x18, &request);
    rejected[50] ^= 1;
    let first = ipv4_fragment(&rejected, 0..24, true);
    let last = ipv4_fragment(&rejected, 24..32, false);
    // Use unrelated records to keep the two representations at the same ages.
    let other = tiny_capture::tunneled("gre", 7, false, &tcp(false, 200, 0, 2, &[]));
    let reply = tcp(true, 501, 113, 0x18, &response);
    for tail in [
        vec![rejected, other.clone(), other.clone(), reply.clone()],
        vec![first.clone(), last.clone(), other.clone(), reply.clone()],
        vec![first, other.clone(), other, reply, last],
    ] {
        let mut frames = vec![
            tcp(false, 100, 0, 2, &[]),
            tcp(true, 500, 101, 0x12, &[]),
            tcp(false, 101, 501, 0x18, &request),
        ];
        frames.extend(tail);
        // The response goes on where the station was, whatever the time says.
        for (idle_frames, idle_secs, expected_cut) in [
            (3, 60, Some("idle_frame_boundary")),
            (8, 3, None),
            (8, 60, None),
        ] {
            let mut c = StreamConfig {
                idle_frames,
                ..StreamConfig::default()
            };
            c.base.idle_timeout_ns = idle_secs * 1_000_000_000;
            c.base.modbus_ports = vec![2000];
            c.base.checksum_policy = pcap_evidence_core::wire::ChecksumPolicy::RequireValid;
            let events = run(&capture(&frames), c).events;
            assert_eq!(
                events
                    .iter()
                    .any(|e| unqualified_mappings(e.data_json().encode()) > 0),
                expected_cut.is_none()
            );
            if let Some(reason) = expected_cut {
                assert!(events
                    .iter()
                    .any(|e| e.data_json().encode().contains(reason)));
            }
        }
    }
}

#[test]
fn late_server_syn_excludes_predecessor_data_without_losing_the_response() {
    use tiny_capture::{capture, tcp};
    let request = [0, 1, 0, 0, 0, 6, 1, 3, 0, 9, 0, 1];
    let response = [0, 1, 0, 0, 0, 5, 1, 3, 2, 0x12, 0x34];
    for predecessor_first in [true, false] {
        let mut frames = vec![
            tcp(false, 100, 0, 2, &[]),
            tcp(true, 500, 101, 0x12, &[]),
            tcp(true, 470, 101, 0x18, &response),
            tcp(false, 101, 501, 0x18, &request),
            tcp(true, 501, 113, 0x18, &response),
        ];
        if predecessor_first {
            frames.swap(1, 2);
        }
        let mut c = StreamConfig::default();
        c.base.modbus_ports = vec![2000];
        let raw = capture(&frames);
        let root = pcap_evidence::engine::analyze(&raw, c.base.clone()).unwrap();
        let reason = if predecessor_first {
            "stream_position_outside_syn_span"
        } else {
            "sequence_outside_known_generations"
        };
        assert!(pcap_evidence::report::analysis(&root, false)
            .encode()
            .contains(reason));
        assert!(root.flows()[0].reconstruction_errors.is_empty());
        let stream = root.flows()[0].streams[1].as_ref().unwrap();
        assert_eq!(stream.chunks[0].bytes.spans()[0].packet.frame, 5);
        assert!(root
            .transactions
            .iter()
            .any(|t| t.verdict == pcap_evidence::correlate::Verdict::Pair));
        let events = run(&raw, c).events;
        assert!(events
            .iter()
            .any(|e| e.data_json().encode().contains(reason)));
        assert!(events
            .iter()
            .any(|e| unqualified_mappings(e.data_json().encode()) > 0));
    }
}

#[test]
fn fin_uses_the_stream_lower_bound_before_and_after_the_syn_ack() {
    use tiny_capture::{capture, tcp};
    let request = [0, 1, 0, 0, 0, 6, 1, 3, 0, 9, 0, 1];
    let response = [0, 1, 0, 0, 0, 5, 1, 3, 2, 0x12, 0x34];
    for fin_seq in [480, 512] {
        for fin_first in [false, true] {
            let mut frames = vec![
                tcp(false, 100, 0, 2, &[]),
                tcp(true, 500, 101, 0x12, &[]),
                tcp(true, fin_seq, 101, 0x11, &[]),
                tcp(false, 101, 501, 0x18, &request),
                tcp(true, 501, 113, 0x18, &response),
            ];
            if fin_first {
                frames.swap(1, 2);
            }
            let source = capture(&frames);
            let mut config = StreamConfig::default();
            config.base.modbus_ports = vec![2000];
            let snapshot = pcap_evidence::engine::analyze(&source, config.base.clone()).unwrap();
            let flow = &snapshot.flows()[0];
            assert!(flow.reconstruction_errors.is_empty());
            assert_eq!(
                flow.streams[1].as_ref().unwrap().chunks[0].bytes.data(),
                &response
            );
            assert_eq!(
                flow.outside_syn_span.len(),
                usize::from(fin_first && fin_seq == 480)
            );
            assert!(snapshot
                .transactions
                .iter()
                .any(|t| t.verdict == pcap_evidence::correlate::Verdict::Pair));
            let events = run(&source, config).events;
            assert!(events
                .iter()
                .any(|e| unqualified_mappings(e.data_json().encode()) > 0));
        }
    }
}

mod provisional_transport {
    use super::*;
    use tiny_capture::{capture, ipv4_fragment, tcp};

    const REQUEST: &[u8] = &[0, 1, 0, 0, 0, 6, 1, 3, 0, 9, 0, 1];
    const RESPONSE: &[u8] = &[0, 1, 0, 0, 0, 5, 1, 3, 2, 0x12, 0x34];

    fn config() -> StreamConfig {
        let mut config = StreamConfig::default();
        config.base.modbus_ports = vec![2000];
        config
    }

    /// Both engines pair the exchange, and `expected` says whether they pair it on
    /// a connection that no omitted payload is attributed to.
    fn assert_pair(
        source: &[u8],
        config: StreamConfig,
        expected: bool,
    ) -> pcap_evidence::engine::Analysis {
        let root = pcap_evidence::engine::analyze(source, config.base.clone()).unwrap();
        assert_eq!(lossless_pairs(&root) > 0, expected);
        assert_eq!(lossless_mappings(&run(source, config).events) > 0, expected);
        root
    }

    /// As [`assert_pair`], where the number of an empty packet says that the server sent more than
    /// the capture has.
    fn assert_pair_before_a_gap(
        source: &[u8],
        config: StreamConfig,
    ) -> pcap_evidence::engine::Analysis {
        let root = assert_pair(source, config.clone(), false);
        assert!(root.transactions.iter().any(|t| t.verdict.is_pair()));
        let events = run(source, config).events;
        let mapped = |e: &Recorded| e.data_json().encode().contains("read_mapping");
        assert!(events
            .iter()
            .any(|e| e.kind() == EventKind::Transaction && mapped(e)));
        let gaps = &root.flows()[0].streams[1].as_ref().unwrap().gaps;
        assert_eq!(gaps.len(), 1);
        root
    }

    fn timed_capture(frames: &[Vec<u8>], seconds: &[u32]) -> Vec<u8> {
        assert_eq!(frames.len(), seconds.len());
        let mut source = capture(frames);
        let mut record = 24;
        for (frame, time) in frames.iter().zip(seconds) {
            source[record..record + 4].copy_from_slice(&time.to_le_bytes());
            record += 16 + frame.len();
        }
        source
    }

    #[test]
    fn omitted_opening_syn_uses_the_corrected_close() {
        let syn = tcp(false, 100, 0, 2, &[]);
        let request = tcp(false, 101, 501, 0x18, REQUEST);
        let fin = tcp(false, 113, 501, 0x11, &[]);
        let early_fin = tcp(true, 499, 114, 0x11, &[]);
        let syn_ack = tcp(true, 500, 101, 0x12, &[]);
        let response = tcp(true, 501, 114, 0x18, RESPONSE);
        let tentative = vec![
            syn.clone(),
            request.clone(),
            fin.clone(),
            early_fin,
            syn_ack.clone(),
            response.clone(),
        ];
        let closed = vec![
            syn,
            syn_ack,
            request,
            response,
            fin,
            tcp(true, 512, 114, 0x11, &[]),
        ];
        assert_pair(&capture(&tentative), config(), true);
        for (exchange, insert, isn, paired) in [
            (&tentative, 3, 100, false),
            (&tentative, 4, 100, false),
            (&tentative, 5, 100, false),
            (&tentative, 4, 200, true),
            (&closed, 6, 100, true),
        ] {
            let full = tcp(false, isn, 0, 2, REQUEST);
            for snapped in [false, true] {
                let mut frames = exchange.clone();
                let prefix = if snapped {
                    full[..48].to_vec()
                } else {
                    ipv4_fragment(&full, 0..24, true)
                };
                frames.insert(insert, prefix);
                let mut source = capture(&frames);
                if snapped {
                    let record = 24 + frames[..insert].iter().map(|p| 16 + p.len()).sum::<usize>();
                    source[record + 12..record + 16]
                        .copy_from_slice(&(full.len() as u32).to_le_bytes());
                }
                let root = assert_pair(&source, config(), paired);
                assert_eq!(
                    root.flows()[0].uncertain_payload.map(|p| p.frame),
                    (!paired).then_some(insert as u64 + 1)
                );
            }
        }
    }

    #[test]
    fn pending_tunnel_checksums_use_the_covered_udp_bytes() {
        use pcap_evidence_core::wire::{internet_checksum, ChecksumPolicy};

        let wrap = |frame: Vec<u8>, reverse| tiny_capture::tunneled("vxlan", 7, reverse, &frame);
        let exchange = [
            wrap(tcp(false, 100, 0, 2, &[]), false),
            wrap(tcp(true, 500, 101, 0x12, &[]), true),
            wrap(tcp(false, 101, 501, 0x18, REQUEST), false),
            wrap(tcp(true, 501, 113, 0x18, RESPONSE), true),
        ];
        for valid in [true, false] {
            let mut frame = wrap(tcp(false, 113, 512, 0x18, REQUEST), false);
            let mut covered = frame[26..34].to_vec();
            covered.extend_from_slice(&[0, 17]);
            covered.extend_from_slice(&frame[38..40]);
            covered.extend_from_slice(&frame[34..]);
            let sum = internet_checksum(&covered);
            let sum = if sum == 0 { u16::MAX } else { sum };
            let transmitted = if valid {
                sum
            } else if sum == 1 {
                2
            } else {
                1
            };
            frame[40..42].copy_from_slice(&transmitted.to_be_bytes());
            // The second fragment finishes the UDP extent. More IP bytes follow.
            frame.resize(34 + 96, 0);
            let first = ipv4_fragment(&frame, 0..64, true);
            let next = ipv4_fragment(&frame, 64..88, true);
            for (tail, covered) in [
                (vec![first.clone()], false),
                (vec![first.clone(), next.clone()], true),
                (vec![next.clone(), first.clone()], true),
                (vec![first.clone(), next, first], true),
            ] {
                let mut frames = exchange.to_vec();
                frames.extend(tail);
                let mut c = config();
                c.base.checksum_policy = ChecksumPolicy::RequireValid;
                assert_eq!(
                    run(&capture(&frames), c)
                        .events
                        .iter()
                        .any(|e| unqualified_mappings(e.data_json().encode()) > 0),
                    covered && !valid
                );
            }
        }
    }

    #[test]
    fn completing_fragment_is_adjudicated_before_idle_frame_expiry() {
        let mut duplicate = tcp(false, 113, 501, 0x18, REQUEST);
        duplicate[50] ^= 1;
        let first = ipv4_fragment(&duplicate, 0..24, true);
        let last = ipv4_fragment(&duplicate, 24..32, false);
        let unrelated = tiny_capture::tunneled("gre", 7, false, &tcp(false, 200, 0, 2, &[]));
        for (tail, paired) in [
            (vec![first.clone(), last], true),
            (vec![first, unrelated], false),
            (vec![duplicate.clone(), duplicate], true),
        ] {
            let mut frames = vec![
                tcp(false, 100, 0, 2, &[]),
                tcp(true, 500, 101, 0x12, &[]),
                tcp(false, 101, 501, 0x18, REQUEST),
                tcp(true, 501, 113, 0x18, RESPONSE),
            ];
            frames.extend(tail);
            let mut c = config();
            c.idle_frames = 1;
            c.base.checksum_policy = pcap_evidence_core::wire::ChecksumPolicy::RequireValid;
            assert_pair(&capture(&frames), c, paired);
        }
    }

    #[test]
    fn provisional_loss_uses_the_final_admitted_idle_interval() {
        let extra = tcp(false, 113, 501, 0x18, REQUEST);
        let first = ipv4_fragment(&extra, 0..24, true);
        for response_first in [false, true] {
            for (fragment_time, response_time, paired) in [
                (124, 123, false),
                (243, 123, false),
                // The missing bytes go on where the client was, so time says nothing.
                (244, 123, false),
                (124, 124, false),
            ] {
                let mut frames = vec![
                    tcp(false, 100, 0, 2, &[]),
                    tcp(true, 500, 101, 0x12, &[]),
                    tcp(false, 101, 501, 0x18, REQUEST),
                    first.clone(),
                    tcp(true, 501, 113, 0x18, RESPONSE),
                ];
                let mut seconds = [0, 1, 3, fragment_time, response_time];
                if response_first {
                    frames.swap(3, 4);
                    seconds.swap(3, 4);
                }
                let root = assert_pair(&timed_capture(&frames, &seconds), config(), paired);
                if response_time == 123 {
                    assert_eq!(root.flows().len(), 1);
                    assert_eq!(root.flows()[0].uncertain_payload.is_some(), !paired);
                }
            }
        }
    }

    #[test]
    fn peer_syn_ack_replaces_a_provisional_origin_beyond_the_span() {
        for fin_seq in [372, 373, 630] {
            for fin_first in [true, false] {
                let mut frames = vec![
                    tcp(false, 100, 0, 2, &[]),
                    tcp(true, 500, 101, 0x12, &[]),
                    tcp(true, fin_seq, 101, 0x11, &[]),
                    tcp(false, 101, 501, 0x18, REQUEST),
                    tcp(true, 501, 113, 0x18, RESPONSE),
                ];
                if fin_first {
                    frames.swap(1, 2);
                }
                let mut c = config();
                c.base.limits.max_stream_span = 128;
                c.window_payload = 128;
                assert_eq!(assert_pair(&capture(&frames), c, true).flows().len(), 1);
            }
        }
        // Both client SYN extents include the acknowledged position.
        let mut frames = vec![
            tcp(false, 100, 0, 2, REQUEST),
            tcp(true, 372, 101, 0x11, &[]),
            tcp(false, 107, 0, 2, &[]),
            tcp(true, 500, 108, 0x12, &[]),
        ];
        let mut c = config();
        c.base.limits.max_stream_span = 128;
        c.window_payload = 128;
        // The FIN of the first one contradicts the SYN of the server, which leaves the other.
        let last = |frames: &[Vec<u8>]| {
            let root = pcap_evidence::engine::analyze(&capture(frames), c.base.clone()).unwrap();
            root.packets.last().unwrap().disposition.clone()
        };
        assert!(matches!(
            last(&frames),
            pcap_evidence::engine::Disposition::Tcp { flow: 1, .. }
        ));
        frames.remove(1);
        assert!(matches!(last(&frames),
            pcap_evidence::engine::Disposition::Ambiguous { flows } if flows == [0,1]));
        assert!(run(&capture(&frames), c)
            .events
            .iter()
            .any(|e| e.data_json().encode().contains("ambiguous_generation")));
    }

    #[test]
    fn syn_ack_matches_only_the_observed_peer_syn_extent() {
        for isn in [100u32, u32::MAX - 5] {
            for origin in [None, Some(372)] {
                for offset in [0, 1, 6, 13, 14] {
                    let mut frames = vec![tcp(false, isn, 0, 2, REQUEST)];
                    if let Some(origin) = origin {
                        frames.push(tcp(true, origin, isn.wrapping_add(1), 0x11, &[]));
                    }
                    frames.push(tcp(true, 500, isn.wrapping_add(offset), 0x12, &[]));
                    frames.push(tcp(true, 501, isn.wrapping_add(13), 0x18, RESPONSE));
                    let source = capture(&frames);
                    let mut c = config();
                    c.base.limits.max_stream_span = 128;
                    c.window_payload = 128;
                    let root = pcap_evidence::engine::analyze(&source, c.base.clone()).unwrap();
                    let verified = (1..=13).contains(&offset);
                    assert_eq!(
                        root.transactions
                            .iter()
                            .any(|t| t.verdict == pcap_evidence::correlate::Verdict::Pair),
                        verified
                    );
                    assert_eq!(
                        run(&source, c).events.iter().any(|e| {
                            e.kind() == EventKind::Transaction
                                && json::document(e.data_json().encode())
                                    .any_member("reason", "matching_identifiers_not_causality")
                        }),
                        verified
                    );
                }
            }
        }
    }

    #[test]
    fn refusing_a_complete_fragment_set_respects_the_checksum_policy() {
        for tunnel in [false, true] {
            let wrap = |frame: Vec<u8>, reverse| {
                if tunnel {
                    tiny_capture::tunneled("vxlan", 7, reverse, &frame)
                } else {
                    frame
                }
            };
            for invalid in [false, true] {
                let mut duplicate = wrap(tcp(false, 113, 501, 0x18, REQUEST), false);
                if invalid {
                    let checksum = if tunnel { 40 } else { 50 };
                    duplicate[checksum] ^= 1;
                }
                let size = duplicate.len() - 34;
                let split = if tunnel { 72 } else { 24 };
                for tail_first in [false, true] {
                    let mut pieces = [
                        ipv4_fragment(&duplicate, 0..split, true),
                        ipv4_fragment(&duplicate, split..size, false),
                    ];
                    if tail_first {
                        pieces.reverse();
                    }
                    let mut frames = vec![
                        wrap(tcp(false, 100, 0, 2, &[]), false),
                        wrap(tcp(true, 500, 101, 0x12, &[]), true),
                        wrap(tcp(false, 101, 501, 0x18, REQUEST), false),
                        wrap(tcp(true, 501, 113, 0x18, RESPONSE), true),
                    ];
                    frames.extend(pieces);
                    for strict in [false, true] {
                        let mut c = config();
                        c.base.limits.max_fragments_per_set = 1;
                        if strict {
                            c.base.checksum_policy =
                                pcap_evidence_core::wire::ChecksumPolicy::RequireValid;
                        }
                        let events = run(&capture(&frames), c).events;
                        assert!(events
                            .iter()
                            .any(|e| e.data_json().encode().contains("fragment_context_reset")));
                        assert_eq!(
                            events
                                .iter()
                                .any(|e| unqualified_mappings(e.data_json().encode()) > 0),
                            strict && invalid
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn oversized_reassembly_uses_the_generation_at_completion() {
        let mut next = REQUEST.to_vec();
        next[9] = 11;
        let large = tcp(false, 113, 512, 0x18, &REQUEST.repeat(4));
        let first = ipv4_fragment(&large, 0..24, true);
        let last = ipv4_fragment(&large, 24..68, false);
        for completion in [123, 124] {
            for fragments in [
                vec![large.clone()],
                vec![first.clone(), last.clone()],
                vec![last.clone(), first.clone()],
            ] {
                let mut frames = vec![
                    tcp(false, 100, 0, 2, &[]),
                    tcp(true, 500, 101, 0x12, &[]),
                    tcp(false, 101, 501, 0x18, REQUEST),
                    tcp(true, 501, 113, 0x18, RESPONSE),
                    tcp(false, 100_000_000, 0, 2, &[]),
                    tcp(true, 200_000_000, 100_000_001, 0x12, &[]),
                    tcp(false, 100_000_001, 200_000_001, 0x18, &next),
                ];
                let mut seconds = vec![0, 1, 2, 3, 121, 122, 122];
                if fragments.len() == 2 {
                    seconds.push(122);
                }
                frames.extend(fragments);
                frames.push(tcp(true, 200_000_001, 100_000_013, 0x18, RESPONSE));
                seconds.extend([completion, 127]);
                let mut c = config();
                c.window_payload = 46;
                let events = run(&timed_capture(&frames, &seconds), c).events;
                let addresses: Vec<_> = events
                    .iter()
                    .filter(|e| {
                        e.kind() == EventKind::Transaction
                            && unqualified_mappings(e.data_json().encode()) > 0
                    })
                    .map(|e| e.data_json().encode())
                    .collect();
                assert!(addresses
                    .iter()
                    .any(|v| json::document(v).any_member("starting_address_zero_based", &11u64)));
                assert_eq!(
                    addresses
                        .iter()
                        .any(|v| json::document(v)
                            .any_member("starting_address_zero_based", &9u64)),
                    completion > 123
                );
            }
        }
    }

    #[test]
    fn omitted_syn_ack_matches_the_final_extent_of_the_peer_syn() {
        for early_data in [false, true] {
            for (ack, paired) in [(100, true), (101, false), (113, false), (114, true)] {
                let syn = tcp(false, 100, 0, 2, REQUEST);
                let partial = tcp(true, 500, ack, 0x12, RESPONSE);
                let mut frames = vec![tcp(false, 100, 0, 2, &[]), tcp(true, 500, 101, 0x12, &[])];
                if early_data {
                    frames.push(syn.clone());
                }
                let record = capture(&frames).len();
                frames.push(partial[..54].to_vec());
                if !early_data {
                    frames.push(syn);
                }
                frames.push(tcp(true, 501, 113, 0x18, RESPONSE));
                let mut source = capture(&frames);
                source[record + 12..record + 16]
                    .copy_from_slice(&(partial.len() as u32).to_le_bytes());
                assert_pair(&source, config(), paired);
            }
        }
    }

    #[test]
    fn exhausted_loss_attribution_aborts_before_publishing_a_pair() {
        for old_sequence in [498, 500] {
            let mut request = REQUEST.to_vec();
            request[9] = 17;
            let mut frames = vec![
                tcp(false, 1000, 0, 2, &[]),
                tcp(true, old_sequence, 2013, 0x18, RESPONSE),
                tcp(false, 2000, 0, 2, &request),
                tcp(true, 499, 2013, 0x12, RESPONSE),
            ];
            let mut omitted = Vec::new();
            for isn in [3000, 4000] {
                let frame = tcp(false, isn, 0, 2, REQUEST);
                omitted.push((capture(&frames).len(), frame.len() as u32));
                frames.push(frame[..54].to_vec());
            }
            frames.push(tcp(true, 550, 1001, 0x12, &[]));
            let mut source = capture(&frames);
            for (pos, wire_len) in omitted {
                source[pos + 12..pos + 16].copy_from_slice(&wire_len.to_le_bytes());
            }
            for checks in [5, 6, 32] {
                let mut c = config();
                c.base.limits.max_correlation_checks = checks;
                let mut out = Collect::default();
                let registry = Registry::builtins(&c).unwrap();
                let result = analyze_reader(&source[..], c, &registry, &mut out);
                if checks < 6 {
                    assert_eq!(
                        result.unwrap_err().field,
                        "unretained_tcp_generation_checks"
                    );
                    assert_eq!(out.events.last().unwrap().kind(), EventKind::CaptureAborted);
                } else {
                    result.unwrap();
                    assert_eq!(
                        out.events.last().unwrap().kind(),
                        EventKind::CaptureComplete
                    );
                }
                assert_eq!(
                    out.events
                        .iter()
                        .any(|e| unqualified_mappings(e.data_json().encode()) > 0),
                    checks >= 6 && old_sequence < 500
                );
            }
        }
    }

    #[test]
    fn displaced_payload_keeps_its_original_arrival_for_later_generations() {
        let frames = [
            tcp(false, 1000, 0, 2, &[]),
            tcp(true, 500, 2013, 0x18, RESPONSE),
            tcp(false, 2000, 0, 2, REQUEST),
            tcp(true, 499, 2013, 0x12, RESPONSE),
            tcp(true, 550, 1001, 0x12, &[]),
        ];
        // The correcting SYN-ACK arrives after the second exchange, but its
        // timestamp and acknowledgement place it in the first generation.
        for (second_syn, paired) in [(121, false), (122, true)] {
            let source = timed_capture(&frames, &[0, 1, second_syn, second_syn + 1, 2]);
            let root = pcap_evidence::engine::analyze(&source, config().base).unwrap();
            assert_eq!(root.flows().len(), 2);
            assert_eq!(root.flows()[1].uncertain_payload.is_none(), paired);
            assert_eq!(
                root.transactions
                    .iter()
                    .any(|t| t.verdict == pcap_evidence::correlate::Verdict::Pair),
                paired
            );
        }
    }

    #[test]
    fn completed_fragment_replaces_the_provisional_loss_before_a_cut() {
        let extra = tcp(false, 113, 512, 0x18, REQUEST);
        let first = ipv4_fragment(&extra, 0..24, true);
        let last = ipv4_fragment(&extra, 24..32, false);
        for (time, bytes, cap, paired) in [
            (124, 512, 8, false),
            (123, 512, 8, false),
            (5, 28, 8, true),
            (124, 512, 1, false),
            (123, 512, 1, false),
        ] {
            for reverse in [false, true] {
                let mut frames = vec![
                    tcp(false, 100, 0, 2, &[]),
                    tcp(true, 500, 101, 0x12, &[]),
                    tcp(false, 101, 501, 0x18, REQUEST),
                    tcp(true, 501, 113, 0x18, RESPONSE),
                    first.clone(),
                    last.clone(),
                ];
                if reverse {
                    frames.swap(4, 5);
                }
                let mut c = config();
                c.window_payload = bytes;
                c.base.limits.max_fragments_per_set = cap;
                let source = timed_capture(&frames, &[0, 1, 2, 3, 4, time]);
                let events = run(&source, c).events;
                assert_eq!(
                    events
                        .iter()
                        .any(|e| unqualified_mappings(e.data_json().encode()) > 0),
                    paired,
                    "completion {time}, window {bytes}, cap {cap}, reverse {reverse}"
                );
            }
        }
    }

    #[test]
    fn pending_syn_ack_uses_the_same_peer_handshake_as_a_complete_segment() {
        for (ack, belongs) in [(101, true), (102, false)] {
            let syn_ack = tcp(true, 500, ack, 0x12, RESPONSE);
            let frames = [
                tcp(false, 100, 0, 2, &[]),
                tcp(true, 372, 101, 0x11, &[]),
                ipv4_fragment(&syn_ack, 0..24, true),
            ];
            let mut c = config();
            c.base.limits.max_stream_span = 128;
            c.window_payload = 128;
            let source = capture(&frames);
            let root = pcap_evidence::engine::analyze(&source, c.base.clone()).unwrap();
            assert_eq!(root.flows()[0].uncertain_payload.is_some(), belongs);
            assert_eq!(
                run(&source, c).events.iter().any(|e| {
                    e.data_json()
                        .encode()
                        .contains("tcp_generation_payload_uncertain")
                }),
                belongs
            );
        }
    }

    #[test]
    fn a_late_handshake_releases_window_bytes_before_admission() {
        for on_syn in [false, true] {
            for window in [22, 23, 34] {
                let old = tcp(true, 470, 101, 0x18, RESPONSE);
                let mut frames = vec![
                    tcp(false, 100, 0, 2, &[]),
                    old,
                    tcp(false, 101, 501, 0x18, REQUEST),
                    tcp(true, 500, 101, 0x12, if on_syn { RESPONSE } else { &[] }),
                ];
                if !on_syn {
                    frames.push(tcp(true, 501, 113, 0x18, RESPONSE));
                }
                let mut c = config();
                c.window_payload = window;
                let events = run(&capture(&frames), c).events;
                // Data on the SYN-ACK acknowledges only the SYN, so it answers no request.
                assert_eq!(
                    events
                        .iter()
                        .any(|e| unqualified_mappings(e.data_json().encode()) > 0),
                    window >= 23 && !on_syn,
                    "window {window}, data on SYN {on_syn}"
                );
                assert_eq!(
                    events.iter().any(|e| e
                        .data_json()
                        .encode()
                        .contains("reconstruction_window_budget")),
                    window < 23
                );
            }
        }
    }

    #[test]
    fn correcting_one_window_does_not_evict_an_independent_tuple() {
        let frames = [
            tiny_capture::tunneled("gre", 7, false, &tcp(false, 100, 0, 2, &[])),
            tiny_capture::tunneled("gre", 7, false, &tcp(false, 101, 501, 0x18, REQUEST)),
            tcp(false, 100, 0, 2, &[]),
            tcp(true, 470, 101, 0x18, RESPONSE),
            tcp(false, 101, 501, 0x18, REQUEST),
            tcp(true, 500, 101, 0x12, &[]),
            tcp(true, 501, 113, 0x18, RESPONSE),
        ];
        let mut c = config();
        c.window_payload = 35;
        c.max_active_payload = 35;
        let events = run(&capture(&frames), c).events;
        assert!(events
            .iter()
            .any(|e| unqualified_mappings(e.data_json().encode()) > 0));
        assert!(!events
            .iter()
            .any(|e| e.data_json().encode().contains("active_state_budget")));
    }

    #[test]
    fn loss_uses_the_final_syn_span_in_both_arrival_orders() {
        for after_syn in [false, true] {
            for seq in [512, 629, 630] {
                let mut frames = vec![tcp(false, 100, 0, 2, &[]), tcp(true, 374, 101, 0x11, &[])];
                let syn = tcp(true, 500, 101, 0x12, &[]);
                let omitted = tcp(true, seq, 113, 0x18, RESPONSE);
                if after_syn {
                    frames.push(syn.clone());
                }
                let record = capture(&frames).len();
                frames.push(omitted[..54].to_vec());
                if !after_syn {
                    frames.push(syn);
                }
                frames.push(tcp(false, 101, 501, 0x18, REQUEST));
                frames.push(tcp(true, 501, 113, 0x18, RESPONSE));
                let mut bytes = capture(&frames);
                bytes[record + 12..record + 16]
                    .copy_from_slice(&(omitted.len() as u32).to_le_bytes());
                let mut c = config();
                c.base.limits.max_stream_span = 128;
                c.window_payload = 128;
                let root = assert_pair(&bytes, c, seq > 629);
                assert_eq!(root.flows()[0].uncertain_payload.is_some(), seq <= 629);
            }
        }
    }

    #[test]
    fn retained_data_outside_the_final_span_cannot_discard_an_in_span_response() {
        for before_syn in [true, false] {
            let mut frames = vec![
                tcp(false, 100, 0, 2, &[]),
                tcp(true, 565, 101, 0x10, &[]),
                tcp(true, 500, 101, 0x12, &[]),
                tcp(true, 630, 101, 0x18, RESPONSE),
                tcp(false, 101, 501, 0x18, REQUEST),
                tcp(true, 501, 113, 0x18, RESPONSE),
            ];
            if before_syn {
                frames.swap(2, 3);
            }
            let mut c = config();
            c.base.limits.max_stream_span = 128;
            c.window_payload = 128;
            let root = assert_pair_before_a_gap(&capture(&frames), c);
            assert_eq!(
                root.flows()[0].outside_syn_span.len(),
                usize::from(before_syn)
            );
            assert!(root.flows()[0].reconstruction_errors.is_empty());
        }
    }

    #[test]
    fn fully_observed_empty_fin_preserves_payload_evidence_under_ambiguous_assignment() {
        let fin = tcp(true, 512, 113, 0x11, &[]);
        let first = ipv4_fragment(&fin, 0..16, true);
        let last = ipv4_fragment(&fin, 16..20, false);
        for (tail, complete) in [
            (vec![fin], true),
            (vec![first.clone()], false),
            (vec![first, last], true),
        ] {
            let mut frames = vec![
                tcp(false, 100, 0, 2, &[]),
                tcp(true, 500, 101, 0x12, &[]),
                tcp(false, 101, 501, 0x18, REQUEST),
                tcp(true, 501, 113, 0x18, RESPONSE),
                tcp(true, 512, 113, 0x14, &[]),
                // The FIN of the connection before is late, or the new one lost packets.
                tcp(false, 102, 0, 2, &[]),
                tcp(true, 502, 103, 0x12, &[]),
            ];
            frames.extend(tail);
            let root = assert_pair(&capture(&frames), config(), complete);
            assert_eq!(root.flows().len(), 2);
            if complete {
                assert!(matches!(&root.packets.last().unwrap().disposition,
                    pcap_evidence::engine::Disposition::Ambiguous {flows} if flows.len()==2));
            }
        }
    }

    #[test]
    fn omitted_syn_ack_can_disprove_a_provisional_close() {
        use pcap_evidence::engine::ApplicationData;

        // The server SYN is missing, but both FINs and a contiguous exchange were captured.
        let exchange = [
            tcp(false, 100, 0, 2, &[]),
            tcp(false, 101, 501, 0x18, REQUEST),
            tcp(true, 501, 113, 0x18, RESPONSE),
            tcp(false, 113, 512, 0x11, &[]),
            tcp(true, 512, 114, 0x11, &[]),
        ];
        let empty_syn_ack = tiny_capture::tcp_with_options(true, 512, 101, 0x12, &[1; 4], &[]);
        let mut frames = exchange.to_vec();
        frames.push(empty_syn_ack[..54].to_vec());
        let mut source = capture(&frames);
        let last_record = source.len() - 54 - 16;
        source[last_record + 12..last_record + 16]
            .copy_from_slice(&(empty_syn_ack.len() as u32).to_le_bytes());
        let root = assert_pair(&source, config(), true);
        assert!(root.flows()[0].uncertain_payload.is_none());

        for (isn, ack, paired) in [(512, 101, false), (500, 101, true), (512, 100, true)] {
            let syn_ack = tcp(true, isn, ack, 0x12, RESPONSE);
            for snapped in [false, true] {
                let mut frames = exchange.to_vec();
                frames.push(if snapped {
                    syn_ack[..48].to_vec()
                } else {
                    ipv4_fragment(&syn_ack, 0..24, true)
                });
                let mut source = capture(&frames);
                if snapped {
                    let record = source.len() - 48 - 16;
                    source[record + 12..record + 16]
                        .copy_from_slice(&(syn_ack.len() as u32).to_le_bytes());
                }
                for slots in [5, 32] {
                    let mut c = config();
                    c.window_packets = slots;
                    let root = assert_pair(&source, c, paired);
                    assert_eq!(
                        root.flows()[0].uncertain_payload.map(|p| p.frame),
                        (!paired).then_some(6)
                    );
                    let messages: usize = root
                        .applications()
                        .iter()
                        .filter_map(|app| match &app.data {
                            ApplicationData::Modbus(m) => Some(m.messages.len()),
                            _ => None,
                        })
                        .sum();
                    assert_eq!(messages, 2);
                }
            }
        }
    }

    #[test]
    fn omitted_syn_ack_uses_the_close_at_its_arrival() {
        // The observed ACK seeds a provisional origin at 600. Only the
        // acknowledged client SYN links the omitted server handshake to this flow.
        let exchange = [
            tcp(false, 100, 0, 2, &[]),
            tcp(true, 600, 101, 0x10, &[]),
            tcp(false, 101, 501, 0x18, REQUEST),
            tcp(true, 501, 113, 0x18, RESPONSE),
        ];
        let omitted = ipv4_fragment(&tcp(true, 469, 101, 0x12, RESPONSE), 0..24, true);
        let fins = vec![
            tcp(false, 113, 512, 0x11, &[]),
            tcp(true, 512, 114, 0x11, &[]),
        ];
        let reset = vec![tcp(true, 512, 113, 0x14, &[])];
        // Without a FIN, the number of that ACK says that the server sent more.
        for (close, ends) in [(fins, true), (reset, false)] {
            for position in 0..=close.len() {
                let mut frames = exchange.to_vec();
                frames.extend_from_slice(&close);
                frames.insert(exchange.len() + position, omitted.clone());
                let mut c = config();
                c.base.limits.max_stream_span = 128;
                c.window_payload = 128;
                let after_close = position == close.len();
                let root = assert_pair(&capture(&frames), c, after_close && ends);
                assert!(root.transactions.iter().any(|t| t.verdict.is_pair()));
                let frame = (exchange.len() + position + 1) as u64;
                assert_eq!(
                    root.flows()[0].uncertain_payload.map(|p| p.frame),
                    (!after_close).then_some(frame)
                );
            }
        }
    }

    #[test]
    fn a_delayed_syn_ack_can_disprove_a_provisional_close() {
        for (server_fin, acknowledgement, count) in [(480, 101, 1), (512, 101, 2), (480, 99, 2)] {
            let frames = [
                tcp(false, 100, 0, 2, &[]),
                tcp(true, server_fin, 101, 0x11, &[]),
                tcp(false, 101, 501, 0x18, REQUEST),
                tcp(false, 113, 501, 0x11, &[]),
                tcp(true, 500, acknowledgement, 0x12, &[]),
                tcp(true, 501, 113, 0x18, RESPONSE),
            ];
            let root = assert_pair(&capture(&frames), config(), count == 1);
            assert_eq!(root.flows().len(), count);
            assert_eq!(root.flows()[0].closed, count == 2);
        }
    }

    #[test]
    fn undecided_fragment_timestamp_cannot_cut_the_window() {
        let mut bad = tcp(false, 113, 501, 0x18, REQUEST);
        bad[50] ^= 1;
        // The second is later than allowed, but goes on where the station was.
        for response_time in [8000, 8001] {
            for fragmented in [false, true] {
                let mut frames = vec![
                    tcp(false, 100, 0, 2, &[]),
                    tcp(true, 500, 101, 0x12, &[]),
                    tcp(false, 101, 501, 0x10, &[]),
                    tcp(false, 101, 501, 0x18, REQUEST),
                ];
                frames.push(if fragmented {
                    ipv4_fragment(&bad, 0..24, true)
                } else {
                    bad.clone()
                });
                frames.push(tcp(true, 501, 113, 0x18, RESPONSE));
                if fragmented {
                    frames.push(ipv4_fragment(&bad, 24..32, false));
                }
                let mut source = capture(&frames);
                let mut at = 24;
                for (frame, micros) in
                    frames
                        .iter()
                        .zip([0u32, 1000, 2000, 3000, 9000, response_time, 10000])
                {
                    source[at..at + 4].copy_from_slice(&1u32.to_le_bytes());
                    source[at + 4..at + 8].copy_from_slice(&micros.to_le_bytes());
                    at += 16 + frame.len();
                }
                let mut c = config();
                c.base.idle_timeout_ns = 5_000_000;
                c.base.checksum_policy = pcap_evidence_core::wire::ChecksumPolicy::RequireValid;
                let events = run(&source, c).events;
                assert!(events
                    .iter()
                    .any(|e| unqualified_mappings(e.data_json().encode()) > 0));
                assert!(!events
                    .iter()
                    .any(|e| e.data_json().encode().contains("idle_time_boundary")));
            }
        }
    }
}

/// R5: the stream raises the snapshot decoder's Modbus issue names; a cut at
/// the end of a run also says where the run ended.
#[test]
fn modbus_issue_names_match_the_snapshot_and_record_the_cut() {
    use tiny_capture::{capture, tcp};
    let req = [0, 1, 0, 0, 0, 6, 1, 3, 0, 9, 0, 1];
    let issues = |raw: &[u8]| -> Vec<(String, String)> {
        let mut config = StreamConfig::default();
        config.base.modbus_ports = vec![2000];
        run(raw, config)
            .events
            .iter()
            .filter(|e| e.kind() == EventKind::ProtocolIssue)
            .map(|e| {
                let data = json::document(e.data_json().encode());
                (
                    data.str_at("reason").to_owned(),
                    data.get("cut_at")
                        .map(|cut| cut.as_str().unwrap_or_default().to_owned())
                        .unwrap_or_default(),
                )
            })
            .collect()
    };
    let mut tail = req.to_vec();
    tail.extend_from_slice(&req[..6]);
    let anchored = capture(&[
        tcp(false, 100, 0, 2, &[]),
        tcp(true, 500, 101, 0x12, &[]),
        tcp(false, 101, 501, 0x18, &tail),
    ]);
    assert_eq!(
        issues(&anchored),
        [(
            "truncated_modbus_mbap".to_owned(),
            "gap_or_window_end".to_owned()
        )]
    );
    let mut adu_cut = req.to_vec();
    adu_cut.extend_from_slice(&req[..11]);
    let midstream = capture(&[tcp(false, 101, 501, 0x18, &adu_cut)]);
    let names: Vec<_> = issues(&midstream)
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    assert_eq!(
        names,
        ["modbus_start_boundary_unverified", "truncated_modbus_adu"]
    );
}

/// An exhausted DNP3 verification budget ends the run: as a protocol issue it
/// let the correlator judge the surviving request alone as unanswered.
#[test]
fn an_exhausted_dnp3_correlation_budget_aborts_instead_of_judging_one_side() {
    let source = capture("dnp3_split_valid.pcap");
    let mut paired = None;
    for checks in 1..=400 {
        let mut c = StreamConfig::default();
        c.base.limits.max_correlation_checks = checks;
        let registry = Registry::builtins(&c).unwrap();
        let mut out = Collect::default();
        match analyze_reader(&source[..], c, &registry, &mut out) {
            Err(error) => {
                assert_eq!(error.code, pcap_evidence_core::ErrorCode::LimitExceeded);
                assert_eq!(out.events.last().unwrap().kind(), EventKind::CaptureAborted);
            }
            Ok(_) => {
                // Whenever the run completes, no transaction is an absence verdict.
                let transactions: Vec<_> = out
                    .events
                    .iter()
                    .filter(|e| e.kind() == EventKind::Transaction)
                    .collect();
                assert!(!transactions.is_empty(), "checks {checks}");
                for e in &transactions {
                    let data = e.data_json().encode();
                    assert!(
                        !data.contains("unanswered") && !data.contains("orphan"),
                        "checks {checks}: {data}\n{:?}",
                        out.events
                            .iter()
                            .filter(|e| e.kind() == EventKind::ProtocolIssue)
                            .map(|e| e.data_json().encode())
                            .collect::<Vec<_>>()
                    );
                }
                paired.get_or_insert(checks);
            }
        }
    }
    assert!(paired.is_some(), "the default-size budget must complete");
}

/// A deferred unit's reservation covers its first event; the issues it adds
/// draw on what the window has left instead of failing the capture.
#[test]
fn a_deferred_unit_draws_its_issues_from_the_window_allowance() {
    let source = capture("modbus_mei_exception_reuse.pcap");
    let run = |messages: usize| {
        let mut c = StreamConfig {
            max_plugin_events: 128,
            ..Default::default()
        };
        c.base.limits.max_protocol_messages = messages;
        let registry = Registry::builtins(&c).unwrap();
        let mut out = Collect::default();
        analyze_reader(&source[..], c, &registry, &mut out).map(|_| out.events.len())
    };
    // Deferral is active only when the message allowance is below the event
    // allowance; it must not cost the capture.
    assert!(run(10).is_ok());
    assert!(run(20_000).is_ok());
}

/// Each tunnel context gets an equal share of the fragment sets; a share
/// below one would let the contexts together exceed the configured cap.
#[test]
fn fewer_fragment_sets_than_tunnel_contexts_is_refused() {
    let mut c = StreamConfig::default();
    c.base.limits.max_fragment_sets = c.max_tunnel_contexts - 1;
    assert!(c.validate().is_err());
    c.base.limits.max_fragment_sets = c.max_tunnel_contexts;
    c.validate().unwrap();
    assert_eq!(c.fragment_limits().max_fragment_sets, 1);
}

/// The stream DNP3 decoder starts from the configured native limits; the
/// analyzer's own allowance can narrow them, never raise them.
#[test]
fn the_dnp3_decoder_keeps_the_configured_message_limit() {
    use pcap_evidence_testkit::dnp3::link_frame;
    use tiny_capture::{capture, tcp};
    // Two link-only frames (REQUEST_LINK_STATUS) from the master.
    let mut frames = link_frame(0xc9, 10, 1, &[]);
    frames.extend(link_frame(0xc9, 10, 1, &[]));
    let source = capture(&[
        tcp(false, 1000, 0, 2, &[]),
        tcp(true, 5000, 1001, 0x12, &[]),
        tcp(false, 1001, 5001, 0x18, &frames),
    ]);
    let run = |messages: usize| {
        let mut c = StreamConfig::default();
        c.base.dnp3_ports = vec![2000];
        c.base.limits.max_protocol_messages = messages;
        let registry = Registry::builtins(&c).unwrap();
        let mut out = Collect::default();
        let result = analyze_reader(&source[..], c, &registry, &mut out);
        let text: Vec<String> = out.events.iter().map(|e| e.data_json().encode()).collect();
        (result.map(|_| ()), text.join("\n"))
    };
    // The link-frame semantics draw on the same message budget, so the
    // passing run needs more than the two frames.
    let (result, events) = run(64);
    result.unwrap();
    assert!(!events.contains("dnp3_frames"), "{events}");
    // A budget failure aborts the run; it is never an issue event that
    // leaves the window's correlators judging partial messages.
    for messages in [1, 2] {
        let (result, _) = run(messages);
        let error = result.unwrap_err();
        assert_eq!(error.code, pcap_evidence_core::ErrorCode::LimitExceeded);
        assert!(
            ["dnp3_frames", "dnp3_link_semantics"].contains(&error.field),
            "{error:?}"
        );
    }
}

/// The confirmation context rule is shared: transport loss in either
/// direction makes the context ambiguous, and capture clocks are not
/// confirmation inputs. Both engines reach the same verdict on the same bytes.
#[test]
fn both_engines_apply_one_confirmation_context_rule() {
    let original = confirmation_capture();
    // Record 3 (offset 234, 16 + 71 bytes) is the outstation's response.
    let without_response = [&original[..234], &original[321..]].concat();
    let mut clocks_reversed = original.clone();
    clocks_reversed[234..238].copy_from_slice(&9u32.to_le_bytes());
    clocks_reversed[321..325].copy_from_slice(&1u32.to_le_bytes());
    let mut seen = Vec::new();
    for (name, input) in [
        ("original", &original),
        ("without_response", &without_response),
        ("clocks_reversed", &clocks_reversed),
    ] {
        let snapshot =
            pcap_evidence::engine::analyze(input, pcap_evidence::engine::Config::default())
                .unwrap();
        let [candidate] = &snapshot.dnp3_confirmation_candidates[..] else {
            panic!("{name}: one snapshot confirmation group");
        };
        let stream = run(input, StreamConfig::default());
        let event = stream
            .events
            .iter()
            .find(|e| e.kind() == EventKind::Dnp3Confirmation)
            .unwrap_or_else(|| panic!("{name}: a stream confirmation event"));
        // One vocabulary: the stream event carries the snapshot verdict's
        // status and reason.
        assert_eq!(event.status, candidate.verdict.status(), "{name}");
        assert!(
            event
                .data
                .encode()
                .contains(&format!("\"reason\":\"{}\"", candidate.verdict.reason())),
            "{name}: {}",
            candidate.verdict.reason()
        );
        seen.push(candidate.verdict.status().as_str());
    }
    assert_eq!(seen, ["candidate", "ambiguous", "candidate"]);
}

/// A DNP3 decoder budget failure aborts the run instead of leaving the
/// window's correlator a request without its response.
#[test]
fn a_dnp3_decoder_budget_failure_aborts_instead_of_judging_the_request() {
    let b = capture("dnp3_split_valid.pcap");
    let mut c = StreamConfig::default();
    c.base.limits.max_application_bytes = 20;
    c.base.limits.max_protocol_messages = 100;
    let registry = Registry::builtins(&c).unwrap();
    let mut out = Collect::default();
    let error = analyze_reader(&b[..], c, &registry, &mut out).unwrap_err();
    assert_eq!(error.code, pcap_evidence_core::ErrorCode::LimitExceeded);
    assert!(!out
        .events
        .iter()
        .any(|e| e.kind() == EventKind::Transaction));
    assert_eq!(out.events.last().unwrap().kind(), EventKind::CaptureAborted);
}

#[test]
fn native_application_bytes_apply_to_iec104_stream_messages() {
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/semantics/iec104_session.pcap");
    // Every APDU is at least six bytes, so five refuses them all.
    for (bytes, refused) in [("4096", false), ("5", true)] {
        let output = cli::run(
            env!("CARGO_BIN_EXE_pcap-stream"),
            [
                "analyze",
                fixture.to_str().unwrap(),
                "--source-bytes",
                "65536",
                "--application-bytes",
                bytes,
            ],
        );
        output.expect_success();
        let events = json::lines(&output.stdout);
        assert_eq!(
            events.last().unwrap().str_at("event.kind"),
            "capture.complete"
        );
        let messages = events
            .iter()
            .filter(|event| event.str_at("event.kind") == "protocol.message")
            .filter(|event| event.any_member("protocol", "iec104"))
            .count();
        assert_eq!(messages == 0, refused, "application bytes {bytes}");
        assert_eq!(
            events
                .iter()
                .any(|event| event.any_member("reason", "iec104_application_bytes")),
            refused
        );
    }
}
