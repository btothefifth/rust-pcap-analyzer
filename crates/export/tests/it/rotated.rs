//! Select independent, fixture-derived identities before inspecting any output.
//! Every case uses one committed PCAPNG and one replay, including the two-tap control.
use pcap_evidence_core::{
    capture::{CaptureIter, ParseMode},
    hex, sha256,
};
use pcap_evidence_export::{
    export_session, replay_session,
    selection::{Options, Selection},
    source::Local,
    writer::Format,
    Limits,
};
use pcap_evidence_index::{
    build::{SESSIONS, UNASSIGNED},
    chain::{declaration::Declaration, Chain},
    IndexConfig, LedgerFull,
};
use pcap_evidence_testkit::{
    json::{self, Value},
    scratch,
};
use std::{collections::BTreeMap, fs, path::Path};

#[derive(Clone, Copy, Eq, PartialEq)]
enum Case {
    Long,
    Apart,
    Continuous,
    Gap,
    Cut,
}

struct Proof {
    expected: Value,
    manifest: Value,
    replay: Value,
}

fn run(root: &Path, case: Case) -> Proof {
    let fixture = match case {
        Case::Long => "long",
        Case::Apart => "modbus",
        _ => "boundary",
    };
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/rotated")
        .join(fixture);
    let expected = json::document(fs::read(source.join("expected.json")).unwrap());
    let target = expected.at("sessions.target");
    let file = if case == Case::Apart {
        "apart.json"
    } else {
        "chain.json"
    };
    let declaration = Declaration::read(&source.join(file)).unwrap();
    let mut config = IndexConfig::new(declaration.members[0].object.clone());
    config.max_source_bytes = 16 << 10;
    config.max_work_bytes = 2 << 20;
    config.sort_memory_bytes = 128 << 10;
    config.max_metadata_records = 16;
    config.max_sessions = 16;
    if case == Case::Long {
        config.max_stream_span = expected.u64_at("limits.stream_span") as usize;
    } else if case == Case::Cut {
        config.max_sessions = 1;
        config.ledger_full = LedgerFull::Cut;
    }
    let chain = Chain::open(root, declaration, config).unwrap();
    let mut store = Local::new(root);
    for member in &chain.declaration().members {
        let n = member.sequence;
        if case == Case::Gap && n == 2 {
            assert!(chain.prepare_gap(n, 1, 1).unwrap().commit().unwrap());
            continue;
        }
        let path = source.join(format!("{n}.pcap"));
        store.original(&member.object, &path).unwrap();
        assert!(chain.prepare(n, &path).unwrap().commit().unwrap());
        if case == Case::Long {
            let dir = chain.resolve(1, n).unwrap().directory;
            assert!(fs::read(dir.join(UNASSIGNED)).unwrap().is_empty());
            let rows = json::lines(fs::read(dir.join(SESSIONS)).unwrap());
            assert_eq!(rows.len(), 1);
            let segment = &rows[0];
            assert_eq!(segment.at("identity"), target.at("identity"));
            assert_eq!(segment.at("birth_member"), target.at("birth_member"));
            assert_eq!(segment.at("birth_local_frame"), target.at("birth_frame"));
            let count = target
                .array_at("packets")
                .iter()
                .filter(|p| p.u64_at("member") == u64::from(n))
                .count();
            assert_eq!(segment.dec_at("frames.count"), count as u64);
        }
    }

    let options = Options {
        sessions: match case {
            Case::Long | Case::Continuous => vec![target.str_at("identity").to_owned()],
            Case::Cut | Case::Gap => vec![target.str_at("resume_identity").to_owned()],
            // Request in reverse. Only the input chain fixes capture order.
            Case::Apart => target
                .array_at("apart_identities")
                .iter()
                .rev()
                .map(|v| v.as_str().unwrap().to_owned())
                .collect(),
        },
        with_predecessors: matches!(case, Case::Gap | Case::Cut),
        ..Options::default()
    };
    let limits = Limits {
        max_packets: 32,
        max_ranges: 64,
        max_bytes: 64 << 10,
        max_metadata_records: 16,
        max_document_bytes: 2 << 20,
        ..Limits::default()
    };
    let selection = Selection::chain(&chain, 1, None, &options, &limits).unwrap();
    let dest = root.join("selected");
    fs::create_dir(&dest).unwrap();
    let manifest =
        export_session(&selection, &store, &dest, Format::PcapNg, None, &limits).unwrap();
    let manifest = json::document(manifest.encode());
    let replay = json::document(replay_session(&dest, None, &limits).unwrap().encode());
    assert_eq!(manifest.at("boundaries"), replay.at("applied_boundaries"));
    let packets = target.array_at("packets");
    let rows = manifest.array_at("packets");
    let analyzed = replay.array_at("analysis.packets");
    assert_eq!(rows.len(), packets.len());
    assert_eq!(analyzed.len(), packets.len());
    for ((export, actual), packet) in rows.iter().zip(analyzed).zip(packets) {
        assert_origin(export.at("origin"), packet);
        assert_origin(actual.at("id"), packet);
        assert_eq!(actual.at("packet_sha256"), packet.at("packet_sha256"));
        assert!(!export.bool_at("candidate_only"));
    }
    assert_capture(&dest, packets);
    Proof {
        expected,
        manifest,
        replay,
    }
}

fn assert_origin(actual: &Value, expected: &Value) {
    for key in [
        "member",
        "frame",
        "section",
        "interface",
        "object",
        "source_sha256",
        "record_offset",
        "record_sha256",
        "data_offset",
    ] {
        assert_eq!(
            actual.at(key),
            expected.at(key),
            "{}",
            expected.str_at("label")
        );
    }
}

fn assert_capture(dest: &Path, expected: &[Value]) {
    let bytes = fs::read(dest.join(Format::PcapNg.filename())).unwrap();
    let limits = pcap_evidence_core::Limits {
        max_input_bytes: 64 << 10,
        max_records: 64,
        ..Default::default()
    };
    let mut packets = expected.iter();
    for record in CaptureIter::new(&bytes, limits, ParseMode::Strict).unwrap() {
        let record = record.unwrap();
        let Some((meta, data)) = record.packet() else {
            continue;
        };
        let packet = packets.next().expect("unexpected exported packet");
        assert_eq!(
            hex::encode(&sha256::digest(data)),
            packet.str_at("packet_sha256")
        );
        assert_eq!(
            u64::from(meta.original_len),
            packet.u64_at("original_length")
        );
        let time = meta.timestamp.unwrap();
        assert_eq!(time.ticks, packet.dec_at("ticks"));
        assert_eq!(
            u64::from(time.resolution.to_pcapng().unwrap()),
            packet.u64_at("resolution")
        );
        assert_eq!(
            time.unix_nanos().unwrap().to_string(),
            packet.str_at("timestamp_ns")
        );
    }
    assert!(packets.next().is_none());
}

fn assert_field(field: &Value, expected: &Value, target: &Value) {
    assert_eq!(field.dec_at("value"), expected.u64_at("value"));
    let actual = field.array_at("evidence.spans");
    let wanted = expected.array_at("spans");
    assert_eq!(actual.len(), wanted.len());
    let mut wire = Vec::new();
    for (span, part) in actual.iter().zip(wanted) {
        let packet = target
            .array_at("packets")
            .iter()
            .find(|p| p.at("member") == part.at("member") && p.at("frame") == part.at("frame"))
            .unwrap();
        assert_origin(span, packet);
        assert_eq!(span.dec_at("packet_start"), part.u64_at("packet_offset"));
        assert_eq!(span.dec_at("start"), wire.len() as u64);
        wire.extend(hex::decode(part.str_at("hex")).unwrap());
        assert_eq!(span.dec_at("end"), wire.len() as u64);
    }
    assert_eq!(
        field.str_at("evidence.reconstructed_sha256"),
        hex::encode(&sha256::digest(&wire))
    );
}

impl Proof {
    /// Match every complete message and every decoded wire field. The extra
    /// write address is derived from the start address and register ordinal.
    fn assert_fields(&self, include: impl Fn(u64, &str) -> bool) {
        let target = self.expected.at("sessions.target");
        let mut fields = BTreeMap::<_, Vec<_>>::new();
        for f in target.array_at("fields") {
            let key = (f.u64_at("transaction"), f.str_at("role"));
            if include(key.0, key.1) {
                fields.entry(key).or_default().push(f);
            }
        }
        assert!(!fields.is_empty());
        for messages in self.replay.at("analysis.applications").find_all("messages") {
            for message in messages.as_array().unwrap() {
                let key = (message.u64_at("transaction"), message.str_at("role"));
                let expected = fields.remove(&key).expect("unexpected message");
                let interpretations = message.array_at("semantic_subset.interpretations");
                assert_eq!(interpretations.len(), 1);
                let mut direct = expected.iter();
                for record in interpretations[0].array_at("records") {
                    for field in record.array_at("fields") {
                        let reference = match field.str_at("basis") {
                            "direct_wire_field" => {
                                let next = direct.next().expect("unexpected wire field");
                                assert_eq!(field.at("name"), next.at("name"));
                                next
                            }
                            "starting_address_plus_record_ordinal" => {
                                assert_eq!(field.str_at("name"), "address_zero_based");
                                expected
                                    .iter()
                                    .find(|f| f.str_at("name") == "write_start_zero_based")
                                    .unwrap()
                            }
                            other => panic!("unexpected field basis {other}"),
                        };
                        assert_field(field, reference, target);
                    }
                }
                assert!(direct.next().is_none(), "missing wire field in {key:?}");
            }
        }
        assert!(fields.is_empty(), "missing messages: {:?}", fields.keys());
    }

    fn assert_separate(&self) {
        let flows = self.replay.array_at("analysis.flows");
        assert_eq!(flows.len(), 2);
        for flow in flows {
            let member = flow.u64_at("packets[0].member");
            assert!(flow
                .array_at("packets")
                .iter()
                .all(|p| p.u64_at("member") == member));
            for spans in flow.find_all("spans") {
                assert!(spans
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|s| s.u64_at("member") == member));
            }
        }
        for app in self.replay.array_at("analysis.applications") {
            let member = flows[app.dec_at("flow") as usize].u64_at("packets[0].member");
            for spans in app.find_all("spans") {
                assert!(spans
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|s| s.u64_at("member") == member));
            }
        }
        for pair in self.replay.array_at("analysis.transaction_candidates") {
            assert_ne!(pair.str_at("status"), "candidate");
            assert!(pair.array_at("requests").is_empty() || pair.array_at("responses").is_empty());
        }
    }
}

#[test]
fn long_session_advances_beyond_both_anchors_and_replays_every_field() {
    let root = scratch!("rotated-long");
    let result = run(&root, Case::Long);
    let oracle = &result.expected;
    let packets = oracle.array_at("sessions.target.packets");
    let mut total = 0;
    for direction in ["initiator", "responder"] {
        let progress = oracle.at("progress").u64_at(direction);
        assert!(progress >= 2 * oracle.u64_at("limits.stream_span"));
        total += progress;
    }
    assert!(total >= 2 * oracle.u64_at("limits.window_bytes"));
    assert!(packets.len() as u64 >= 2 * oracle.u64_at("limits.window_packets"));
    assert_eq!(result.manifest.array_at("sessions").len(), 1);
    assert_eq!(result.replay.array_at("analysis.flows").len(), 1);
    assert_eq!(result.replay.u64_at("analysis.flows[0].scope.interface"), 7);
    let transactions = result.replay.array_at("analysis.transaction_candidates");
    assert_eq!(transactions.len(), 6);
    assert!(transactions
        .iter()
        .all(|p| p.str_at("status") == "candidate"));
    result.assert_fields(|_, _| true);
}

#[test]
fn two_logical_taps_in_one_export_cannot_complete_the_split_request() {
    let root = scratch!("rotated-apart");
    let result = run(&root, Case::Apart);
    assert_eq!(result.manifest.array_at("sessions").len(), 2);
    for row in result.manifest.array_at("packets") {
        let logical = if row.u64_at("origin.member") == 1 {
            7
        } else {
            9
        };
        assert_eq!(row.u64_at("logical_interface"), logical);
    }
    assert_eq!(result.replay.u64_at("analysis.flows[0].scope.interface"), 7);
    assert_eq!(result.replay.u64_at("analysis.flows[1].scope.interface"), 9);
    result.assert_separate();
    result.assert_fields(|_, role| role == "response");
}

#[test]
fn contiguous_bytes_decode_without_a_break_but_neither_reconstruct_nor_pair_across_a_link() {
    let root = scratch!("rotated-continuous");
    let joined = run(&root, Case::Continuous);
    joined.assert_fields(|_, _| true);
    let pairs = joined.replay.array_at("analysis.transaction_candidates");
    assert_eq!(json::where_str(pairs, "status", "candidate").len(), 1);

    for (case, reason) in [(Case::Gap, "chain_gap"), (Case::Cut, "cut_by_budget")] {
        let root = scratch!("rotated-link");
        let split = run(&root, case);
        let target = split.expected.at("sessions.target");
        assert_eq!(split.manifest.at("sessions[0]"), target.at("identity"));
        assert_eq!(
            split.manifest.at("sessions[1]"),
            target.at("resume_identity")
        );
        assert_eq!(split.manifest.str_at("coverage"), "partial");
        for name in [reason, "session_link"] {
            let rows = json::where_str(split.replay.array_at("applied_boundaries"), "reason", name);
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].str_at("kind"), "reconstruction-limiting");
            assert_eq!(rows[0].str_at("missing_bytes"), "unknown");
        }
        split.assert_separate();
        split.assert_fields(|tx, _| tx == 42);
        let pairs = split.replay.array_at("analysis.transaction_candidates");
        assert_eq!(pairs.len(), 2);
        for side in ["requests", "responses"] {
            let pair = pairs.iter().find(|p| p.array_at(side).len() == 1).unwrap();
            if side == "requests" {
                assert!(pair
                    .array_at("unpaired_at")
                    .iter()
                    .any(|r| r.as_str() == Some(reason)));
            }
        }
    }
}
