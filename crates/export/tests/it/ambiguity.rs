//! Compare the fate of one split Modbus request with its second packet
//! unambiguously present, absent, or claimed by two TCP generations.
use pcap_evidence::{engine, report};
use pcap_evidence_export::{
    export_session, replay_session,
    selection::{Options, Selection},
    source::Local,
    writer::Format,
    Limits,
};
use pcap_evidence_index::{build, build::SESSIONS, IndexConfig, ObjectIdentity};
use pcap_evidence_testkit::{
    json::{self, Value},
    modbus::adu,
    packet::{Ethernet, Ipv4, Tcp, ETHERTYPE_IPV4},
    scratch,
    tiny_capture::capture,
};
use std::{
    fs,
    path::{Path, PathBuf},
};

fn tcp(reply: bool, sequence: u32, acknowledgment: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let client = ([10, 0, 0, 1], 41000);
    let server = ([10, 0, 0, 2], 502);
    let (from, to) = if reply {
        (server, client)
    } else {
        (client, server)
    };
    let segment = Tcp {
        sequence,
        acknowledgment,
        flags,
        ..Tcp::new(from.1, to.1)
    }
    .segment_ipv4(from.0, to.0, payload);
    Ethernet::new(ETHERTYPE_IPV4).frame(&Ipv4::new(from.0, to.0, 6).packet(&segment))
}

fn response() -> Vec<u8> {
    tcp(true, 5001, 1020, 0x18, &adu(42, 1, &[23, 4, 0, 1, 0, 2]))
}

enum Tail {
    Owned,
    Ambiguous,
    MissingByte,
}

fn exchange(tail: Tail) -> Vec<u8> {
    let request = adu(42, 1, &[23, 0xab, 0xcd, 0, 2, 0, 7, 0, 1, 2, 0x9a, 0xbc]);
    let mut packets = vec![
        tcp(false, 1000, 0, 2, &[]),
        tcp(true, 5000, 1001, 0x12, &[]),
        tcp(false, 1001, 5001, 0x10, &[]),
        tcp(false, 1001, 5001, 0x18, &request[..9]),
    ];
    let skip = usize::from(!matches!(tail, Tail::Owned));
    packets.push(tcp(
        false,
        1010 + skip as u32,
        5001,
        0x18,
        &request[9 + skip..],
    ));
    if matches!(tail, Tail::Ambiguous) {
        // The response comes, a second connection opens, and then the byte that was missing
        // arrives. The new one can have it too if the capture lacks packets of its server. The
        // last packet is only of the first one: it acknowledges what came before the new one.
        packets.push(response());
        packets.push(tcp(false, 1009, 0, 2, &[]));
        packets.push(tcp(true, 4000, 1010, 0x12, &[]));
        packets.push(tcp(false, 1010, 5001, 0x18, &request[9..10]));
        packets.push(tcp(true, 5014, 1009, 0x10, &[]));
    } else {
        packets.push(response());
    }
    capture(&packets)
}

struct Session {
    dir: PathBuf,
    identity: String,
    store: Local,
}

impl Session {
    fn first(root: &Path, bytes: &[u8]) -> Self {
        let mut cfg = IndexConfig::new(ObjectIdentity {
            store: "local".into(),
            key: "request".into(),
            version: "v1".into(),
        });
        cfg.max_source_bytes = 64 << 10;
        cfg.max_work_bytes = 2 << 20;
        cfg.sort_memory_bytes = 128 << 10;
        cfg.max_metadata_records = 16;
        cfg.max_sessions = 4;
        let source = root.join("input.pcap");
        fs::write(&source, bytes).unwrap();
        let dir = build(&source, root, &cfg).unwrap().directory;
        let rows = json::lines(fs::read(dir.join(SESSIONS)).unwrap());
        let identity = rows[0].str_at("identity").to_owned();
        let mut store = Local::new(root);
        store.original(&cfg.object, &source).unwrap();
        Self {
            dir,
            identity,
            store,
        }
    }

    fn replay(&self, dest: &Path, include_ambiguous: bool) -> (Value, Value) {
        let options = Options {
            sessions: vec![self.identity.clone()],
            include_ambiguous,
            ..Options::default()
        };
        let limits = Limits {
            max_packets: 16,
            max_ranges: 32,
            max_bytes: 64 << 10,
            max_document_bytes: 2 << 20,
            max_metadata_records: 16,
            ..Limits::default()
        };
        let selected = Selection::single(&self.dir, &options, &limits).unwrap();
        fs::create_dir(dest).unwrap();
        let manifest =
            export_session(&selected, &self.store, dest, Format::PcapNg, None, &limits).unwrap();
        let replay = replay_session(dest, None, &limits).unwrap();
        (
            json::document(manifest.encode()),
            json::document(replay.encode()),
        )
    }
}

fn origins(manifest: &Value) -> Vec<u64> {
    manifest
        .array_at("packets")
        .iter()
        .map(|p| p.dec_at("origin.frame"))
        .collect()
}

#[test]
fn one_ambiguous_byte_makes_the_field_message_and_pair_conditional_on_its_source_packet() {
    let root = scratch!("export-ambiguity");
    let run = Session::first(&root, &exchange(Tail::Ambiguous));
    let (manifest, replay) = run.replay(&root.join("included"), true);
    assert_eq!(origins(&manifest), [1, 2, 3, 4, 5, 6, 9, 10]);
    let candidates: Vec<_> = manifest
        .array_at("packets")
        .iter()
        .filter(|p| p.bool_at("candidate_only"))
        .collect();
    assert_eq!(candidates.len(), 1);
    let origin = candidates[0].at("origin");
    assert_eq!(origin.dec_at("frame"), 9);
    assert!(replay.array_at("applied_boundaries").is_empty());

    let request = replay.at("analysis.applications[0].data.messages[0]");
    let records = request.array_at("semantic_subset.interpretations[0].records");
    let field = records[1].at("fields[0]");
    assert_eq!(field.str_at("name"), "read_start_zero_based");
    assert_eq!(field.dec_at("value"), 0xabcd);
    let spans = field.array_at("evidence.spans");
    assert_eq!(spans.len(), 2);
    assert_eq!((spans[0].dec_at("frame"), spans[1].dec_at("frame")), (4, 9));
    let pair = replay.at("analysis.transaction_candidates[0]");
    assert_eq!(pair.str_at("status"), "candidate");
    for dependent in [field, request, pair, pair.at("read_mapping")] {
        assert_eq!(
            dependent.array_at("conditional_on"),
            std::slice::from_ref(origin)
        );
    }
    // The transaction identifier and the entire response use owned bytes.
    assert_eq!(records[0].str_at("fields[0].name"), "transaction_id");
    assert!(!records[0].at("fields[0]").has("conditional_on"));
    assert!(!replay
        .at("analysis.applications[1].data.messages[0]")
        .has("conditional_on"));

    let (excluded, split) = run.replay(&root.join("excluded"), false);
    assert_eq!(origins(&excluded), [1, 2, 3, 4, 5, 6, 10]);
    assert_ne!(
        split.str_at("candidate_only_sha256"),
        replay.str_at("candidate_only_sha256")
    );
    let cuts = split.array_at("applied_boundaries");
    assert_eq!(cuts.len(), 1);
    assert_eq!(cuts[0].str_at("reason"), "ambiguous_excluded");
    assert_eq!(cuts[0].str_at("kind"), "reconstruction-limiting");
    assert_eq!(cuts[0].dec_at("frame"), 9);
    assert_eq!(cuts[0].str_at("missing_bytes"), "unknown");
    assert_eq!(split.array_at("analysis.flows").len(), 2);
    assert!(split
        .array_at("analysis.transaction_candidates")
        .iter()
        .all(|p| p.str_at("status") != "candidate"));
}

#[test]
fn a_midstream_response_names_the_unobserved_start_instead_of_pairing() {
    let root = scratch!("export-midstream");
    let run = Session::first(&root, &capture(&[response()]));
    let (_, replay) = run.replay(&root.join("midstream"), false);
    let boundary = replay.at("applied_boundaries[0]");
    assert_eq!(boundary.str_at("reason"), "midstream_start");
    assert_eq!(boundary.str_at("kind"), "pairing-limiting");
    assert!(boundary.at("missing_bytes").is_null());
    let pair = replay.at("analysis.transaction_candidates[0]");
    assert!(pair.array_at("requests").is_empty());
    assert_eq!(pair.array_at("responses").len(), 1);
    assert_eq!(pair.str_at("unpaired_at[0]"), "midstream_start");
}

#[test]
fn a_real_sequence_hole_matches_full_analysis_and_does_not_complete_the_field() {
    for tail in [Tail::Owned, Tail::MissingByte] {
        let root = scratch!("export-sequence");
        let complete = matches!(tail, Tail::Owned);
        let input = exchange(tail);
        let config = engine::Config {
            limits: pcap_evidence_core::Limits {
                max_input_bytes: 64 << 10,
                max_records: 32,
                ..Default::default()
            },
            ..Default::default()
        };
        let snapshot = engine::analyze(&input, config).unwrap();
        let full = json::document(
            report::bounded_analysis(&snapshot, 2 << 20)
                .unwrap()
                .encode(),
        );
        let run = Session::first(&root, &input);
        let (_, replay) = run.replay(&root.join("sequence"), false);
        let analysis = replay.at("analysis");
        let key = "flows[0].streams[0].gaps";
        assert_eq!(analysis.at(key), full.at(key));
        let paired = |a: &Value| {
            a.array_at("transaction_candidates")
                .iter()
                .any(|p| p.str_at("status") == "candidate")
        };
        assert_eq!(paired(analysis), paired(&full));
        assert_eq!(paired(analysis), complete);
        let gaps = analysis.array_at(key);
        if complete {
            assert!(gaps.is_empty());
        } else {
            assert_eq!(gaps.len(), 1);
            assert_eq!((gaps[0].dec_at("start"), gaps[0].dec_at("end")), (9, 10));
            assert!(analysis
                .array_at("applications[0].data.messages")
                .is_empty());
        }
    }
}
