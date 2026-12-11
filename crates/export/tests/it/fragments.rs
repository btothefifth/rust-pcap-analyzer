//! The same Modbus conversation on two VLANs. A missing fragment lies
//! between two halves of a field on one VLAN. A complete fragment set on
//! the other VLAN must be exported verbatim and replayed uninterrupted.
use pcap_evidence_core::{
    capture::{CaptureIter, ParseMode},
    hex, sha256, ErrorCode,
};
use pcap_evidence_export::{
    export_session, replay_session, retrieval_plan,
    selection::{Options, Selection},
    source::{Local, Store},
    writer::Format,
    Limits,
};
use pcap_evidence_index::{build, build::SESSIONS, IndexConfig, ObjectIdentity};
use pcap_evidence_testkit::{
    capture::Pcap,
    json::{self, Value},
    packet::{Ethernet, Ipv4, ETHERTYPE_IPV4},
    scratch, tiny_capture,
};
use std::{
    fs,
    path::{Path, PathBuf},
};

const FC23: &[u8] = include_bytes!("../../../../fixtures/semantics/modbus_fc23_split.pcap");
const A: [u8; 4] = [192, 0, 2, 1];
const B: [u8; 4] = [192, 0, 2, 2];
const VLAN7: [u64; 7] = [2, 4, 6, 8, 14, 17, 19];
const VLAN8: [u64; 8] = [3, 5, 7, 9, 15, 16, 18, 20];

fn limits() -> Limits {
    Limits {
        max_packets: 19,
        max_ranges: 24,
        max_bytes: 64 << 10,
        coalesce_bytes: 0,
        max_fragment_candidates: 4,
        max_metadata_records: 8,
        max_document_bytes: 2 << 20,
    }
}

fn packets(bytes: &[u8]) -> Vec<Vec<u8>> {
    let bounds = pcap_evidence_core::Limits {
        max_input_bytes: 64 << 10,
        max_records: 32,
        ..Default::default()
    };
    CaptureIter::new(bytes, bounds, ParseMode::Strict)
        .unwrap()
        .filter_map(|record| record.unwrap().packet().map(|(_, data)| data.to_vec()))
        .collect()
}

fn capture() -> Vec<u8> {
    let original = packets(FC23);
    let tag = |vlan, frame: &[u8]| Ethernet::new(ETHERTYPE_IPV4).vlan(vlan).frame(&frame[14..]);
    let orphan = |id, vlan, destination, proto| {
        let mut ip = Ipv4::new(B, destination, proto).fragment(24, false);
        ip.identification = id;
        Ethernet::new(ETHERTYPE_IPV4)
            .vlan(vlan)
            .frame(&ip.packet(&[1; 8]))
    };
    let mut frames = vec![orphan(101, 7, A, 6)]; // Before either birth.
    for frame in &original[..4] {
        frames.extend([tag(7, frame), tag(8, frame)]);
    }
    frames.extend([
        orphan(102, 9, A, 6),              // 10, different VLAN
        orphan(103, 7, [192, 0, 2, 9], 6), // 11, different address
        orphan(104, 7, A, 17),             // 12, different protocol
        orphan(105, 7, A, 6),              // 13, same endpoints, reversed
    ]);
    let data = &original[4];
    frames.push(tag(7, data));
    frames.push(tag(8, &tiny_capture::ipv4_fragment(data, 0..16, true)));
    frames.push(tag(
        8,
        &tiny_capture::ipv4_fragment(data, 16..data.len() - 34, false),
    ));
    for frame in &original[5..] {
        frames.extend([tag(7, frame), tag(8, frame)]);
    }
    frames.push(orphan(106, 8, A, 6)); // After the final assigned frame.
    Pcap::new(1).packets(&frames, |i| (1, i as u32)).bytes()
}

struct Run {
    store: Local,
    source: PathBuf,
    directory: PathBuf,
    options: Options,
}

impl Run {
    fn new(root: &Path) -> Self {
        let source = root.join("vlan.pcap");
        fs::write(&source, capture()).unwrap();
        let mut config = IndexConfig::new(ObjectIdentity {
            store: "local".into(),
            key: "vlan".into(),
            version: "one".into(),
        });
        config.max_source_bytes = 64 << 10;
        config.max_sessions = 4;
        config.max_metadata_records = 8;
        config.max_work_bytes = 2 << 20;
        config.sort_memory_bytes = 128 << 10;
        let directory = build(&source, root, &config).unwrap().directory;
        let mut store = Local::new(root);
        store.original(&config.object, &source).unwrap();
        let rows = json::lines(fs::read(directory.join(SESSIONS)).unwrap());
        assert_eq!(rows.len(), 2);
        let sessions = [8, 7]
            .map(|vlan| {
                rows.iter()
                    .find(|row| row.u64_at("scope.vlans[0]") == vlan)
                    .unwrap()
                    .str_at("identity")
                    .to_owned()
            })
            .to_vec();
        Self {
            store,
            source,
            directory,
            options: Options {
                sessions,
                ..Default::default()
            },
        }
    }

    fn select(&self) -> Selection {
        Selection::single(&self.directory, &self.options, &limits()).unwrap()
    }
}

fn hash(bytes: &[u8]) -> String {
    hex::encode(&sha256::digest(bytes))
}

fn frame_numbers(rows: &[Value], path: &str) -> Vec<u64> {
    rows.iter().map(|row| row.dec_at(path)).collect()
}

fn record_offset(frames: &[Vec<u8>], index: usize) -> usize {
    24 + frames[..index].iter().map(|p| p.len() + 16).sum::<usize>()
}

#[test]
fn verified_orphans_only_break_reconstruction_in_the_matching_scope() {
    let root = scratch!("export-fragments");
    let run = Run::new(&root);
    let selection = run.select();
    let member = &selection.members()[0];
    assert_eq!(
        member.fragments.keys().copied().collect::<Vec<_>>(),
        [10, 11, 12, 13]
    );
    let plan = json::document(
        retrieval_plan(&selection, &run.store, &limits())
            .unwrap()
            .encode(),
    );
    assert_eq!(
        frame_numbers(plan.array_at("members[0].packets"), "frame"),
        (2..=20).collect::<Vec<_>>()
    );
    let dest = root.join("out");
    fs::create_dir(&dest).unwrap();
    export_session(
        &selection,
        &run.store,
        &dest,
        Format::PcapNg,
        None,
        &limits(),
    )
    .unwrap();
    let marker = fs::read(dest.join("manifest.json")).unwrap();
    let manifest = json::document(&marker);
    let output = fs::read(dest.join(Format::PcapNg.filename())).unwrap();
    assert_eq!(manifest.str_at("sha256"), hash(&output));
    assert_eq!(manifest.dec_at("bytes"), output.len() as u64);
    check_packets(&run, &manifest, &output);
    let replay = json::document(replay_session(&dest, None, &limits()).unwrap().encode());
    assert_eq!(replay.str_at("manifest_sha256"), hash(&marker));
    assert_eq!(
        manifest.array_at("boundaries"),
        replay.array_at("applied_boundaries")
    );
    assert_eq!(manifest.array_at("boundaries").len(), 1);
    let b = manifest.at("boundaries[0]");
    assert_eq!(b.str_at("reason"), "fragment_unassigned");
    assert_eq!(b.str_at("kind"), "reconstruction-limiting");
    assert_eq!(b.str_at("missing_bytes"), "unknown");
    assert_eq!(b.dec_at("frame"), 13);
    assert_eq!(b.str_at("session"), run.options.sessions[1]);
    assert_eq!(
        b.str_at("scope_sha256"),
        manifest.str_at("packets[0].scope_sha256")
    );
    assert_ne!(
        b.str_at("scope_sha256"),
        manifest.str_at("packets[1].scope_sha256")
    );
    check_reconstruction(&replay);
}

fn check_packets(run: &Run, manifest: &Value, output: &[u8]) {
    let rows = manifest.array_at("packets");
    let source = fs::read(&run.source).unwrap();
    let source_hash = hash(&source);
    let frames = packets(&source);
    let selected = VLAN7
        .into_iter()
        .chain(VLAN8)
        .collect::<std::collections::BTreeSet<_>>();
    let expected = selected
        .iter()
        .map(|&f| frames[f as usize - 1].clone())
        .collect::<Vec<_>>();
    assert_eq!(packets(output), expected);
    assert_eq!(
        frame_numbers(rows, "origin.frame"),
        selected.into_iter().collect::<Vec<_>>()
    );
    for row in rows {
        let frame = row.dec_at("origin.frame");
        let i = frame as usize - 1;
        let offset = record_offset(&frames, i);
        assert_eq!(row.str_at("origin.source_sha256"), source_hash);
        assert_eq!(row.dec_at("origin.record_offset"), offset as u64);
        assert_eq!(
            row.str_at("origin.record_sha256"),
            hash(&source[offset..offset + 16 + frames[i].len()])
        );
        let owner = if VLAN7.contains(&frame) { 1 } else { 0 };
        assert_eq!(row.str_at("sessions[0]"), run.options.sessions[owner]);
    }
}

fn check_reconstruction(replay: &Value) {
    let flows: Vec<_> = replay
        .array_at("analysis.flows")
        .iter()
        .map(|f| {
            (
                f.u64_at("scope.vlans[0]"),
                frame_numbers(f.array_at("packets"), "frame"),
            )
        })
        .collect();
    assert_eq!(
        flows,
        [
            (7, VLAN7[..4].to_vec()),
            (8, VLAN8.to_vec()),
            (7, VLAN7[4..].to_vec())
        ]
    );
    let pairs: Vec<_> = replay
        .array_at("analysis.transaction_candidates")
        .iter()
        .filter(|p| p.str_at("status") == "candidate")
        .collect();
    assert_eq!(pairs.len(), 1);
    assert_eq!(
        pairs[0].u64_at("read_mapping.starting_address_zero_based"),
        0xabcd
    );
    let addresses = replay
        .at("analysis.applications")
        .descendants()
        .into_iter()
        .filter(|v| v.member_is("name", "read_start_zero_based"))
        .collect::<Vec<_>>();
    assert_eq!(addresses.len(), 1);
    let spans = addresses[0].array_at("evidence.spans");
    assert_eq!(frame_numbers(spans, "frame"), [9, 16]);
}

#[test]
fn candidate_limit_counts_distinct_records_before_decoding_their_scope() {
    let root = scratch!("export-candidate-limit");
    let run = Run::new(&root);
    let mut budget = limits();
    budget.max_fragment_candidates = 3;
    let error = Selection::single(&run.directory, &run.options, &budget).unwrap_err();
    assert_eq!(
        (error.code, error.field),
        (ErrorCode::LimitExceeded, "export_fragment_candidates")
    );
    // Four records overlap both spans. Each is fetched just once.
    let selection = run.select();
    assert!(selection.members()[0]
        .fragments
        .values()
        .all(|ids| ids.len() == 2));
    // A previously built selection can be reused under a tighter read limit.
    assert_eq!(
        retrieval_plan(&selection, &run.store, &budget)
            .unwrap_err()
            .field,
        "export_fragment_candidates"
    );
    let dest = root.join("limited");
    fs::create_dir(&dest).unwrap();
    let error =
        export_session(&selection, &run.store, &dest, Format::PcapNg, None, &budget).unwrap_err();
    assert_eq!(error.field, "export_fragment_candidates");
    assert_eq!(fs::read_dir(dest).unwrap().count(), 0);
    budget = limits();
    budget.max_packets -= 1;
    assert_eq!(
        retrieval_plan(&selection, &run.store, &budget)
            .unwrap_err()
            .field,
        "export_packets"
    );
}

#[test]
fn an_unwritten_candidate_still_requires_record_verification() {
    let root = scratch!("export-candidate-read");
    let run = Run::new(&root);
    let selection = run.select();
    let mut input = fs::read(&run.source).unwrap();
    let frames = packets(&input);
    // Frame 10 would be ruled out by its VLAN, but only after verification.
    let offset = record_offset(&frames, 9);
    input[offset + 16] ^= 1;
    fs::write(&run.source, input).unwrap();
    let dest = root.join("out");
    fs::create_dir(&dest).unwrap();
    let error = export_session(
        &selection,
        &run.store,
        &dest,
        Format::PcapNg,
        None,
        &limits(),
    )
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::SourceMismatch);
    assert_eq!(error.offset, offset as u64);
    assert!(run
        .store
        .quarantined(&selection.members()[0].object)
        .unwrap());
    assert_eq!(fs::read_dir(dest).unwrap().count(), 0);
}
