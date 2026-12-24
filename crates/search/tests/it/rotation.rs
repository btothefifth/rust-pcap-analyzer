//! Consumer checks across the ledger, search projection and packet export.
//! The FC23 read address spans packets 4 and 5. The response spans 6 and 7.
use pcap_evidence_core::{
    capture::{CaptureIter, ParseMode},
    hex,
};
use pcap_evidence_export::{
    export_session, replay_session, selection::Options, writer::Format, Limits as ExportLimits,
};
use pcap_evidence_index::{
    chain::{
        cursor::RepairLimits,
        declaration::{Declaration, Header, LogicalInterface, Mapping, Member},
        Chain, RepairResult,
    },
    IndexConfig, ObjectIdentity,
};
use pcap_evidence_search::{Catalog, Limits, Pin, View};
use pcap_evidence_testkit::{json, scratch};
use std::{fs, path::Path};

const FC23: &[u8] = include_bytes!("../../../../fixtures/semantics/modbus_fc23_split.pcap");
const TAP: &str = "north";

fn chain(root: &Path, count: u32) -> Chain {
    let header = Header {
        capture_point: TAP.into(),
        epoch: [42; 32],
        interfaces: vec![LogicalInterface {
            id: 17,
            link_type: 1,
            name: None,
        }],
    };
    let members: Vec<_> = (1..=count)
        .map(|sequence| Member {
            sequence,
            object: ObjectIdentity {
                store: "vault".into(),
                key: "tap.pcap".into(),
                version: format!("v{sequence}"),
            },
            expected_sha256: None,
            mappings: vec![Mapping {
                section: 0,
                interface: 0,
                logical: 17,
            }],
        })
        .collect();
    let mut cfg = IndexConfig::new(members[0].object.clone());
    cfg.max_source_bytes = 4096;
    cfg.max_work_bytes = 2 << 20;
    cfg.sort_memory_bytes = 128 << 10;
    cfg.max_metadata_records = 16;
    cfg.max_sessions = 8;
    Chain::open(&root.join("ledger"), Declaration { header, members }, cfg).unwrap()
}

fn catalog<'a>(root: &Path, chain: &'a Chain) -> Catalog<'a> {
    let limits = Limits {
        max_document_bytes: 64 << 10,
        max_projection_bytes: 512 << 10,
        max_source_bytes: 4096,
        max_documents: 32,
        max_members: 8,
        max_indices: 16,
        max_shards: 16,
        grace_seconds: 0,
        ..Default::default()
    };
    Catalog::open(&root.join("catalog"), chain, limits).unwrap()
}

fn split(root: &Path, ends: &[usize]) {
    let limits = pcap_evidence_core::Limits {
        max_input_bytes: 4096,
        max_records: 16,
        ..Default::default()
    };
    let packets: Vec<_> = CaptureIter::new(FC23, limits, ParseMode::Strict)
        .unwrap()
        .filter_map(|r| {
            let r = r.unwrap();
            r.packet().map(|_| r.raw().to_vec())
        })
        .collect();
    let mut start = 0;
    for (i, &end) in ends.iter().enumerate() {
        let mut bytes = FC23[..24].to_vec();
        for packet in &packets[start..end] {
            bytes.extend_from_slice(packet);
        }
        fs::write(root.join(format!("v{}", i + 1)), bytes).unwrap();
        start = end;
    }
    assert_eq!(start, packets.len());
}

fn register(root: &Path, db: &Catalog<'_>, ledger: &Chain, n: usize) {
    let object = &ledger.declaration().members[n - 1].object;
    db.objects()
        .import(object, &root.join(&object.version), Some(TAP))
        .unwrap();
}

fn current(db: &Catalog<'_>) -> View {
    db.query().unwrap().unwrap()
}

fn export(db: &Catalog<'_>, pin: Pin, id: &str) -> (Vec<u8>, String) {
    let limits = ExportLimits {
        max_packets: 16,
        max_ranges: 32,
        max_bytes: 64 << 10,
        max_metadata_records: 16,
        max_document_bytes: 2 << 20,
        ..Default::default()
    };
    let options = Options {
        sessions: vec![id.into()],
        ..Default::default()
    };
    let selection = db.selection(pin, &options, &limits).unwrap();
    let dest = scratch!("search-pinned-export");
    let manifest = export_session(
        &selection,
        db.objects(),
        &dest,
        Format::PcapNg,
        Some(pin.manifest),
        &limits,
    )
    .unwrap()
    .encode();
    let m = json::document(&manifest);
    assert_eq!(m.str_at("snapshot_sha256"), hex::encode(&pin.manifest));
    assert_eq!(m.str_at("sessions[0]"), id);
    for packet in m.array_at("packets") {
        let n = packet.u64_at("origin.member");
        assert_eq!(packet.str_at("origin.object.version"), format!("v{n}"));
    }
    if m.array_at("packets").len() == 7 {
        let replay = replay_session(&dest, Some(pin.manifest), &limits).unwrap();
        let analysis = json::document(replay.encode());
        assert_eq!(analysis.array_at("analysis.flows").len(), 1);
        assert_eq!(analysis.u64_at("analysis.flows[0].scope.interface"), 17);
        assert_eq!(
            analysis.u64_at(
                "analysis.transaction_candidates[0].read_mapping.starting_address_zero_based"
            ),
            0xabcd
        );
    }
    (
        fs::read(dest.join(Format::PcapNg.filename())).unwrap(),
        manifest,
    )
}

#[test]
fn three_rotations_survive_compaction_restart_and_migration() {
    let root = scratch!("search-rotation");
    split(&root, &[4, 5, 7]);
    let ledger = chain(&root, 3);
    let db = catalog(&root, &ledger);
    assert!(db.query().unwrap().is_none());
    let mut id = None;
    for (i, count) in [4, 5, 7].into_iter().enumerate() {
        register(&root, &db, &ledger, i + 1);
        let pin = db.ingest_next().unwrap();
        let view = current(&db);
        assert_eq!(view.pin, pin);
        assert_eq!(view.sessions.len(), 1);
        let s = &view.sessions[0];
        assert_eq!(&s.identity, id.get_or_insert_with(|| s.identity.clone()));
        assert_eq!(s.members, (1..=i as u32 + 1).collect::<Vec<_>>());
        assert_eq!(s.frame_count, count);
        assert!(s.open);
    }
    let id = id.unwrap();
    let before = current(&db);
    assert_eq!(before.manifest.indices().count(), 3);
    let docs = db.documents(before.pin).unwrap();
    assert_eq!(docs.len(), 3);
    for body in docs.values() {
        let row = json::document(body);
        let (first, last, count) = match row.u64_at("member") {
            1 => (0, 3, 4),
            2 => (4, 4, 1),
            3 => (5, 6, 2),
            _ => unreachable!(),
        };
        let time = |millis: u64| 1_700_000_000_000_000_000 + millis * 1_000_000;
        assert_eq!(row.dec_at("member_first_timestamp_ns"), time(first));
        assert_eq!(row.dec_at("member_last_timestamp_ns"), time(last));
        assert_eq!(row.dec_at("frame_count"), count);
    }
    let baseline = export(&db, before.pin, &id);
    assert_eq!(json::document(&baseline.1).array_at("packets").len(), 7);
    let compacted = db.compact(1).unwrap();
    let after = current(&db);
    assert_eq!(after.pin, compacted);
    assert_eq!(after.manifest.indices().count(), 2);
    assert_eq!(db.documents(compacted).unwrap(), docs);
    let mixed = Pin {
        sequence: compacted.sequence,
        manifest: before.pin.manifest,
    };
    assert_eq!(db.query_at(mixed).unwrap_err().field, "projection_pin");
    assert_eq!(before.sessions, after.sessions);
    assert_eq!(
        before.manifest.cursor_sequence,
        after.manifest.cursor_sequence
    );
    assert_ne!(before.pin.manifest, compacted.manifest);
    assert!(db.cleanup().unwrap() >= 2);
    drop(db);
    drop(ledger);

    let ledger = chain(&root, 3);
    let db = catalog(&root, &ledger);
    assert_eq!(db.reconcile().unwrap(), Some(compacted));
    assert_eq!(current(&db).sessions, before.sessions);
    assert_eq!(export(&db, before.pin, &id), baseline);
    let original = &ledger.declaration().members[1].object;
    let copy = ObjectIdentity {
        store: "archive".into(),
        key: "new-key".into(),
        version: "copied".into(),
    };
    let old = root.join(&original.version);
    let new = root.join("relocated.pcap");
    fs::copy(&old, &new).unwrap();
    db.objects().migrate(original, &copy, &new).unwrap();
    fs::remove_file(old).unwrap();
    assert_eq!(export(&db, before.pin, &id), baseline);
    assert_eq!(current(&db).pin, compacted);
}

#[test]
fn late_repair_swaps_the_tail_and_keeps_historical_exports_reproducible() {
    let root = scratch!("search-repair");
    split(&root, &[3, 4, 5, 6, 7]);
    let ledger = chain(&root, 5);
    let db = catalog(&root, &ledger);
    for n in 1..=3 {
        register(&root, &db, &ledger, n);
        db.ingest_next().unwrap();
    }
    let prefix = current(&db);
    let id = &prefix.sessions[0].identity;
    let initial = export(&db, prefix.pin, id);
    assert_eq!(json::document(&initial.1).array_at("packets").len(), 5);
    db.compact(1).unwrap();
    let gap = db.gap(1, 1).unwrap();
    let closed = current(&db);
    assert_eq!(closed.pin, gap);
    assert_eq!(closed.sessions.len(), 1);
    assert_eq!(closed.sessions[0].members, [1, 2, 3]);
    assert_eq!(closed.sessions[0].end_reason, "chain_gap");
    assert!(!closed.sessions[0].open);
    register(&root, &db, &ledger, 5);
    let old = db.ingest_next().unwrap();
    let split = current(&db);
    assert_eq!(split.sessions.len(), 2);
    let suffix = split.sessions.iter().find(|s| s.members == [5]).unwrap();
    assert_ne!(&suffix.identity, id);
    let historical = export(&db, old, &suffix.identity);
    register(&root, &db, &ledger, 4);
    let repair = RepairLimits {
        horizon_members: 2,
        ..Default::default()
    };
    let result = ledger
        .repair(4, repair, |m| Ok(Some(root.join(&m.object.version))))
        .unwrap();
    assert!(matches!(result, RepairResult::Switched(2)));
    assert_eq!(current(&db).pin, old);
    let pin = db.reconcile().unwrap().unwrap();
    let repaired = current(&db);
    assert_eq!(repaired.pin, pin);
    assert_eq!(repaired.manifest.revision, 2);
    assert_eq!(repaired.sessions.len(), 1);
    let session = &repaired.sessions[0];
    assert_eq!(&session.identity, id);
    assert_eq!(session.members, [1, 2, 3, 4, 5]);
    assert_eq!(session.frame_count, 7);
    assert!(session.open);
    let complete = export(&db, pin, id);
    assert_eq!(json::document(&complete.1).array_at("packets").len(), 7);
    assert_eq!(db.query_at(old).unwrap().sessions, split.sessions);
    assert!(db.cleanup().unwrap() > 0);
    assert_eq!(export(&db, prefix.pin, id), initial);
    assert_eq!(export(&db, old, &suffix.identity), historical);
    assert_eq!(
        db.query_at(old).unwrap_err().field,
        "projection_unavailable"
    );
    assert_eq!(current(&db).pin, pin);
}
mod carried;
mod milestone;
