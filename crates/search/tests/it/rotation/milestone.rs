//! Verify record reads and revision pins against the independent rotation oracle.
use super::{catalog, current};
use pcap_evidence_export::{
    export_session,
    retrieval::{Plan, Usage},
    selection::Options,
    source::{audit, Store},
    writer::Format,
    Limits,
};
use pcap_evidence_index::{
    build::RANGE_INDEX,
    chain::{cursor::RepairLimits, declaration::Declaration, Chain, RepairResult},
    range::RangeIndex,
    IndexConfig,
};
use pcap_evidence_testkit::{
    json::{self, Value},
    scratch,
};
use std::{fs, path::Path};

fn export(
    db: &pcap_evidence_search::Catalog<'_>,
    pin: pcap_evidence_search::Pin,
    session: &str,
) -> (Vec<u8>, String) {
    let caps = limits();
    let selection = db
        .selection(
            pin,
            &Options {
                sessions: vec![session.into()],
                ..Default::default()
            },
            &caps,
        )
        .unwrap();
    let dest = scratch!("rotated-pinned");
    let manifest = export_session(
        &selection,
        db.objects(),
        &dest,
        Format::PcapNg,
        Some(pin.manifest),
        &caps,
    )
    .unwrap();
    (
        fs::read(dest.join("session.pcapng")).unwrap(),
        manifest.encode(),
    )
}

fn limits() -> Limits {
    Limits {
        max_document_bytes: 1 << 20,
        max_ranges: 64,
        max_packets: 32,
        max_bytes: 65536,
        ..Default::default()
    }
}

fn setup(root: &Path) -> (Chain, Value) {
    let inputs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/rotated/modbus");
    let d = Declaration::read(&inputs.join("chain.json")).unwrap();
    let answers = json::document(fs::read(inputs.join("expected.json")).unwrap());
    for m in &d.members {
        fs::copy(
            inputs.join(format!("{}.pcap", m.sequence)),
            root.join(&m.object.version),
        )
        .unwrap();
    }
    let mut cfg = IndexConfig::new(d.members[0].object.clone());
    cfg.max_source_bytes = 65536;
    cfg.max_work_bytes = 4 << 20;
    cfg.sort_memory_bytes = 128 << 10;
    cfg.max_metadata_records = 32;
    cfg.max_sessions = 32;
    (Chain::open(&root.join("ledger"), d, cfg).unwrap(), answers)
}

#[test]
fn lost_cursor_race_and_repaired_first_member_preserve_pinned_exports() {
    let direct = scratch!("rotated-direct");
    let (chain, answers) = setup(&direct);
    let db = catalog(&direct, &chain);
    let session = answers.str_at("sessions.target.identity");
    for m in &chain.declaration().members {
        db.objects()
            .import(&m.object, &direct.join(&m.object.version), Some("local"))
            .unwrap();
    }
    db.ingest_next().unwrap();
    let dupe = chain.prepare(2, &direct.join("v2")).unwrap();
    let pin = db.ingest_next().unwrap();
    assert!(!dupe.commit().unwrap());
    assert_eq!(db.ingest_available().unwrap(), 0);
    assert_eq!(db.reconcile().unwrap(), Some(pin));
    let complete = current(&db);
    let target = export(&db, pin, session);
    let delayed = scratch!("rotated-delay");
    let (ledger, _) = setup(&delayed);
    let late = catalog(&delayed, &ledger);
    late.gap(60, 60).unwrap();
    let members = &ledger.declaration().members;
    late.objects()
        .import(&members[1].object, &delayed.join("v2"), Some("local"))
        .unwrap();
    let old = late.ingest_next().unwrap();
    let suffix = answers.str_at("sessions.target.resume_identity");
    assert!(current(&late).follows_gap(suffix));
    let first = export(&late, old, suffix);
    let manifest = json::document(&first.1);
    assert!(manifest
        .array_at("boundaries")
        .iter()
        .any(|b| b.str_at("reason") == "chain_gap"));
    late.objects()
        .import(&members[0].object, &delayed.join("v1"), Some("local"))
        .unwrap();
    let result = ledger
        .repair(
            1,
            RepairLimits {
                horizon_members: 2,
                ..Default::default()
            },
            |m| Ok(Some(delayed.join(&m.object.version))),
        )
        .unwrap();
    assert!(matches!(result, RepairResult::Switched(2)));
    assert_eq!(current(&late).pin, old);
    let next = late.reconcile().unwrap().unwrap();
    assert_eq!(next.sequence, old.sequence + 1);
    let view = current(&late);
    assert_eq!(view.manifest.revision, 2);
    assert_eq!(view.sessions, complete.sessions);
    assert!(!view.follows_gap(session));
    assert!(late.query_at(old).unwrap().follows_gap(suffix));
    assert_eq!(export(&late, next, session).0, target.0);
    assert_eq!(export(&late, old, suffix), first);
}

#[test]
fn record_verification_and_audit_quarantine_only_the_contradicted_version() {
    for (name, byte) in [("target", 28 + 54), ("target", 16), ("vlan", 28 + 54)] {
        let root = scratch!("rotated-verify");
        let (chain, answers) = setup(&root);
        let db = catalog(&root, &chain);
        let objects = db.objects();
        for m in &chain.declaration().members {
            objects
                .import(&m.object, &root.join(&m.object.version), Some("local"))
                .unwrap();
        }
        db.ingest_available().unwrap();
        let pin = current(&db).pin;
        let id = answers.str_at("sessions.target.identity");
        let caps = limits();
        let selection = db
            .selection(
                pin,
                &Options {
                    sessions: vec![id.into()],
                    ..Default::default()
                },
                &caps,
            )
            .unwrap();
        let plans = selection
            .members()
            .iter()
            .map(|member| {
                let mut index = RangeIndex::open(&member.directory.join(RANGE_INDEX), 32).unwrap();
                Plan::build(
                    objects,
                    member.number,
                    &mut index,
                    member.frames.keys().copied(),
                    &caps,
                    &mut Usage::default(),
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        assert_eq!(plans.len(), 2);
        for p in &plans {
            p.fetch(objects).unwrap();
        }
        let affected = &chain.declaration().members[1].object;
        let changed = answers
            .array_at(&format!("sessions.{name}.packets"))
            .iter()
            .find(|p| p.u64_at("member") == 2 && p.u64_at("captured_length") > 54)
            .unwrap();
        let path = root.join("v2");
        let mut data = fs::read(&path).unwrap();
        data[changed.dec_at("record_offset") as usize + byte] ^= 1;
        fs::write(&path, &data).unwrap();
        let dest = scratch!("rotated-output");
        let result = export_session(
            &selection,
            objects,
            &dest,
            Format::PcapNg,
            Some(pin.manifest),
            &caps,
        );
        if name == "target" {
            let err = result.unwrap_err();
            assert_eq!(err.field, "source_mismatch");
            assert!(err.to_string().contains("record_sha256"));
            assert_eq!(fs::read_dir(&dest).unwrap().count(), 0);
        } else {
            let manifest = json::document(result.unwrap().encode());
            assert_eq!(manifest.str_at("verification"), "record_verified");
            plans[1].fetch(objects).unwrap();
            assert!(!objects.quarantined(affected).unwrap());
            let binding = objects.binding(affected).unwrap();
            assert_eq!(
                audit(objects, affected, binding.bytes, binding.sha256, 65536)
                    .unwrap_err()
                    .field,
                "source_mismatch"
            );
        }
        assert!(objects.quarantined(affected).unwrap());
        assert_eq!(
            plans[1].fetch(objects).err().unwrap().field,
            "source_quarantined"
        );
        plans[0].fetch(objects).unwrap();
    }
}
