use super::*;
use pcap_evidence_index::{chain::declaration::Declaration, IndexConfig};
use pcap_evidence_testkit::{
    capture::Pcap,
    packet::{Ethernet, Ipv4, Udp, ETHERTYPE_IPV4},
    scratch::Scratch,
};
use std::fs;

fn input(root: &Path) -> Chain {
    let mut d = Declaration::from_json(include_str!(
        "../../../index/tests/fixtures/schema_samples/capture-chain.json"
    ))
    .unwrap();
    let first = d.members.remove(0);
    d.members = (1..=8)
        .map(|i| {
            let mut m = first.clone();
            m.sequence = i;
            m.object.version = i.to_string();
            m
        })
        .collect();
    let mut cfg = IndexConfig::new(first.object);
    cfg.max_source_bytes = 4096;
    cfg.max_work_bytes = 2 << 20;
    cfg.sort_memory_bytes = 128 << 10;
    cfg.max_metadata_records = 16;
    cfg.max_sessions = 8;
    Chain::open(&root.join("chain"), d, cfg).unwrap()
}
fn open<'a>(root: &Path, chain: &'a Chain) -> Catalog<'a> {
    let l = Limits {
        max_source_bytes: 4096,
        max_documents: 32,
        max_projection_bytes: 256 << 10,
        grace_seconds: 0,
        ..Default::default()
    };
    Catalog::open(&root.join("db"), chain, l).unwrap()
}
fn setup<'a>(root: &Path, chain: &'a Chain, count: u32) -> Catalog<'a> {
    let db = open(root, chain);
    let (a, b) = ([10, 0, 0, 1], [10, 0, 0, 2]);
    for m in &chain.declaration().members {
        let path = root.join(&m.object.version);
        let mut p = Pcap::new(1);
        for port in [101, 102] {
            let data = Udp::new(port, 200).datagram_ipv4(a, b, b"abc");
            let frame = Ethernet::new(ETHERTYPE_IPV4).frame(&Ipv4::new(a, b, 17).packet(&data));
            p = p.packet(m.sequence, 1, &frame);
        }
        fs::write(&path, p.bytes()).unwrap();
        db.objects().import(&m.object, &path, Some("tap")).unwrap();
    }
    for _ in 0..count {
        db.ingest_next().unwrap();
    }
    db
}

fn visible(db: &Catalog<'_>, count: u32) {
    let Some(view) = db.query().unwrap() else {
        assert_eq!(count, 0);
        return;
    };
    assert_eq!(view.manifest.entries.len(), count as usize);
    assert_eq!(view.sessions.len(), 2);
    assert_eq!(db.documents(view.pin).unwrap().len(), 2 * count as usize);
    for session in view.sessions {
        assert_eq!(session.frame_count, u64::from(count));
        let opts = pcap_evidence_export::selection::Options {
            sessions: vec![session.identity],
            ..Default::default()
        };
        assert_eq!(
            db.selection(view.pin, &opts, &Default::default())
                .unwrap()
                .members()
                .len(),
            count as usize
        );
    }
}
#[test]
fn interrupted_publication_only_exposes_a_complete_member() {
    for step in [
        Step::Bulk,
        Step::Receipt,
        Step::Cursor,
        Step::Manifest,
        Step::Alias,
    ] {
        let r = Scratch::new("search-interrupt");
        let chain = input(&r);
        let db = setup(&r, &chain, 1);
        let mut stop = |s| if s == step { Err(bad("stop")) } else { Ok(()) };
        assert_eq!(db.advance(None, &mut stop).unwrap_err().field, "stop");
        drop(db);
        let restored = open(&r, &chain);
        visible(&restored, if step == Step::Alias { 2 } else { 1 });
        if chain.snapshot().unwrap().next_member() == 2 {
            restored.ingest_next().unwrap();
        }
        let pin = restored.reconcile().unwrap();
        visible(&restored, 2);
        assert_eq!(restored.reconcile().unwrap(), pin);
    }
}
#[test]
fn partial_bulk_and_refresh_delay_never_publish_receipts() {
    for item in [true, false] {
        let r = Scratch::new("search-bulk");
        let chain = input(&r);
        let db = setup(&r, &chain, 0);
        if item {
            db.db.fail_item(1);
        } else {
            db.db.delay_refresh();
        }
        assert_eq!(
            db.ingest_next().unwrap_err().field,
            if item {
                "bulk_failed"
            } else {
                "refresh_delayed"
            }
        );
        assert!(!db.db.root().join("objects/prepared").exists());
        assert_eq!(chain.snapshot().unwrap().next_member(), 1);
        visible(&db, 0);
        db.ingest_next().unwrap();
        visible(&db, 1);
    }
}

#[test]
fn offline_cleanup_keeps_commits_ahead_of_the_marker_and_rebuilds_missing_staging() {
    for delete in [true, false] {
        let r = Scratch::new("search-rebuild");
        let chain = input(&r);
        let db = setup(&r, &chain, 3);
        let mut pending = vec![];
        for n in 4..=5 {
            let w = chain.prepare(n, &r.join(n.to_string())).unwrap();
            let e = w.entry();
            db.commit(w, &mut |_| Ok(())).unwrap();
            pending.push(db.prepared(e).unwrap().unwrap());
        }
        visible(&db, 3);
        db.cleanup().unwrap();
        for p in &pending {
            p.check(&db.db.documents(p.id).unwrap(), db.limits())
                .unwrap();
        }
        if delete {
            assert!(db.db.remove_index(pending[1].id, 0).unwrap());
            fs::remove_file(r.join("5")).unwrap();
        }
        let db = open(&r, &chain);
        db.reconcile().unwrap();
        for p in pending {
            p.check(&db.db.documents(p.id).unwrap(), db.limits())
                .unwrap();
        }
        visible(&db, 5);
    }
}
#[test]
fn stale_applier_and_compactor_cannot_replace_a_new_marker() {
    let r = Scratch::new("search-fence");
    let chain = input(&r);
    let db = setup(&r, &chain, 4);
    for (n, compact) in [(5, false), (7, true)] {
        if !compact {
            db.commit(
                chain.prepare(n, &r.join(n.to_string())).unwrap(),
                &mut |_| Ok(()),
            )
            .unwrap();
        }
        let mut raced = false;
        let mut hook = |s| {
            if s == Step::Manifest && !raced {
                raced = true;
                db.ingest_next()?;
                if !compact {
                    db.ingest_next()?;
                }
            }
            Ok(())
        };
        db.publish(compact.then_some(1), &mut hook).unwrap();
        assert!(raced);
        visible(&db, if compact { 8 } else { 7 });
    }
}
#[test]
fn compacted_values_are_checked_before_publication() {
    let r = Scratch::new("search-content");
    let chain = input(&r);
    let db = setup(&r, &chain, 3);
    let view = db.query().unwrap().unwrap();
    let mut docs = db.documents(view.pin).unwrap();
    let parts = &view.manifest.parts;
    let target = Part::new(
        parts.iter().flat_map(|p| p.receipts.clone()).collect(),
        &docs,
        view.manifest.indices().collect(),
        Some(view.pin.manifest),
        db.limits(),
    )
    .unwrap();
    let body = docs.values_mut().next().unwrap();
    *body = body.replace("\"frame_count\":\"1\"", "\"frame_count\":\"2\"");
    assert_eq!(
        target.check(&docs, db.limits()).unwrap_err().field,
        "projection_content"
    );
    db.db.stage(target.id).unwrap();
    for result in db.db.bulk(target.id, &docs).unwrap() {
        result.unwrap()
    }
    db.db.refresh(target.id).unwrap();
    assert!(db.compact(0).is_err());
    assert_eq!(db.query().unwrap().unwrap().pin, view.pin);
    assert_eq!(
        fs::read_dir(db.db.root().join("objects/manifests"))
            .unwrap()
            .count(),
        3
    );
}

#[test]
fn restart_collects_only_unpublished_or_retired_indices() {
    for step in [Step::Merged, Step::Manifest, Step::Alias] {
        let r = Scratch::new("search-compaction");
        let chain = input(&r);
        let db = setup(&r, &chain, 4);
        let mut stop = |s| if s == step { Err(bad("stop")) } else { Ok(()) };
        assert_eq!(db.publish(Some(1), &mut stop).unwrap_err().field, "stop");
        let db = open(&r, &chain);
        let after = step == Step::Alias;
        let view = db.query().unwrap().unwrap();
        assert_eq!(view.manifest.indices().count(), if after { 2 } else { 4 });
        assert_eq!(db.cleanup().unwrap(), if after { 3 } else { 1 });
        assert_eq!(db.reconcile().unwrap(), Some(view.pin));
        visible(&db, 4);
        assert_eq!(
            db.compact(1).unwrap(),
            open(&r, &chain).reconcile().unwrap().unwrap()
        );
    }
}

#[test]
fn unrelated_alias_members_are_removed_and_missing_ones_restored() {
    let r = Scratch::new("search-stray");
    let chain = input(&r);
    let db = setup(&r, &chain, 2);
    let old = db.db.read_alias().unwrap().unwrap();
    let rogue = [42; 32];
    db.db.stage(rogue).unwrap();
    db.db.refresh(rogue).unwrap();
    db.db
        .update_alias(
            Some(&old),
            &[*old.indices.first().unwrap()],
            &[rogue],
            old.manifest,
        )
        .unwrap();
    assert_eq!(db.query().unwrap_err().field, "alias_membership");
    let after = db.reconcile().unwrap().unwrap();
    assert_eq!(after.manifest, old.manifest);
    assert_eq!(after.sequence, old.sequence + 2);
    assert_eq!(db.db.read_alias().unwrap().unwrap().indices, old.indices);
    visible(&db, 2);
}

#[test]
fn out_of_order_notifications_wait_for_a_contiguous_prefix() {
    let r = Scratch::new("search-notifications");
    let chain = input(&r);
    let db = open(&r, &chain);
    let capture = include_bytes!("../../../../fixtures/semantics/modbus_fc23_split.pcap");
    for n in [2, 2, 1, 1] {
        let m = &chain.declaration().members[n - 1];
        let path = r.join(&m.object.version);
        fs::write(&path, capture).unwrap();
        db.objects.import(&m.object, &path, Some("tap")).unwrap();
        let before = chain.snapshot().unwrap().next_member();
        let count = db.ingest_available().unwrap();
        assert_eq!(count, if n == 1 && before == 1 { 2 } else { 0 });
        assert_eq!(db.current().unwrap().is_some(), n == 1);
    }
}

#[test]
fn competing_worker_and_repaired_suffix_are_fenced_by_distinct_comparisons() {
    use pcap_evidence_index::chain::cursor::RepairLimits;
    for order in [0, 1, 2, 3, 4, 5] {
        let r = Scratch::new("search-repair");
        let chain = input(&r);
        let db = setup(&r, &chain, 3);
        db.gap(5, 5).unwrap();
        let worker = chain.prepare(5, &r.join("5")).unwrap();
        let mut pending = Some(worker);
        let mut retry = false;
        let steps = [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ][order];
        for action in steps {
            match action {
                0 => {
                    chain
                        .repair(
                            4,
                            RepairLimits {
                                horizon_members: 2,
                                ..Default::default()
                            },
                            |m| Ok(Some(r.join(&m.object.version))),
                        )
                        .unwrap();
                    assert_eq!(chain.snapshot().unwrap().revision(), 2);
                }
                1 => {
                    if let Err(e) = db.commit(pending.take().unwrap(), &mut |_| Ok(())) {
                        assert_eq!(e.field, "cursor_conflict");
                        retry = true;
                    }
                }
                _ => {
                    db.compact(2).unwrap();
                }
            }
            let v = db.query().unwrap().unwrap();
            let history = chain
                .pin(v.manifest.revision, Some(v.manifest.cursor_sequence))
                .unwrap()
                .active_history(8)
                .unwrap();
            assert_eq!(history.entries, v.manifest.entries);
        }
        if retry {
            db.ingest_next().unwrap();
        }
        db.reconcile().unwrap();
        visible(&db, 5);
        let v = db.query().unwrap().unwrap();
        assert_eq!(v.manifest.revision, 2);
        assert_eq!(
            v.manifest.cursor_sequence,
            chain.snapshot().unwrap().sequence()
        );
    }
}
#[test]
fn a_full_alias_can_compact_to_publish_a_waiting_commit() {
    let r = Scratch::new("search-full");
    let chain = input(&r);
    let db = setup(&r, &chain, 3);
    let l = Limits {
        max_indices: 3,
        max_shards: 3,
        ..db.limits().clone()
    };
    let db = Catalog::open(db.db.root(), &chain, l).unwrap();
    assert_eq!(db.ingest_next().unwrap_err().field, "projection_indices");
    visible(&db, 3);
    db.compact(2).unwrap();
    let m = db.query().unwrap().unwrap().manifest;
    assert_eq!(m.indices().count(), 3);
    assert_eq!(m.parts[0].receipts.len(), 2);
    visible(&db, 4);
}

// The parent stops a separate process at each publication boundary. Only
// the unit test binary has this entry point or knows the rendezvous file.
#[test]
fn publication_child() {
    let Some(root) = std::env::var_os("PCAP_TEST_CATALOG_CHILD") else {
        return;
    };
    let root = Path::new(&root);
    let chain = input(root);
    let db = open(root, &chain);
    let action = std::env::var("PCAP_TEST_CATALOG_STEP").unwrap();
    let sync = || {
        use std::io::Read;
        fs::write(root.join(format!("ready-{}", std::process::id())), b"ready").unwrap();
        let mut command = [0];
        std::io::stdin().read_exact(&mut command).unwrap();
    };
    if action == "race" {
        let worker = chain.prepare(2, &root.join("2")).unwrap();
        let result = db.commit(worker, &mut |s| {
            if s == Step::Receipt {
                sync()
            }
            Ok(())
        });
        match result {
            Ok(()) => std::process::exit(0),
            Err(e) if e.field == "cursor_conflict" => std::process::exit(23),
            _ => panic!("unexpected worker result"),
        }
    }
    db.advance(None, &mut |s| {
        if format!("{s:?}") == action {
            sync()
        }
        Ok(())
    })
    .unwrap();
    panic!("missed interruption");
}

#[test]
fn processes_race_the_cursor_and_recover_after_abrupt_stop() {
    use std::{
        io::Write,
        process::{Command, Stdio},
        time::{Duration, Instant},
    };
    for action in ["race", "Bulk", "Receipt", "Cursor", "Manifest", "Alias"] {
        let r = Scratch::new("search-process");
        let chain = input(&r);
        let db = setup(&r, &chain, 1);
        let mut children: Vec<_> = (0..if action == "race" { 2 } else { 1 })
            .map(|_| {
                Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "catalog::tests::publication_child"])
                    .env("PCAP_TEST_CATALOG_CHILD", &*r)
                    .env("PCAP_TEST_CATALOG_STEP", action)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .spawn()
                    .unwrap()
            })
            .collect();
        let end = Instant::now() + Duration::from_secs(15);
        for child in &mut children {
            while !r.join(format!("ready-{}", child.id())).exists() {
                assert!(
                    child.try_wait().unwrap().is_none() && Instant::now() < end,
                    "{action}"
                );
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        visible(&db, if action == "Alias" { 2 } else { 1 });
        if action == "race" {
            for child in &mut children {
                child.stdin.take().unwrap().write_all(b"x").unwrap();
            }
            let mut codes: Vec<_> = children
                .iter_mut()
                .map(|c| c.wait().unwrap().code().unwrap())
                .collect();
            codes.sort();
            assert_eq!(codes, [0, 23]);
        } else {
            children[0].kill().unwrap();
            children[0].wait().unwrap();
        }
        let restored = input(&r);
        let db = open(&r, &restored);
        if restored.snapshot().unwrap().next_member() == 2 {
            db.ingest_next().unwrap();
        }
        db.reconcile().unwrap();
        visible(&db, 2);
    }
}

#[test]
fn one_matching_session_does_not_discount_other_members_or_documents() {
    let root = Scratch::new("search-filter-budget");
    let chain = input(&root);
    let db = setup(&root, &chain, 2);
    let view = db.query().unwrap().unwrap();
    let filter = document::SessionFilter {
        session: Some(view.sessions[1].identity.clone()),
        ..Default::default()
    };
    let limits = |max_documents| Limits {
        max_documents,
        ..db.limits().clone()
    };
    let open = |n| Catalog::open(db.db.root(), &chain, limits(n)).unwrap();
    let compacted = db.compact(0).unwrap();
    assert_ne!(compacted, view.pin);
    for pin in [None, Some(view.pin), Some(compacted)] {
        let one = open(4).query_matching(pin, &filter).unwrap().unwrap();
        assert_eq!(one.sessions, view.sessions[1..]);
        let prepared = open(4).prepare(pin).unwrap().unwrap();
        assert!(prepared.matching(&filter).eq(one.sessions.iter()));
        let error = open(3).prepare(pin).unwrap_err();
        assert_eq!(error.code, pcap_evidence_core::ErrorCode::LimitExceeded);
        let error = open(3).query_matching(pin, &filter).unwrap_err();
        assert_eq!(error.code, pcap_evidence_core::ErrorCode::LimitExceeded);
    }
}
