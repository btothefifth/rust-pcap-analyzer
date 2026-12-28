use crate::support::*;
use pcap_evidence_core::{hex, sha256};
use pcap_evidence_index::{
    build::{RANGE_INDEX, SESSIONS, SESSION_FRAMES},
    chain::{
        cursor::{RepairLimits, Status},
        declaration::*,
        Chain, RepairResult, BINDING, CHECKPOINT,
    },
    range::RangeIndex,
};
use pcap_evidence_testkit::{json, scratch};
use std::{
    fs,
    path::{Path, PathBuf},
};

const CAPTURE: &[u8] = include_bytes!("../../../../fixtures/semantics/modbus_fc23_split.pcap");

pub(crate) fn declaration(n: u32) -> Declaration {
    Declaration {
        header: Header {
            capture_point: "tap".into(),
            epoch: [7; 32],
            interfaces: vec![LogicalInterface {
                id: 12,
                link_type: 1,
                name: None,
            }],
            lines: vec![],
        },
        members: (1..=n)
            .map(|sequence| Member {
                sequence,
                object: config(&format!("v{sequence}")).object,
                expected_sha256: None,
                mappings: vec![Mapping {
                    section: 0,
                    interface: 0,
                    logical: 12,
                }],
            })
            .collect(),
    }
}
fn offset(n: usize) -> usize {
    (0..n).fold(24, |at, _| {
        at + 16 + u32::from_le_bytes(CAPTURE[at + 8..at + 12].try_into().unwrap()) as usize
    })
}

fn source(root: &Path, n: u32) -> PathBuf {
    root.join(format!("{n}.pcap"))
}
fn split(root: &Path, cut: &[usize]) {
    let mut start = 24;
    for (i, &n) in cut.iter().enumerate() {
        let end = offset(n);
        fs::write(
            source(root, i as u32 + 1),
            [&CAPTURE[..24], &CAPTURE[start..end]].concat(),
        )
        .unwrap();
        start = end;
    }
    assert_eq!(start, CAPTURE.len());
}

pub(crate) fn rows(dir: &Path) -> Vec<json::Value> {
    json::lines(fs::read(dir.join(SESSIONS)).unwrap())
}

#[test]
fn the_committed_checkpoint_continues_the_session_without_reading_the_previous_source() {
    let root = scratch!("rotation");
    split(&root, &[4, 7]);
    let first = source(&root, 1);
    let second = source(&root, 2);
    let a = fs::read(&first).unwrap();
    let chain = Chain::open(&root, declaration(2), config("n")).unwrap();
    let prepared = chain.prepare(1, &first).unwrap();
    assert!(chain.resolve(1, 1).is_err());
    let e = prepared.entry();
    drop(prepared);
    assert_eq!(chain.snapshot().unwrap().next_member(), 1);
    let prepared = chain.prepare(1, &first).unwrap();
    assert_eq!(prepared.entry(), e);
    assert!(prepared.commit().unwrap());
    let one = chain.resolve(1, 1).unwrap();
    fs::remove_file(&first).unwrap();
    let chain = Chain::open(&root, declaration(2), config("n")).unwrap();
    let worker = chain.prepare(2, &second).unwrap();
    let other = chain.prepare(2, &second).unwrap();
    assert_eq!(worker.entry(), other.entry());
    assert!(worker.commit().unwrap());
    assert!(!other.commit().unwrap());
    let two = chain.resolve(1, 2).unwrap();
    assert_eq!(rows(&one.directory).len(), 1);
    assert_eq!(rows(&two.directory).len(), 1);
    let row1 = &rows(&one.directory)[0];
    let row2 = &rows(&two.directory)[0];
    assert_eq!(row1.str_at("identity"), row2.str_at("identity"));
    assert_eq!(row1.str_at("identity"), birth_identity(&a));
    assert_eq!(row1.str_at("object.version"), "v1");
    assert_eq!(row2.str_at("object.version"), "v2");
    assert_eq!(row1.str_at("application_probe.status"), "undecided");
    assert_eq!(row2.str_at("application_probe.candidates[0]"), "modbus");
    assert_eq!(row2.dec_at("frame_base"), 4);
    assert_eq!(row2.str_at("coverage"), "observed");
    for (dir, base, count, version) in [(&one.directory, 0, 4, "v1"), (&two.directory, 4, 3, "v2")]
    {
        let raw = fs::read(dir.join(SESSION_FRAMES)).unwrap();
        let mut index = RangeIndex::open(&dir.join(RANGE_INDEX), 32).unwrap();
        assert_eq!(index.object().version, version);
        assert_eq!(raw.len(), count * 8);
        for i in 0..count {
            let local = (i + 1) as u64;
            assert_eq!(raw[i * 8..(i + 1) * 8], local.to_le_bytes());
            assert_eq!(
                index.frame(local).unwrap().unwrap().record_sha256,
                sha256::digest(&CAPTURE[offset(base + i)..offset(base + i + 1)])
            );
        }
    }
    fs::write(&first, &a).unwrap();
    assert_eq!(chain.verify(|m| Ok(source(&root, m.sequence))).unwrap(), 2);
    let mut data = fs::read(&second).unwrap();
    *data.last_mut().unwrap() ^= 1;
    fs::write(&second, data).unwrap();
    assert_eq!(
        chain
            .verify(|m| Ok(source(&root, m.sequence)))
            .unwrap_err()
            .offset,
        2
    );
    let mut cp = fs::read(two.directory.join(CHECKPOINT)).unwrap();
    cp[42] ^= 1;
    fs::write(two.directory.join(CHECKPOINT), cp).unwrap();
    assert_eq!(chain.resolve(1, 2).unwrap_err().field, "checkpoint_digest");
}

#[test]
fn late_member_replaces_a_gap_only_on_revision_switch() {
    let root = scratch!("repair-chain");
    split(&root, &[4, 5, 6, 7]);
    let chain = Chain::open(&root, declaration(4), config("v")).unwrap();
    let locate = |m: &Member| Ok(Some(source(&root, m.sequence)));
    assert!(chain.prepare(2, &source(&root, 2)).is_err());
    assert_eq!(
        chain
            .ingest_available(|m| Ok((m.sequence != 2).then(|| source(&root, m.sequence))))
            .unwrap(),
        1
    );
    assert!(chain.prepare_gap(2, 4, 5).is_err());
    assert!(chain.prepare_gap(2, 5, 5).unwrap().commit().unwrap());
    assert!(chain
        .prepare(3, &source(&root, 3))
        .unwrap()
        .commit()
        .unwrap());
    let stale = chain.prepare(4, &source(&root, 4)).unwrap();
    let gap = chain.resolve(1, 2).unwrap();
    assert_eq!(gap.entry.status, Status::Gap);
    assert_eq!(rows(&gap.directory)[0].str_at("coverage"), "chain_gap");
    let old = chain.resolve(1, 3).unwrap();
    let id = rows(&chain.resolve(1, 1).unwrap().directory)[0]
        .str_at("identity")
        .to_owned();
    assert_eq!(rows(&old.directory)[0].str_at("possible_predecessor"), id);
    let limits = RepairLimits {
        horizon_members: 1,
        ..Default::default()
    };
    assert!(matches!(
        chain.repair(2, limits, locate).unwrap(),
        RepairResult::LateMemberOutsideHorizon(_)
    ));
    assert_eq!(chain.snapshot().unwrap().revision(), 1);
    let result = chain
        .repair(2, RepairLimits::default(), |m| {
            assert_eq!(chain.snapshot()?.revision(), 1);
            assert!(chain.resolve(2, 2).is_err());
            locate(m)
        })
        .unwrap();
    assert!(matches!(result, RepairResult::Switched(2)));
    assert!(!stale.commit().unwrap());
    assert_eq!(chain.resolve(1, 3).unwrap().entry, old.entry);
    assert_eq!(chain.resolve(1, 2).unwrap().entry, gap.entry);
    assert!(chain
        .prepare(4, &source(&root, 4))
        .unwrap()
        .commit()
        .unwrap());
    for n in 1..=4 {
        let dir = chain.resolve(2, n).unwrap().directory;
        assert_eq!(rows(&dir)[0].str_at("identity"), id);
    }
    assert_eq!(chain.verify(|m| Ok(source(&root, m.sequence))).unwrap(), 4);
}

#[test]
fn prepared_artifacts_are_rechecked_at_commit() {
    let root = scratch!("prepared");
    split(&root, &[7]);
    let chain = Chain::open(&root, declaration(1), config("v")).unwrap();
    let worker = chain.prepare(1, &source(&root, 1)).unwrap();
    let path = root
        .join("prepared")
        .join(hex::encode(&worker.entry().receipt));
    assert!(path.join(BINDING).is_file());
    fs::write(path.join(SESSION_FRAMES), b"").unwrap();
    assert_eq!(worker.commit().unwrap_err().field, "chain_artifacts");
    assert!(chain.snapshot().unwrap().head().is_none());
}

#[test]
fn stale_handles_cannot_replace_the_committed_prefix_at_a_repair_fork() {
    let root = scratch!("rotation-stale-declaration");
    split(&root, &[7]);
    let open = |d, c| Chain::open(&root, d, c).unwrap();
    let current = open(declaration(1), config("v"));
    let mut changed = declaration(1);
    changed.members[0].object.version.push('x');
    let mut profile = config("v");
    profile.max_sessions = 1;
    let cases = [
        (
            open(changed, config("v")),
            "checkpoint_declaration_mismatch",
        ),
        (open(declaration(1), profile), "checkpoint_profile"),
    ];
    assert!(current.prepare_gap(1, 1, 1).unwrap().commit().unwrap());
    for (stale, reason) in cases {
        assert_eq!(
            stale
                .repair(1, RepairLimits::default(), |_| panic!("source read"))
                .unwrap_err()
                .field,
            reason
        );
        assert_eq!(current.snapshot().unwrap().sequence(), 1);
    }
}

#[test]
fn audit_never_recreates_a_missing_object_binding_and_repair_releases_the_fence() {
    let root = scratch!("rotation-audit");
    split(&root, &[4, 7]);
    let chain = Chain::open(&root, declaration(2), config("v")).unwrap();
    assert!(chain.prepare_gap(1, 1, 1).unwrap().commit().unwrap());
    assert!(chain
        .prepare(2, &source(&root, 2))
        .unwrap()
        .commit()
        .unwrap());
    let binding = fs::read_dir(root.join("versions"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::remove_file(&binding).unwrap();
    let locate = |m: &Member| source(&root, m.sequence);
    let error = chain.verify(|m| Ok(locate(m))).unwrap_err();
    assert_eq!((error.offset, error.field), (2, "object_version_binding"));
    assert!(!binding.exists());
    let error = chain
        .repair(1, RepairLimits::default(), |m| Ok(Some(locate(m))))
        .unwrap_err();
    assert_eq!(error.field, "object_version_binding");
    assert!(!binding.exists());
    let view = chain.snapshot().unwrap();
    assert_eq!(view.revision(), 1);
    assert!(view.pending().is_none());
    assert!(matches!(
        view.outcome(),
        Some(pcap_evidence_index::chain::cursor::Outcome::RepairFailed { .. })
    ));
}

#[test]
fn restart_child() {
    let Some(root) = std::env::var_os("INDEX_ROTATION_TEST_ROOT") else {
        return;
    };
    let root = Path::new(&root);
    let step = std::env::var("INDEX_ROTATION_TEST_STEP").unwrap();
    let chain = Chain::open(root, declaration(1), config("v")).unwrap();
    chain
        .ingest_with_hook(1, &source(root, 1), &mut |s| {
            if format!("{s:?}") == step {
                std::process::exit(86)
            }
        })
        .unwrap();
    panic!("did not reach {step}");
}

#[test]
fn resume_at_each_publication_boundary_matches_a_clean_commit() {
    use pcap_evidence_index::chain::Step;
    let clean = scratch!("rotation-clean");
    split(&clean, &[7]);
    let expected = Chain::open(&clean, declaration(1), config("v")).unwrap();
    assert!(expected
        .prepare(1, &source(&clean, 1))
        .unwrap()
        .commit()
        .unwrap());
    for step in [
        Step::Indexed,
        Step::Checkpoint,
        Step::Receipt,
        Step::Prepared,
        Step::Committed,
    ] {
        let root = scratch!("rotation-crash");
        split(&root, &[7]);
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "chain::restart_child"])
            .env("INDEX_ROTATION_TEST_ROOT", &*root)
            .env("INDEX_ROTATION_TEST_STEP", format!("{step:?}"))
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(86));
        let chain = Chain::open(&root, declaration(1), config("v")).unwrap();
        if step == Step::Committed {
            assert_eq!(
                chain
                    .ingest_available(|_| panic!("committed member read"))
                    .unwrap(),
                0
            );
        } else {
            let mut seen = Vec::new();
            assert!(chain
                .ingest_with_hook(1, &source(&root, 1), &mut |s| seen.push(s))
                .unwrap());
            assert_eq!(seen.contains(&Step::Reused), step == Step::Prepared);
            assert_eq!(seen.contains(&Step::Indexed), step != Step::Prepared);
        }
        assert_eq!(
            chain.resolve(1, 1).unwrap().entry,
            expected.resolve(1, 1).unwrap().entry
        );
    }
}

// Reconstruct the identity independently of the production codecs, using the
// endpoints in the first Ethernet record of the split FC23 capture.
fn birth_identity(first: &[u8]) -> String {
    fn bytes(dst: &mut Vec<u8>, value: &[u8]) {
        dst.extend((value.len() as u32).to_le_bytes());
        dst.extend(value);
    }
    let mut scope = vec![6];
    scope.extend(0u32.to_le_bytes());
    scope.extend(12u32.to_le_bytes());
    scope.extend([0; 9]); // No link-interface override, VLANs or tunnels.
    for i in 0..2 {
        scope.push(4);
        scope.extend(&first[66 + 4 * i..70 + 4 * i]);
        let port = u16::from_be_bytes(first[74 + 2 * i..76 + 2 * i].try_into().unwrap());
        scope.extend(port.to_le_bytes());
    }
    let mut point = vec![1];
    bytes(&mut point, b"tap");
    let mut id = Vec::new();
    bytes(&mut id, b"pcap-evidence.session-identity.v1");
    bytes(&mut id, &point);
    id.extend([7; 32]);
    id.extend(1u32.to_le_bytes());
    id.extend(sha256::digest(first));
    id.extend(1u64.to_le_bytes());
    bytes(&mut id, &scope);
    hex::encode(&sha256::digest(&id))
}

#[test]
fn active_history_pins_the_page_seal_and_ordered_gap_tail_across_repair() {
    let root = scratch!("active-history");
    let mut cfg = config("projection");
    cfg.max_source_bytes = 64 << 10;
    cfg.max_work_bytes = 2 << 20;
    cfg.sort_memory_bytes = 128 << 10;
    cfg.max_sessions = 16;
    cfg.max_metadata_records = 16;
    let chain = Chain::open(&root, declaration(67), cfg).unwrap();
    let mut expected = Vec::new();
    for n in 1..=66 {
        let worker = chain.prepare_gap(n, 1, 1).unwrap();
        expected.push(worker.entry());
        assert!(worker.commit().unwrap());
    }
    let pinned = chain.pin(1, None).unwrap();
    assert_eq!(
        pinned.active_history(65).err().unwrap().field,
        "projection_members"
    );
    let original = pinned.active_history(66).unwrap();
    assert_eq!(original.entries, expected);
    let page = root
        .join("chains")
        .join(hex::encode(&sha256::digest(b"tap")))
        .join(hex::encode(&[7; 32]))
        .join("r1-page-1");
    let mut bytes = fs::read(&page).unwrap();
    let seal = bytes[bytes.len() - 32..].try_into().unwrap();
    assert_eq!(original.last_page, Some((1, seal)));
    let tail = &original.entries[64..];
    assert_eq!(tail.len(), 2);
    assert!(tail.iter().all(|e| e.status == Status::Gap));

    assert!(chain.prepare_gap(67, 1, 1).unwrap().commit().unwrap());
    let late = root.write("late.pcap", CAPTURE);
    let result = chain
        .repair(65, RepairLimits::default(), |m| {
            assert_eq!(m.sequence, 65);
            let pending = chain.pin(1, None)?.active_history(67)?;
            assert_eq!(&pending.entries[..66], expected);
            Ok(Some(late.clone()))
        })
        .unwrap();
    assert!(matches!(result, RepairResult::Switched(2)));
    let current = chain.pin(2, None).unwrap().active_history(67).unwrap();
    assert_eq!(current.last_page, original.last_page);
    assert_eq!(&current.entries[..64], &expected[..64]);
    assert_eq!(current.entries[64].status, Status::Committed);
    assert_eq!(current.entries[65].status, Status::Gap);
    assert_eq!(current.entries[66].member, 67);

    let reopened = chain.pin(1, Some(pinned.sequence())).unwrap();
    for view in [&pinned, &reopened] {
        let saved = view.active_history(66).unwrap();
        assert_eq!(saved.entries, expected);
        assert_eq!(saved.last_page, original.last_page);
    }
    assert_eq!(
        chain
            .pin(1, None)
            .unwrap()
            .active_history(67)
            .err()
            .unwrap()
            .field,
        "cursor_revision"
    );
    bytes[40] ^= 1;
    fs::write(page, bytes).unwrap();
    assert!(pinned.active_history(66).is_err());
}

#[test]
fn range_resolution_checks_both_the_index_and_companion_artifacts() {
    let root = scratch!("resolve-index");
    split(&root, &[4, 7]);
    let chain = Chain::open(&root, declaration(2), config("v")).unwrap();
    assert!(chain
        .prepare(1, &source(&root, 1))
        .unwrap()
        .commit()
        .unwrap());
    assert!(chain.prepare_gap(2, 5, 5).unwrap().commit().unwrap());
    let pin = chain.pin(1, None).unwrap();
    let (member, index) = pin.resolve_with_ranges(1, 16).unwrap();
    assert_eq!(index.unwrap().packets(), 4);
    assert!(pin.resolve_with_ranges(1, 0).is_err());
    let (gap, index) = pin.resolve_with_ranges(2, 0).unwrap();
    assert!(index.is_none());
    for (n, dir, file) in [
        (1, &member.directory, RANGE_INDEX),
        (1, &member.directory, SESSION_FRAMES),
        (2, &gap.directory, SESSIONS),
    ] {
        let path = dir.join(file);
        let bytes = fs::read(&path).unwrap();
        fs::write(&path, [bytes.as_slice(), &[0]].concat()).unwrap();
        assert_eq!(
            pin.resolve_with_ranges(n, 16).err().unwrap().field,
            "chain_artifacts"
        );
        fs::write(&path, bytes).unwrap();
        pin.resolve_with_ranges(n, 16).unwrap();
    }
}
