use pcap_evidence_history::{
    analyze_file, recover_file, verify_file, Cancellation, Config, ErrorCode, ReplayProfile,
};
use pcap_evidence_history::{
    journal::{self, Reader, Writer},
    notice,
    query::History,
    workspace,
};
use pcap_evidence_testkit::scratch;
use pcap_evidence_testkit::tiny_capture::{capture, tcp};
use std::fs;

#[test]
fn streaming_journal_reassembles_reordering_and_duplicates() {
    let t = scratch!("history-journal");
    let source = t.write("a.pcap", include_bytes!("../../fixtures/reorder.pcap"));
    let dir = t.join("journal");
    let c = Config {
        sort_entries: 2,
        merge_fan_in: 2,
        ..Config::default()
    };
    let summary = analyze_file(&source, &dir, c, &Cancellation::default()).unwrap();
    assert_eq!(summary.packets, 4);
    assert_eq!(summary.intervals, 3);
    let mut h = History::open(&source, &dir).unwrap();
    let id = h.generations(None, 10).unwrap()[0];
    let result = h.range(id, 0, 0, 6).unwrap().json().encode();
    assert!(result.contains("616263"));
    assert!(result.contains("646566"));
    assert!(!result.contains("conflicting_bytes"));
    assert!(result.contains("policy_assumption"));
    assert!(result.contains("tcp_header_bytes"));
}
#[test]
fn late_conflicts_are_not_last_writer_wins() {
    let t = scratch!("history-journal");
    let source = t.write(
        "a.pcap",
        include_bytes!("../../fixtures/late-conflict.pcap"),
    );
    let dir = t.join("journal");
    analyze_file(&source, &dir, Config::default(), &Cancellation::default()).unwrap();
    let mut h = History::open(&source, &dir).unwrap();
    let id = h.generations(None, 10).unwrap()[0];
    assert!(h
        .range(id, 0, 0, 3)
        .unwrap()
        .json()
        .encode()
        .contains("conflicting_bytes"));
}
#[test]
fn eviction_and_external_sort_are_replay_deterministic() {
    let t = scratch!("history-journal");
    let source = t.write("a.pcap", include_bytes!("../../fixtures/interleaved.pcap"));
    let dir = t.join("journal");
    let c = Config {
        hot_tuples: 1,
        sort_entries: 2,
        merge_fan_in: 2,
        ..Config::default()
    };
    analyze_file(&source, &dir, c, &Cancellation::default()).unwrap();
    verify_file(&source, &dir, &t.join("replay"), &Cancellation::default()).unwrap();
}
#[test]
fn changed_source_is_not_accepted() {
    let t = scratch!("history-journal");
    let source = t.write("a.pcap", include_bytes!("../../fixtures/reorder.pcap"));
    let dir = t.join("journal");
    analyze_file(&source, &dir, Config::default(), &Cancellation::default()).unwrap();
    fs::write(&source, b"changed").unwrap();
    assert!(History::open(&source, &dir).is_err());
}
#[test]
fn partial_tail_requires_explicit_recovery() {
    let t = scratch!("history-journal");
    let source = t.write("a.pcap", include_bytes!("../../fixtures/reorder.pcap"));
    let dir = t.join("journal");
    analyze_file(&source, &dir, Config::default(), &Cancellation::default()).unwrap();
    let file = dir.join("journal.bin");
    let mut bytes = fs::read(&file).unwrap();
    bytes.pop();
    fs::write(file, bytes).unwrap();
    assert!(History::open(&source, &dir).is_err());
    assert!(recover_file(
        &source,
        &dir,
        &t.join("denied"),
        false,
        &Cancellation::default()
    )
    .is_err());
    recover_file(
        &source,
        &dir,
        &t.join("recovered"),
        true,
        &Cancellation::default(),
    )
    .unwrap();
}
#[test]
fn corruption_is_not_torn_tail_recovery() {
    let t = scratch!("history-journal");
    let source = t.write("a.pcap", include_bytes!("../../fixtures/reorder.pcap"));
    let dir = t.join("journal");
    analyze_file(&source, &dir, Config::default(), &Cancellation::default()).unwrap();
    let path = dir.join("journal.bin");
    let mut bytes = fs::read(&path).unwrap();
    let at = Reader::open(&path).unwrap().header.bytes as usize + 8;
    bytes[at] ^= 1;
    fs::write(path, bytes).unwrap();
    assert!(recover_file(
        &source,
        &dir,
        &t.join("bad"),
        true,
        &Cancellation::default()
    )
    .is_err());
}
#[test]
fn output_quota_does_not_create_a_complete_seal() {
    let t = scratch!("history-journal");
    let source = t.write("a.pcap", include_bytes!("../../fixtures/interleaved.pcap"));
    let dir = t.join("journal");
    let c = Config {
        max_disk_bytes: 4096,
        ..Config::default()
    };
    assert!(analyze_file(&source, &dir, c, &Cancellation::default()).is_err());
    assert!(History::open(&source, &dir).is_err());
}
#[test]
fn cancellation_before_start_has_no_false_completion() {
    let t = scratch!("history-journal");
    let source = t.write("a.pcap", include_bytes!("../../fixtures/reorder.pcap"));
    let cancel = Cancellation::default();
    cancel.cancel();
    let dir = t.join("journal");
    assert!(analyze_file(&source, &dir, Config::default(), &cancel).is_err());
    assert!(!dir.exists());
}
#[test]
fn duplicate_destination_is_no_clobber() {
    let t = scratch!("history-journal");
    let source = t.write("a.pcap", include_bytes!("../../fixtures/reorder.pcap"));
    let dir = t.join("journal");
    analyze_file(&source, &dir, Config::default(), &Cancellation::default()).unwrap();
    let before = fs::read(dir.join("journal.bin")).unwrap();
    assert!(analyze_file(&source, &dir, Config::default(), &Cancellation::default()).is_err());
    assert_eq!(before, fs::read(dir.join("journal.bin")).unwrap());
}
#[test]
fn earlier_history_engine_requires_rebuild_from_original_capture() {
    let t = scratch!("history-journal");
    let source = t.write("a.pcap", include_bytes!("../../fixtures/reorder.pcap"));
    let dir = t.join("journal");
    analyze_file(&source, &dir, Config::default(), &Cancellation::default()).unwrap();
    let path = dir.join("journal.bin");
    let current = fs::read(&path).unwrap();
    assert_eq!(&current[..8], b"PCHIST04");
    assert_eq!(current[..8], journal::MAGIC);
    for earlier in [b"PCHIST01", b"PCHIST02", b"PCHIST03"] {
        let mut bytes = current.clone();
        bytes[..8].copy_from_slice(earlier);
        fs::write(&path, bytes).unwrap();
        let error = Reader::open(&path).err().unwrap();
        assert_eq!(error.field, "history_engine");
        assert!(error
            .to_string()
            .contains("rebuild a new workspace from the immutable original capture"));
        assert!(History::open(&source, &dir).is_err());
    }
    let mut bytes = current;
    bytes[..8].copy_from_slice(b"NOTHIST1");
    fs::write(&path, bytes).unwrap();
    assert_eq!(Reader::open(&path).err().unwrap().field, "history_magic");
}
#[test]
fn the_replay_profile_is_persisted_and_replayed() {
    let t = scratch!("history-journal");
    let source = t.write("a.pcap", include_bytes!("../../fixtures/interleaved.pcap"));
    let dir = t.join("journal");
    let mut profile = ReplayProfile::from(Config {
        hot_tuples: 1,
        ..Config::default()
    });
    profile.walk.fragment_sets = 3;
    profile.capture.max_options = 17;
    analyze_file(&source, &dir, profile.clone(), &Cancellation::default()).unwrap();
    let header = Reader::open(&dir.join("journal.bin")).unwrap().header;
    assert_eq!(header.profile, profile);
    assert_eq!(
        ReplayProfile::decode(&profile.encode().unwrap()).unwrap(),
        profile
    );
    // Verification replays with the stored profile, not the defaults.
    verify_file(&source, &dir, &t.join("replay"), &Cancellation::default()).unwrap();
    let replayed = Reader::open(&t.join("replay").join("journal.bin"))
        .unwrap()
        .header;
    assert_eq!(replayed.profile, profile);
    // Byte budgets default to at most one gibibyte (AD-9).
    let defaults = ReplayProfile::default();
    assert!(defaults.config.max_source_bytes <= 1 << 30);
    assert!(defaults.config.max_disk_bytes <= 1 << 30);
    assert!(defaults.walk.fragment_bytes <= 1 << 30);
    assert!(defaults.capture.max_block_bytes <= 1 << 30);
    let mut bad = ReplayProfile::default();
    bad.walk.max_scope_hops = 17;
    assert_eq!(bad.encode().unwrap_err().field, "history_profile");
}
#[test]
fn failed_writer_stays_poisoned() {
    let t = scratch!("history-journal");
    let source = pcap_evidence_history::SourceIdentity {
        sha256: [1; 32],
        bytes: 10,
    };
    let q = workspace::quota(1024);
    let mut w = Writer::create(&t.join("j"), source, Config::default().into(), q).unwrap();
    assert!(w.append(journal::NOTICE, &vec![1; 1024]).is_err());
    assert!(w.append(journal::SEAL, &[]).is_err());
}

#[test]
fn recovery_requires_eof_after_seal_even_when_torn_tail_is_authorized() {
    for allow_torn in [false, true] {
        let temp = scratch!("history");
        let source = temp.write(
            "source.pcap",
            capture(&[tcp(false, 100, 0, 2, &[]), tcp(false, 101, 0, 0x18, b"abc")]),
        );
        let old = temp.join("old");
        analyze_file(&source, &old, Config::default(), &Cancellation::default()).unwrap();
        let journal_path = old.join("journal.bin");
        let mut bytes = fs::read(&journal_path).unwrap();
        bytes.extend_from_slice(&[0; 4]);
        fs::write(journal_path, bytes).unwrap();
        let new = temp.join("new");
        let error =
            recover_file(&source, &old, &new, allow_torn, &Cancellation::default()).unwrap_err();
        assert_eq!(error.field, "history_terminal");
        assert!(!new.exists());
    }
}

#[test]
fn recovery_requires_eof_after_abort_and_replays_a_clean_abort_prefix() {
    let temp = scratch!("history");
    let source = temp.write("source.pcap", capture(&[tcp(false, 100, 0, 2, &[])]));
    let sealed = temp.join("sealed");
    analyze_file(
        &source,
        &sealed,
        Config::default(),
        &Cancellation::default(),
    )
    .unwrap();
    let header = Reader::open(&sealed.join("journal.bin")).unwrap().header;
    let old = temp.join("old");
    fs::create_dir(&old).unwrap();
    let mut writer = Writer::create(
        &old.join("journal.bin"),
        header.source,
        header.profile,
        workspace::quota(65536),
    )
    .unwrap();
    writer
        .append(
            journal::ABORT,
            &[notice::error_code(ErrorCode::LimitExceeded)],
        )
        .unwrap();
    drop(writer);
    recover_file(
        &source,
        &old,
        &temp.join("clean"),
        false,
        &Cancellation::default(),
    )
    .unwrap();
    let path = old.join("journal.bin");
    let mut bytes = fs::read(&path).unwrap();
    bytes.push(0);
    fs::write(path, bytes).unwrap();
    let error = recover_file(
        &source,
        &old,
        &temp.join("bad"),
        true,
        &Cancellation::default(),
    )
    .unwrap_err();
    assert_eq!(error.field, "history_terminal");
}

/// Hashing binds bytes, not meaning: a re-hashed journal whose terminal or
/// notice body does not decode is refused by every reader, not skipped.
#[test]
fn rehashed_malformed_record_bodies_are_refused() {
    let temp = scratch!("history");
    let source = temp.write(
        "source.pcap",
        capture(&[tcp(false, 100, 0, 2, &[]), tcp(false, 101, 0, 0x18, b"abc")]),
    );
    let sealed = temp.join("sealed");
    analyze_file(
        &source,
        &sealed,
        Config::default(),
        &Cancellation::default(),
    )
    .unwrap();
    let header = Reader::open(&sealed.join("journal.bin")).unwrap().header;
    // An empty abort, an abort with error code 0, a notice of unknown code 200
    // and a seal shorter than its layout.
    let cases: [(u8, &[u8]); 4] = [
        (journal::ABORT, &[]),
        (journal::ABORT, &[0]),
        (journal::NOTICE, &[200, 0, 0, 0, 0]),
        (journal::SEAL, &[0; 8]),
    ];
    for (n, (kind, body)) in cases.into_iter().enumerate() {
        let old = temp.join(format!("old-{n}"));
        fs::create_dir(&old).unwrap();
        for name in ["packets.idx", "ranges.idx"] {
            fs::copy(sealed.join(name), old.join(name)).unwrap();
        }
        let mut writer = Writer::create(
            &old.join("journal.bin"),
            header.source.clone(),
            header.profile.clone(),
            workspace::quota(65536),
        )
        .unwrap();
        writer.append(kind, body).unwrap();
        drop(writer);
        let mut reader = Reader::open(&old.join("journal.bin")).unwrap();
        let error = reader.next_record().unwrap_err();
        assert_eq!(error.code, ErrorCode::Invariant, "case {n}");
        assert!(History::open(&source, &old).is_err(), "case {n}");
        for allow_torn in [false, true] {
            let new = temp.join(format!("new-{n}-{allow_torn}"));
            recover_file(&source, &old, &new, allow_torn, &Cancellation::default()).unwrap_err();
            assert!(!new.exists(), "case {n}");
        }
    }
}

/// A fragment set's notice names every frame of the set, so the profile
/// cannot admit more fragments per set than a notice can name.
#[test]
fn fragments_per_set_is_bounded_by_the_notice_frame_cap() {
    let mut profile = ReplayProfile::default();
    profile.walk.fragments_per_set = notice::MAX_NOTICE_FRAMES;
    profile.validate().unwrap();
    profile.walk.fragments_per_set += 1;
    assert_eq!(profile.validate().unwrap_err().field, "history_profile");
}
