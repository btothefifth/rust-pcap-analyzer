use pcap_evidence_history::{analyze_file, recover_file, verify_file, Cancellation, Config};
use pcap_evidence_history::{
    journal::{self, Reader, Writer},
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
        checkpoint_records: 2,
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
fn failed_writer_stays_poisoned() {
    let t = scratch!("history-journal");
    let source = pcap_evidence_history::SourceIdentity {
        sha256: [1; 32],
        bytes: 10,
    };
    let q = workspace::quota(1024);
    let mut w = Writer::create(&t.join("j"), source, Config::default(), q).unwrap();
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
        header.config,
        workspace::quota(65536),
    )
    .unwrap();
    writer.append(journal::ABORT, &[]).unwrap();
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
