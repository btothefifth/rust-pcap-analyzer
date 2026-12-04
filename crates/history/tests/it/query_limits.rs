//! Range queries charge their scan and work budgets for every interval they pass over.
use pcap_evidence_history::{analyze_file, query::History, Cancellation, Config, ErrorCode};
use pcap_evidence_testkit::scratch;
use pcap_evidence_testkit::tiny_capture::{capture, tcp};

#[test]
fn skipped_intervals_charge_scan_and_work_budgets() {
    let temp = scratch!("history");
    let source = temp.write(
        "source.pcap",
        capture(&[
            tcp(false, 100, 0, 2, &[]),
            tcp(false, 101, 0, 0x18, b"x"),
            tcp(false, 101, 0, 0x18, b"x"),
            tcp(false, 101, 0, 0x18, b"x"),
        ]),
    );
    let workspace = temp.join("history");
    analyze_file(
        &source,
        &workspace,
        Config::default(),
        &Cancellation::default(),
    )
    .unwrap();
    let mut history = History::open(&source, &workspace).unwrap();
    let generation = history.generations(None, 10).unwrap()[0];
    history.config.max_query_intervals = 2;
    let error = history.range(generation, 0, 1, 2).unwrap_err();
    assert_eq!(error.code, ErrorCode::LimitExceeded);
    assert_eq!(error.field, "query_scan");
    history.config.max_query_intervals = 3;
    history.config.max_query_work = (2 * pcap_evidence_history::index::WIDTH) as u64;
    let error = history.range(generation, 0, 1, 2).unwrap_err();
    assert_eq!(error.field, "query_work");
    history.config.max_query_work = (3 * pcap_evidence_history::index::WIDTH) as u64;
    let result = history.range(generation, 0, 1, 2).unwrap().json().encode();
    assert!(result.contains("gap"));
    assert!(!result.contains("\"packet\""));
}
