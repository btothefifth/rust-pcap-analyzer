use crate::common;
use common::*;
use pcap_evidence_testkit::{cli, json, scratch};
fn run(args: &[&str]) -> cli::Run {
    cli::run(env!("CARGO_BIN_EXE_pcap-evidence"), args)
}
#[test]
fn help_and_invalid_flags_have_distinct_exit_status() {
    let out = run(&["--help"]);
    assert!(out.success());
    assert!(out.stdout_text().contains("USAGE"));
    let out = run(&["missing-command", "missing.pcap"]);
    assert_eq!(out.code, Some(2));
}
#[test]
fn real_cli_inspects_and_does_not_modify_source() {
    let root = scratch!("snapshot");
    let capture = root.join("capture.pcap");
    let data = fixture("ethernet_udp_le_ns.pcap");
    std::fs::write(&capture, &data).unwrap();
    let out = run(&["inspect", capture.to_str().unwrap()]);
    out.expect_success();
    let report = json::document(&out.stdout);
    assert_eq!(
        report.str_at("records[1].body.metadata.timestamp.unix_ns_exact"),
        "1700000000123456789"
    );
    assert_eq!(std::fs::read(&capture).unwrap(), data);
    assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1);
}
#[test]
fn cli_pipeline_labels_and_no_clobber_output() {
    let root = scratch!("snapshot");
    let capture = root.join("capture.pcap");
    let output = root.join("analysis.json");
    let labels = root.join("labels.tsv");
    std::fs::write(&capture, fixture("dnp3_tcp.pcap")).unwrap();
    std::fs::write(&labels, fixture("attempts.tsv")).unwrap();
    let args = [
        "analyze",
        capture.to_str().unwrap(),
        "--labels",
        labels.to_str().unwrap(),
        "-o",
        output.to_str().unwrap(),
    ];
    run(&args).expect_success();
    let before = std::fs::read(&output).unwrap();
    assert_eq!(
        json::document(&before).str_at("attempt_label_matches[0].status"),
        "candidate_evidence_found"
    );
    assert_eq!(run(&args).code, Some(3));
    assert_eq!(std::fs::read(&output).unwrap(), before);
}
#[test]
fn cli_index_verify_and_packet_lookup() {
    let root = scratch!("snapshot");
    let capture = root.join("capture.pcap");
    let index = root.join("capture.pcidx");
    std::fs::write(&capture, fixture("ethernet_udp_le_us.pcap")).unwrap();
    assert!(run(&[
        "index",
        capture.to_str().unwrap(),
        "-o",
        index.to_str().unwrap()
    ])
    .success());
    assert!(run(&[
        "verify-index",
        capture.to_str().unwrap(),
        "--index",
        index.to_str().unwrap()
    ])
    .success());
    let packet = run(&[
        "packet",
        capture.to_str().unwrap(),
        "--index",
        index.to_str().unwrap(),
        "--frame",
        "1",
    ]);
    assert!(packet.success());
    assert_eq!(json::document(&packet.stdout).u64_at("length"), 50);
}
#[test]
fn require_clean_returns_diagnostic_status_without_hiding_report() {
    let root = scratch!("snapshot");
    let capture = root.join("capture.pcap");
    std::fs::write(&capture, fixture("conflicting_tcp.pcap")).unwrap();
    let out = run(&["analyze", capture.to_str().unwrap(), "--require-clean"]);
    assert_eq!(out.code, Some(4));
    assert_eq!(
        json::document(&out.stdout).str_at("flows[0].streams[0].gaps[0].reason"),
        "conflicting_capture_bytes"
    );
}
