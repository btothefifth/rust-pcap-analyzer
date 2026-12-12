//! The `pcap-index` command line: options reach the build and the inspection.
use crate::support::*;
use pcap_evidence_testkit::capture::PcapNg;
use pcap_evidence_testkit::json;
use pcap_evidence_testkit::scratch;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn pcap_index(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pcap-index"))
        .args(args)
        .output()
        .unwrap()
}

fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

#[test]
fn the_stream_span_is_an_option_with_its_default_in_the_help() {
    let help = pcap_index(&["--help"]);
    let help = String::from_utf8(help.stdout).unwrap();
    assert!(help.contains("--stream-span N"), "{help}");
    assert!(help.contains("(default 4194304"), "{help}");

    let root = scratch!("cli-stream-span");
    let source = root.join("capture.pcap");
    fs::write(&source, pcap(&connection((A, 40_000), (B, 80), 7, 2))).unwrap();
    let index = root.join("index");
    let built = pcap_index(&[
        "build",
        text(&source),
        text(&index),
        "--object-key",
        "k",
        "--object-version",
        "v",
        "--stream-span",
        "4096",
        "--probe-bytes",
        "8",
    ]);
    assert_eq!(built.status.code(), Some(0), "{built:?}");
    let receipt = json::document(&built.stdout);
    assert_eq!(receipt.dec_at("profile.max_stream_span"), 4_096);

    assert_eq!(receipt.dec_at("profile.max_probe_bytes"), 8);
    for n in ["0", "293"] {
        let refused = pcap_index(&[
            "build",
            text(&source),
            text(&root.join("bad-probe")),
            "--object-key",
            "k",
            "--object-version",
            "v",
            "--probe-bytes",
            n,
        ]);
        assert_eq!(refused.status.code(), Some(2), "{refused:?}");
        assert!(!root.join("bad-probe").exists());
    }

    // A span the reader cannot hold is a usage error, before any work.
    let refused = pcap_index(&[
        "build",
        text(&source),
        text(&root.join("other")),
        "--object-key",
        "k",
        "--object-version",
        "v",
        "--stream-span",
        "1073741824",
    ]);
    assert_eq!(refused.status.code(), Some(2), "{refused:?}");
    assert!(!root.join("other/runs").exists());
}

#[test]
fn inspect_holds_at_most_the_metadata_records_it_is_given() {
    let root = scratch!("cli-inspect-metadata");
    let source = root.join("capture.pcapng");
    let frame = udp((A, 1), (B, 2), b"x");
    fs::write(
        &source,
        PcapNg::new().interface(1, 0).packet(0, 1, &frame).bytes(),
    )
    .unwrap();
    let index = root.join("index");
    let built = pcap_index(&[
        "build",
        text(&source),
        text(&index),
        "--object-key",
        "k",
        "--object-version",
        "v",
    ]);
    assert_eq!(built.status.code(), Some(0), "{built:?}");
    let (run,) = {
        let mut runs = fs::read_dir(index.join("runs")).unwrap();
        (runs.next().unwrap().unwrap().path(),)
    };
    // A section header and an interface description.
    let inspected = pcap_index(&["inspect", text(&run), "--metadata-records", "2"]);
    assert_eq!(inspected.status.code(), Some(0), "{inspected:?}");
    let refused = pcap_index(&["inspect", text(&run), "--metadata-records", "1"]);
    assert_ne!(refused.status.code(), Some(0), "{refused:?}");
    let error = String::from_utf8(refused.stderr).unwrap();
    assert!(error.contains("range_index_metadata_records"), "{error}");
}

#[test]
fn inspect_prints_at_most_the_packet_entries_it_is_given() {
    let help = String::from_utf8(pcap_index(&["--help"]).stdout).unwrap();
    assert!(help.contains("--packet-entries N"), "{help}");
    let root = scratch!("cli-inspect-entries");
    let source = root.join("capture.pcap");
    fs::write(&source, pcap(&connection((A, 40_000), (B, 80), 7, 2))).unwrap();
    let index = root.join("index");
    let built = pcap_index(&[
        "build",
        text(&source),
        text(&index),
        "--object-key",
        "k",
        "--object-version",
        "v",
    ]);
    assert_eq!(built.status.code(), Some(0), "{built:?}");
    let run = fs::read_dir(index.join("runs"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let inspected = pcap_index(&[
        "inspect",
        text(&run),
        "--frames",
        "1..3",
        "--packet-entries",
        "3",
    ]);
    assert_eq!(inspected.status.code(), Some(0), "{inspected:?}");
    assert_eq!(
        json::document(&inspected.stdout).array_at("packets").len(),
        3
    );
    let refused = pcap_index(&[
        "inspect",
        text(&run),
        "--frames",
        "1..3",
        "--packet-entries",
        "2",
    ]);
    assert_eq!(refused.status.code(), Some(4), "{refused:?}");
    assert!(refused.stdout.is_empty());
    let error = String::from_utf8(refused.stderr).unwrap();
    assert!(error.contains("range_index_packet_entries"), "{error}");
}

#[test]
fn tracker_option_rejects_unrecoverable_ledger_cuts_and_unknown_values() {
    let root = scratch!("cli-tracker");
    let source = root.join("one.pcap");
    fs::write(&source, pcap(&connection((A, 40000), (B, 80), 7, 1))).unwrap();
    let index = root.join("index");
    let build = |mode, full| {
        pcap_index(&[
            "build",
            text(&source),
            text(&index),
            "--object-key",
            "k",
            "--object-version",
            "v",
            "--tcp-policy",
            mode,
            "--ledger-full",
            full,
        ])
    };
    assert_eq!(build("tracker", "cut").status.code(), Some(2));
    assert_eq!(build("typo", "fail").status.code(), Some(2));
    let outcome = build("tracker", "fail");
    assert!(outcome.status.success(), "{outcome:?}");
    let receipt = String::from_utf8(outcome.stdout).unwrap();
    assert!(receipt.contains("tcp_tracker_fixed_span"));
    assert!(!receipt.contains("tcp_clock_reversal_not_reconciled"));
}
