//! The command line: the shared exit contract (2 usage, 3 unreadable input, 4 rejected input),
//! and a run that looks for no protocol.
use pcap_evidence_testkit::json::{self, Value};
use pcap_evidence_testkit::{cli, scratch};
use std::{fs, path::Path};

#[test]
fn errors_exit_with_the_shared_status_and_error_line() {
    let root = scratch!("stream-exit");
    let bad = root.join("not-a-capture.bin");
    fs::write(&bad, b"not a capture").unwrap();
    let missing = root.join("missing.pcap");
    let stream = |args: &[&std::ffi::OsStr]| cli::run(env!("CARGO_BIN_EXE_pcap-stream"), args);
    stream(&[
        "analyze".as_ref(),
        bad.as_os_str(),
        "--no-such-option".as_ref(),
    ])
    .expect_error(2, "usage");
    stream(&["analyze".as_ref(), missing.as_os_str()]).expect_error(3, "io");
    stream(&["analyze".as_ref(), bad.as_os_str()]).expect_error(4, "bad_magic");
}

/// It rebuilds the same streams with the same boundaries, and says nothing about messages.
#[test]
fn a_run_without_protocols_has_the_same_streams() {
    let capture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/semantics/modbus_transaction_search.pcap");
    let events = |options: &[&str]| {
        let mut args = vec!["analyze".as_ref(), capture.as_os_str()];
        args.extend(options.iter().map(std::ffi::OsStr::new));
        let run = cli::run(env!("CARGO_BIN_EXE_pcap-stream"), args);
        json::lines(run.expect_success().stdout_text())
    };
    let streams = |events: &[Value]| -> Vec<(String, Value, Value)> {
        let protocols = ["protocol.", "transaction.", "capture."];
        events
            .iter()
            .map(|event| event.at("event"))
            .map(|event| (event.str_at("kind").to_owned(), event))
            .filter(|(kind, _)| !protocols.iter().any(|start| kind.starts_with(start)))
            .map(|(kind, event)| (kind, event.at("data").clone(), event.at("evidence").clone()))
            .collect()
    };
    let (with, without) = (events(&[]), events(&["--no-protocols"]));
    let messages = |events: &[Value]| json::count_members(events, "kind", "protocol.message");
    assert!(messages(&with) > 0);
    assert_eq!(messages(&without), 0);
    assert_eq!(streams(&with), streams(&without));
}
