//! The shared exit contract: 2 usage, 3 unreadable input, 4 rejected input.
use pcap_evidence_testkit::{cli, scratch};
use std::ffi::OsStr;
use std::fs;

#[test]
fn history_errors_exit_with_the_shared_status_and_error_line() {
    let root = scratch!("history-exit");
    let bad = root.join("not-a-capture.bin");
    fs::write(&bad, b"not a capture").unwrap();
    let missing = root.join("missing.pcap");
    let history = |args: &[&OsStr]| cli::run(env!("CARGO_BIN_EXE_pcap-history"), args);
    let workspace = |name: &str| root.join(name);
    let (a, b, c) = (workspace("a"), workspace("b"), workspace("c"));
    history(&[
        "build".as_ref(),
        bad.as_os_str(),
        a.as_os_str(),
        "--no-such-option".as_ref(),
    ])
    .expect_error(2, "usage");
    history(&["no-such-command".as_ref()]).expect_error(2, "usage");
    history(&["build".as_ref(), missing.as_os_str(), b.as_os_str()]).expect_error(3, "io");
    history(&["build".as_ref(), bad.as_os_str(), c.as_os_str()]).expect_error(4, "bad_magic");
}

#[test]
fn history_application_errors_exit_with_the_shared_status_and_error_line() {
    let root = scratch!("history-app-exit");
    let empty = root.join("history");
    fs::create_dir(&empty).unwrap();
    let missing = root.join("missing.pcap");
    let output = root.join("out.ndjson");
    let generation = "00".repeat(32);
    let app = |generation: &str, direction: &str| {
        cli::run(
            env!("CARGO_BIN_EXE_pcap-evidence-history-app"),
            [
                missing.as_os_str(),
                empty.as_os_str(),
                OsStr::new(generation),
                OsStr::new(direction),
                OsStr::new("dns"),
                output.as_os_str(),
            ],
        )
    };
    cli::run(
        env!("CARGO_BIN_EXE_pcap-evidence-history-app"),
        ["--no-such-option"],
    )
    .expect_error(2, "usage");
    app("not-hex", "0").expect_error(2, "usage");
    app(&generation, "not-a-direction").expect_error(2, "usage");
    app(&generation, "0").expect_error(3, "io");
}
