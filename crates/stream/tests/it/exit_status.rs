//! The shared exit contract: 2 usage, 3 unreadable input, 4 rejected input.
use pcap_evidence_testkit::{cli, scratch};
use std::fs;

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
