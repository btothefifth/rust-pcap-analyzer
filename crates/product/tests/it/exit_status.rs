//! The shared exit contract: 2 usage, 3 unreadable input, 4 rejected input.
use pcap_evidence_testkit::{cli, scratch};
use std::ffi::OsStr;
use std::fs;

#[test]
fn product_errors_exit_with_the_shared_status_and_error_line() {
    let root = scratch!("product-exit");
    let bad = root.join("not-a-capture.bin");
    fs::write(&bad, b"not a capture").unwrap();
    let missing = root.join("missing.pcap");
    let product = |args: &[&OsStr]| cli::run(env!("CARGO_BIN_EXE_pcap-product"), args);
    product(&[
        "analyze".as_ref(),
        bad.as_os_str(),
        "--no-such-option".as_ref(),
    ])
    .expect_error(2, "usage");
    product(&["analyze".as_ref(), missing.as_os_str()]).expect_error(3, "io");
    product(&["analyze".as_ref(), bad.as_os_str()]).expect_error(4, "bad_magic");
}

#[test]
fn depth_errors_exit_with_the_shared_status_and_error_line() {
    let root = scratch!("depth-exit");
    let bad = root.join("not-a-capture.bin");
    fs::write(&bad, b"not a capture").unwrap();
    let missing = root.join("missing.pcap");
    let depth = |args: &[&OsStr]| cli::run(env!("CARGO_BIN_EXE_pcap-depth"), args);
    let workspace = root.join("workspace");
    depth(&[
        "analyze".as_ref(),
        bad.as_os_str(),
        "--no-such-option".as_ref(),
    ])
    .expect_error(2, "usage");
    depth(&[
        "analyze".as_ref(),
        missing.as_os_str(),
        "--workspace".as_ref(),
        workspace.as_os_str(),
    ])
    .expect_error(3, "io");
    depth(&[
        "analyze".as_ref(),
        bad.as_os_str(),
        "--workspace".as_ref(),
        workspace.as_os_str(),
    ])
    .expect_error(4, "bad_magic");
    depth(&["bgp".as_ref(), "no-such-command".as_ref()]).expect_error(2, "usage");
}
