//! OS arguments reach the depth CLI's controlled error boundary.
use pcap_evidence_testkit::{cli, json};

#[test]
fn depth_help_remains_successful() {
    let output = cli::run(env!("CARGO_BIN_EXE_pcap-depth"), ["--help"]);
    output.expect_success();
    assert!(output.stdout_text().contains("pcap-depth"));
}

#[cfg(unix)]
#[test]
fn non_utf8_argument_is_a_typed_usage_error() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    let output = cli::run(
        env!("CARGO_BIN_EXE_pcap-depth"),
        [
            OsString::from("decode"),
            OsString::from("stp"),
            OsString::from_vec(vec![0xff]),
        ],
    );
    output.expect_error(2, "usage");
    let error = output.stderr_text();
    assert_eq!(json::document(error).str_at("error.field"), "arguments");
    assert!(error.contains("UTF-8"));
    assert!(!error.contains("panicked"));
}
