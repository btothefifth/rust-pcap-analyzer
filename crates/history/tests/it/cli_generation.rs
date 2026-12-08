use pcap_evidence_testkit::cli::{self, Run};
use pcap_evidence_testkit::{json, scratch};
use std::{ffi::OsStr, fs};

fn invoke(generation: &str) -> Run {
    let root = scratch!("history-cli");
    let history = root.join("history");
    fs::create_dir(&history).expect("create empty history workspace");
    cli::run(
        env!("CARGO_BIN_EXE_pcap-history"),
        [
            OsStr::new("range"),
            root.join("missing.pcap").as_os_str(),
            history.as_os_str(),
            OsStr::new(generation),
            OsStr::new("0"),
            OsStr::new("0"),
            OsStr::new("1"),
        ],
    )
}

/// The error detail a failed `pcap-history` reports, once its exit status
/// and error code are checked.
fn reported_error(run: &Run, exit: i32, code: &str) -> String {
    assert!(
        !run.stderr_text().contains("panicked at"),
        "{}",
        run.stderr_text()
    );
    run.expect_error(exit, code);
    json::document(run.stderr_text())
        .str_at("error.detail")
        .to_owned()
}

fn assert_rejected_generation(run: Run) {
    let error = reported_error(&run, 2, "usage");
    assert_eq!(
        error,
        "invalid generation: generation must be 64 hexadecimal characters"
    );
}

fn assert_valid_generation_reaches_history_open(run: Run) {
    reported_error(&run, 3, "io");
}

#[test]
fn generation_rejects_non_ascii_64_byte_input_without_unwinding() {
    let generation = format!("aé{}", "a".repeat(61));
    assert_eq!(generation.len(), 64);
    assert_eq!(generation.chars().count(), 63);
    assert_rejected_generation(invoke(&generation));
}

#[test]
fn generation_rejects_wrong_length_without_unwinding() {
    assert_rejected_generation(invoke(&"a".repeat(63)));
}

#[test]
fn generation_rejects_non_hex_ascii_without_unwinding() {
    assert_rejected_generation(invoke(&"g".repeat(64)));
}

#[test]
fn generation_rejects_ascii_signs_without_unwinding() {
    assert_rejected_generation(invoke(&"+a".repeat(32)));
}

#[test]
fn generation_accepts_lowercase_hex_and_reaches_history_open() {
    assert_valid_generation_reaches_history_open(invoke(&"a".repeat(64)));
}

#[test]
fn generation_accepts_uppercase_hex_and_reaches_history_open() {
    assert_valid_generation_reaches_history_open(invoke(&"A".repeat(64)));
}
