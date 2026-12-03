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

/// The `error` text of the one JSON document a failed `pcap-history` writes to standard error.
fn reported_error(run: &Run) -> String {
    let stderr = run.stderr_text();
    assert_eq!(run.code, Some(2), "stderr: {stderr}");
    assert!(!stderr.contains("panicked at"), "stderr: {stderr}");
    let report = json::document(stderr);
    assert_eq!(report.at("complete"), &false, "stderr: {stderr}");
    report.str_at("error").to_owned()
}

fn assert_rejected_generation(run: Run) {
    let error = reported_error(&run);
    assert_eq!(error, "generation must be 64 hexadecimal characters");
    assert!(
        !run.stderr_text().contains("io at byte 0 (io):"),
        "stderr: {}",
        run.stderr_text()
    );
}

fn assert_valid_generation_reaches_history_open(run: Run) {
    let error = reported_error(&run);
    assert!(error.starts_with("io at byte 0 (io):"), "error: {error}");
    assert!(
        !run.stderr_text()
            .contains("generation must be 64 hexadecimal characters"),
        "stderr: {}",
        run.stderr_text()
    );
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
