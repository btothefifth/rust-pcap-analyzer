use pcap_evidence_testkit::cli::{self, Run};
use pcap_evidence_testkit::scratch;
use std::{ffi::OsStr, fs};

fn invoke(generation: &str) -> Run {
    let root = scratch!("history-app-cli");
    let history = root.join("history");
    fs::create_dir(&history).expect("create empty history workspace");
    cli::run(
        env!("CARGO_BIN_EXE_pcap-evidence-history-app"),
        [
            root.join("missing.pcap").as_os_str(),
            history.as_os_str(),
            OsStr::new(generation),
            OsStr::new("0"),
            OsStr::new("dns"),
            root.join("out.ndjson").as_os_str(),
        ],
    )
}

fn assert_rejected_generation(run: Run) {
    let stderr = run.stderr_text();
    assert_eq!(run.code, Some(4), "stderr: {stderr}");
    assert_eq!(
        stderr.trim(),
        "history application analysis: generation must be 64 hexadecimal characters"
    );
}

fn assert_valid_generation_reaches_history_open(run: Run) {
    let stderr = run.stderr_text();
    assert_eq!(run.code, Some(4), "stderr: {stderr}");
    assert!(
        stderr.contains("history application analysis: io at byte 0 (io):"),
        "stderr: {stderr}"
    );
    assert!(!stderr.contains("generation must be 64 hexadecimal characters"));
    assert!(!stderr.contains("panicked at"), "stderr: {stderr}");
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
