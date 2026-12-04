//! The claims of the snapshot, stream, product, depth and history outputs are
//! fixed: across every golden case, each claim key renders only as `false`, and
//! each key renders somewhere. The keys are those of the claims tables
//! (`pcap_evidence_core::claims`): the protocol renderings, the snapshot's DNP3
//! confirmation candidate, the history pipeline summary, the depth sink,
//! `flow.start`, `capture.complete`, product framing and history-app's
//! `analysis.complete`.
use std::path::Path;

const KEYS: [&str; 15] = [
    "complete_protocol_history",
    "endpoint_behavior_established",
    "payload_semantics_complete",
    "device_process_state_verified",
    "endpoint_execution_verified",
    "complete_endpoint_history_claimed",
    "device_effect_established",
    "normative_conformance_certified",
    "acceptance_established",
    "complete_application_history",
    "endpoint_truth_established",
    "endpoint_state_established",
    "causality_established",
    "endpoint_state_claimed",
    "new_physical_connection_claimed",
];
/// Claim keys no golden case reaches; each renders only as `false` wherever it
/// appears. `dnp3::depth::tests` renders the control relay output block's; the
/// Modbus register field and connected CIP message claims have no rendering test.
const UNREACHED_KEYS: [&str; 3] = [
    "physical_operation_verified",
    "physical_effect_verified",
    "connection_context_verified",
];

fn walk(dir: &Path, found: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            walk(&path, found);
        } else if path.extension().is_some_and(|e| e == "json") {
            found.push(path);
        }
    }
}

#[test]
fn every_rendered_claim_in_the_goldens_is_false() {
    let golden = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../golden");
    let mut files = Vec::new();
    for engine in [
        "snapshot",
        "stream",
        "product",
        "depth",
        "history",
        "history-app",
    ] {
        walk(&golden.join(engine), &mut files);
    }
    assert!(!files.is_empty());
    let mut seen = [0usize; KEYS.len()];
    for file in &files {
        // Goldens hold stdout as a JSON string, so inner quotes are escaped.
        let text = std::fs::read_to_string(file).unwrap().replace("\\\"", "\"");
        for key in UNREACHED_KEYS {
            let needle = format!("\"{key}\":");
            for (at, _) in text.match_indices(&needle) {
                assert!(
                    text[at + needle.len()..].starts_with("false"),
                    "{}: {key} is not false",
                    file.display()
                );
            }
        }
        for (index, key) in KEYS.iter().enumerate() {
            let needle = format!("\"{key}\":");
            for (at, _) in text.match_indices(&needle) {
                let value = &text[at + needle.len()..];
                assert!(
                    value.starts_with("false"),
                    "{}: {key} is not false",
                    file.display()
                );
                seen[index] += 1;
            }
        }
    }
    // Each key is rendered somewhere, so the scan is not vacuous.
    for (key, count) in KEYS.iter().zip(seen) {
        assert!(count > 0, "{key} appears in no golden case");
    }
}
