//! The claims of the stream, product and depth outputs are fixed: across every
//! golden case, each claim key renders only as `false`.
use std::path::Path;

const KEYS: [&str; 5] = [
    "device_effect_established",
    "endpoint_state_established",
    "causality_established",
    "endpoint_state_claimed",
    "new_physical_connection_claimed",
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
    for engine in ["stream", "product", "depth"] {
        walk(&golden.join(engine), &mut files);
    }
    assert!(!files.is_empty());
    let mut seen = [0usize; KEYS.len()];
    for file in &files {
        // Goldens hold stdout as a JSON string, so inner quotes are escaped.
        let text = std::fs::read_to_string(file).unwrap().replace("\\\"", "\"");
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
