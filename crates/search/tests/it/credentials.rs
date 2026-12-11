use pcap_evidence_testkit::scratch::Scratch;
use std::{fs, path::Path, process::Command};

#[test]
fn ambient_service_credentials_never_enter_native_results_or_storage() {
    let root = Scratch::new("search-env");
    let source = root.join("sources");
    fs::create_dir(&source).unwrap();
    fs::write(
        source.join("1.pcap"),
        include_bytes!("../../../../fixtures/semantics/modbus_fc23_split.pcap"),
    )
    .unwrap();
    let declaration = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../index/tests/fixtures/schema_samples/capture-chain.json");
    let marker = "unused-test-value-search-catalog";
    for action in ["ingest", "query", "manifest"] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_pcap-search"));
        command
            .env("AWS_SECRET_ACCESS_KEY", marker)
            .env("OPENSEARCH_PASSWORD", marker)
            .arg(action)
            .arg(&declaration)
            .arg(root.join("chain"))
            .arg(root.join("catalog"));
        if action == "ingest" {
            command.arg(&source);
        }
        let out = command.output().unwrap();
        assert!(
            out.status.success(),
            "{:?}",
            String::from_utf8_lossy(&out.stderr)
        );
        for bytes in [out.stdout, out.stderr] {
            assert!(!bytes.windows(marker.len()).any(|b| b == marker.as_bytes()));
        }
    }
    let mut paths = vec![root.to_path_buf()];
    while let Some(dir) = paths.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() {
                paths.push(p)
            } else {
                assert!(!fs::read(p)
                    .unwrap()
                    .windows(marker.len())
                    .any(|b| b == marker.as_bytes()));
            }
        }
    }
}
