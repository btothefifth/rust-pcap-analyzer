//! AD-9: no size budget defaults above 1 GiB; a larger or smaller one is an
//! explicit flag and is echoed in the run's configuration.
use pcap_evidence_testkit::{cli, json, scratch};
use std::{fs, path::PathBuf};

const GIB: &str = "1073741824";

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../snapshot/tests/fixtures/dnp3_tcp.pcap")
}

fn echoed_source_budget(events: &str) -> String {
    let first = json::lines(events)
        .into_iter()
        .next()
        .expect("capture.start");
    first
        .str_at("event.data.config.max_source_bytes")
        .to_owned()
}

#[test]
fn product_source_budget_defaults_to_one_gib_and_the_flag_sets_it() {
    let input = fixture();
    let input = input.to_str().expect("fixture path is UTF-8");
    let product = env!("CARGO_BIN_EXE_pcap-product");

    let run = cli::run(product, ["analyze", input]);
    run.expect_success();
    assert_eq!(echoed_source_budget(run.stdout_text()), GIB);

    let run = cli::run(
        product,
        ["analyze", input, "--max-source-bytes", "2147483648"],
    );
    run.expect_success();
    assert_eq!(echoed_source_budget(run.stdout_text()), "2147483648");

    let run = cli::run(product, ["analyze", input, "--max-source-bytes", "64"]);
    assert!(!run.success(), "a capture over its source budget must fail");
    assert!(!run.stderr_text().contains("panicked"));
}

#[test]
fn depth_source_budget_defaults_to_one_gib_and_the_flag_sets_it() {
    let input = fixture();
    let input = input.to_str().expect("fixture path is UTF-8");
    let scratch = scratch!("depth-source-budget");
    for (flag, expected) in [
        (None, Some(GIB)),
        (Some("2147483648"), Some("2147483648")),
        (Some("64"), None),
    ] {
        let workspace = scratch.join(format!("workspace-{}", flag.unwrap_or("default")));
        let workspace = workspace.to_str().expect("workspace path is UTF-8");
        let mut arguments = vec!["analyze", input, "--workspace", workspace];
        if let Some(value) = flag {
            arguments.extend(["--max-source-bytes", value]);
        }
        let run = cli::run(env!("CARGO_BIN_EXE_pcap-depth"), arguments);
        match expected {
            Some(budget) => {
                run.expect_success();
                let events = fs::read_to_string(PathBuf::from(workspace).join("events.ndjson"))
                    .expect("events output");
                assert_eq!(echoed_source_budget(&events), budget);
            }
            None => {
                assert!(!run.success(), "a capture over its source budget must fail");
                assert!(!run.stderr_text().contains("panicked"));
            }
        }
    }
}
