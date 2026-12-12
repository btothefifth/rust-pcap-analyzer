//! An operator map adds a separate bounded snapshot. Wire observations retain
//! their original byte representation and their existing resource limits.
use pcap_evidence_core::capture::{CaptureIter, ParseMode};
use pcap_evidence_testkit::{capture::PcapNg, cli, json, scratch};
use std::{fs, path::Path};

const CAPTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../fixtures/semantics/modbus_fc23_split.pcap"
);
const MAP: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../bundle/tests/fixtures/fc23-map.json"
);

fn product(extra: &[&str]) -> cli::Run {
    product_capture(CAPTURE, extra)
}

fn product_capture(capture: &str, extra: &[&str]) -> cli::Run {
    let mut args = vec!["analyze", capture];
    for (flag, limit) in [
        ("--max-source-bytes", "65536"),
        ("--max-packets", "32"),
        ("--max-output-bytes", "1048576"),
    ] {
        if !extra.contains(&flag) {
            args.extend([flag, limit]);
        }
    }
    args.extend_from_slice(extra);
    cli::run(env!("CARGO_BIN_EXE_pcap-product"), args)
}

#[test]
fn an_untimed_response_packet_leaves_the_fc23_read_unaddressed() {
    let root = scratch!("mapped-untimed");
    let source = root.join("untimed.pcapng");
    let sidecar = root.join("interpretations.json");
    let bytes = fs::read(CAPTURE).unwrap();
    let mut ng = PcapNg::new().interface(1, 0);
    for record in CaptureIter::new(&bytes, Default::default(), ParseMode::Strict).unwrap() {
        if let Some((packet, data)) = record.unwrap().packet() {
            // The first half of the response is a Simple Packet Block, so the
            // flow lacks exact timing even with an all-time model.
            ng = if packet.frame == 6 {
                ng.simple_packet(packet.original_len, data)
            } else {
                ng.packet(0, packet.frame, data)
            };
        }
    }
    fs::write(&source, ng.bytes()).unwrap();
    let run = product_capture(
        source.to_str().unwrap(),
        &[
            "--register-map",
            MAP,
            "--interpretations",
            sidecar.to_str().unwrap(),
        ],
    );
    run.expect_success();
    assert!(run.stdout_text().contains("packet_time_unavailable"));
    let doc = json::document(fs::read(sidecar).unwrap());
    let reads: Vec<_> = doc
        .array_at("bundles")
        .iter()
        .flat_map(|bundle| bundle.array_at("interpretations"))
        .filter(|row| row.str_at("role") == "response")
        .collect();
    assert!(!reads.is_empty());
    for row in reads {
        assert_eq!(row.str_at("status"), "unavailable");
        assert_eq!(row.str_at("reason"), "address_not_established");
        assert!(row.at("address").is_null());
        assert!(row.at("value").is_null());
    }
}

fn depth(workspace: &Path, limit: &str, extra: &[&str]) -> cli::Run {
    let mut args = vec![
        "analyze",
        CAPTURE,
        "--workspace",
        workspace.to_str().unwrap(),
        "--max-index-bytes",
        "1048576",
        "--max-source-bytes",
        "65536",
        "--max-bgp-journal-bytes",
        "1048576",
        "--max-output-bytes",
        limit,
    ];
    args.extend_from_slice(extra);
    cli::run(env!("CARGO_BIN_EXE_pcap-depth"), args)
}

#[test]
fn mapped_sidecars_agree_and_leave_both_wire_streams_unchanged() {
    let root = scratch!("mapped-sidecars");
    let wire = root.join("wire.ndjson");
    let sidecar = root.join("interpretations.json");
    let plain = product(&[]);
    plain.expect_success();
    product(&[
        "-o",
        wire.to_str().unwrap(),
        "--idle-ns",
        "120000000000",
        "--register-map",
        MAP,
        "--interpretations",
        sidecar.to_str().unwrap(),
    ])
    .expect_success();
    assert_eq!(fs::read(&wire).unwrap(), plain.stdout);

    let bytes = fs::read(&sidecar).unwrap();
    let doc = json::document(&bytes);
    assert!(doc.bool_at("bundles[0].payload_bytes_omitted"));
    let speed = doc
        .array_at("bundles[0].interpretations")
        .iter()
        .find(|row| row.str_at("name") == "pump_speed")
        .expect("mapped FC23 read");
    assert_eq!(speed.str_at("value"), "4660");
    assert_eq!(speed.str_at("unit"), "rpm");
    assert_eq!(speed.u64_at("address"), 43981);

    let before = root.join("before");
    let after = root.join("after");
    depth(&before, "1048576", &[]).expect_success();
    depth(
        &after,
        "1048576",
        &["--register-map", MAP, "--capture-point", "local"],
    )
    .expect_success();
    assert_eq!(
        fs::read(before.join("events.ndjson")).unwrap(),
        fs::read(after.join("events.ndjson")).unwrap()
    );
    assert!(!before.join("interpretations.json").exists());
    assert_eq!(bytes, fs::read(after.join("interpretations.json")).unwrap());
    assert_eq!(
        json::document(fs::read(after.join("receipt.json")).unwrap()).str_at("status"),
        "complete_source_read"
    );
}

#[test]
fn refusal_of_policy_mismatches_and_missing_or_duplicate_arguments() {
    let root = scratch!("mapped-policy");
    let path = root.join("sidecar.json");
    let output = path.to_str().unwrap();
    for args in [
        ["--register-map", MAP],
        ["--interpretations", output],
        ["--capture-point", "other"],
    ] {
        product(&args).expect_error(2, "usage");
    }
    let mapped = ["--register-map", MAP, "--interpretations", output];
    for extra in [
        &["--overlap", "first"][..],
        &["--modbus-port", "5502"],
        &["--evidence"],
        &["--strict-checksums"],
        &["--idle-ns", "180000000000"],
        &["--allow-port-hints"],
        &["--register-map", MAP],
        &["--capture-point", ""],
        &["-o", output],
    ] {
        product(&[&mapped[..], extra].concat()).expect_error(2, "usage");
    }
    let workspace = root.join("workspace");
    depth(&workspace, "1048576", &["--capture-point", "other"]).expect_error(2, "usage");
    assert!(!workspace.exists());
    assert!(!path.exists());
}

#[test]
fn no_interpretations_across_window_cuts_or_discarded_segments() {
    let root = scratch!("mapped-window");
    let path = root.join("sidecar.json");
    let wire = root.join("wire.ndjson");
    for (window, reason) in [
        ("1", "segment_or_fragment_provenance_exceeds_window_budget"),
        ("14", "reconstruction_window_budget"),
    ] {
        let run = product(&[
            "--window-bytes",
            window,
            "--register-map",
            MAP,
            "--interpretations",
            path.to_str().unwrap(),
            "-o",
            wire.to_str().unwrap(),
        ]);
        run.expect_error(4, "invalid_index");
        let error = json::document(&run.stderr);
        assert_eq!(error.str_at("error.field"), "overlay_boundary");
        assert_eq!(error.str_at("error.detail"), reason);
        assert!(!path.exists());
        assert!(!wire.exists());
    }
}

#[test]
fn mapped_bytes_share_the_output_budget_and_failed_runs_publish_no_sidecar() {
    let root = scratch!("mapped-budget");
    let path = root.join("sidecar.json");
    let wire = root.join("wire.ndjson");
    let plain = product(&[]);
    plain.expect_success();
    let wire_budget = plain.stdout.len().to_string();
    for (flag, value) in [
        ("--max-source-bytes", "64"),
        ("--max-packets", "1"),
        ("--max-output-bytes", wire_budget.as_str()),
    ] {
        product(&[
            flag,
            value,
            "--register-map",
            MAP,
            "--interpretations",
            path.to_str().unwrap(),
            "-o",
            wire.to_str().unwrap(),
        ])
        .expect_error(4, "limit_exceeded");
        assert!(!wire.exists());
        assert!(!path.exists());
    }
    let plain = root.join("plain");
    depth(&plain, "1048576", &[]).expect_success();
    let limit = plain
        .join("events.ndjson")
        .metadata()
        .unwrap()
        .len()
        .to_string();
    let incomplete = root.join("incomplete");
    depth(&incomplete, &limit, &["--register-map", MAP]).expect_error(4, "limit_exceeded");
    assert!(!incomplete.join("events.ndjson").exists());
    assert!(!incomplete.join("interpretations.json").exists());
    assert_eq!(
        json::document(fs::read(incomplete.join("receipt.json")).unwrap()).str_at("status"),
        "incomplete"
    );
}

#[test]
fn preexisting_sidecar_is_never_replaced() {
    let root = scratch!("mapped-conflict");
    let path = root.join("sidecar.json");
    let wire = root.join("wire.ndjson");
    fs::write(&path, b"existing").unwrap();
    product(&[
        "--register-map",
        MAP,
        "--interpretations",
        path.to_str().unwrap(),
        "-o",
        wire.to_str().unwrap(),
    ])
    .expect_error(3, "output_exists");
    assert_eq!(fs::read(path).unwrap(), b"existing");
    assert!(!wire.exists());
}
