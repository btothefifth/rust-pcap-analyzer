//! Tiny real native producer -> committed v2 export, the native half of the comparison join.
//! Finite fixtures establish availability behavior, not protocol qualification.
use pcap_evidence_testkit::bgp::{self, mrt, Open};
use pcap_evidence_testkit::scratch::Scratch;
use pcap_evidence_testkit::{cli, json, scratch, sha256};
use std::{ffi::OsString, fs, path::PathBuf};
fn run(args: Vec<OsString>) {
    let binary = std::env::var_os("PCAP_DEPTH_TEST_BINARY")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_pcap-depth").into());
    let output = cli::run(binary, args);
    assert!(
        output.success(),
        "native CLI failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
fn record(time: u32, subtype: u16, body: &[u8]) -> Vec<u8> {
    mrt::record(time, mrt::BGP4MP, subtype, body)
}
fn message(kind: u8, payload: &[u8]) -> Vec<u8> {
    bgp::message(kind, payload)
}
fn carrier(payload: &[u8]) -> Vec<u8> {
    mrt::Bgp4mp::ipv4(64512, 64513, [198, 51, 100, 1], [198, 51, 100, 2])
        .interface(7)
        .message(payload)
}
fn source(case: &str) -> Vec<u8> {
    let open = |asn: u16, id: [u8; 4]| Open::new(asn, id).message();
    let state = |time, old: u16, new: u16| {
        let body = mrt::Bgp4mp::ipv4(64512, 64513, [198, 51, 100, 1], [198, 51, 100, 2])
            .interface(7)
            .state_change(old, new);
        record(time, mrt::STATE_CHANGE, &body)
    };
    let withdrawn = if case == "withdraw" || case == "hidden" {
        bgp::prefix(24, &[198, 51, 100])
    } else {
        Vec::new()
    };
    let mut attrs = if case == "withdraw" {
        Vec::new()
    } else {
        [
            bgp::attribute(0x40, bgp::ORIGIN, &[0]),
            bgp::attribute(
                0x40,
                bgp::AS_PATH,
                &bgp::as_path_segment(bgp::AS_SEQUENCE, false, &[64512]),
            ),
            bgp::attribute(0x40, bgp::NEXT_HOP, &[192, 0, 2, 9]),
        ]
        .concat()
    };
    if case == "incomplete" {
        attrs.extend(bgp::attribute(0xc0, 99, &[7]));
    }
    if case == "hidden" {
        // MP_REACH_NLRI for AFI 99 / SAFI 1: next hop 192.0.2.9, 192.0.2.0/24.
        attrs.extend(bgp::attribute(
            0x80,
            bgp::MP_REACH_NLRI,
            &[0, 99, 1, 4, 192, 0, 2, 9, 0, 24, 192, 0, 2],
        ));
    }
    let nlri = if case == "withdraw" {
        Vec::new()
    } else {
        bgp::prefix(24, &[203, 0, 113])
    };
    let update = bgp::update_body(&withdrawn, &attrs, &nlri);
    [
        state(10, 3, 4),
        record(11, 1, &carrier(&open(64512, [198, 51, 100, 1]))),
        record(12, 6, &carrier(&open(64513, [198, 51, 100, 2]))),
        state(13, 4, 5),
        state(14, 5, 6),
        record(15, 1, &carrier(&message(2, &update))),
    ]
    .concat()
}
fn import_export(scratch: &Scratch, case: &str) -> PathBuf {
    let input = scratch.write(&format!("{case}.mrt"), source(case));
    let imported = scratch.join(format!("{case}-import"));
    let exported = scratch.join(format!("{case}-export"));
    run(vec![
        "bgp".into(),
        "import-mrt-stream".into(),
        input.into_os_string(),
        "--workspace".into(),
        imported.clone().into_os_string(),
        "--source-id".into(),
        "fixture-source".into(),
        "--checkpoint".into(),
        "fixture-checkpoint".into(),
        "--max-source-bytes".into(),
        "1048576".into(),
        "--max-store-bytes".into(),
        "4194304".into(),
        "--max-record-bytes".into(),
        "65536".into(),
        "--max-records".into(),
        "128".into(),
        "--max-work".into(),
        "8388608".into(),
    ]);
    run(vec![
        "bgp".into(),
        "chronology".into(),
        imported.join("bgp.mrt-stream").into_os_string(),
        "--workspace".into(),
        exported.clone().into_os_string(),
        "--comparison-fields".into(),
        "per-field-v2".into(),
        "--peer-relationship".into(),
        "external".into(),
        "--max-source-bytes".into(),
        "1048576".into(),
        "--max-store-bytes".into(),
        "4194304".into(),
        "--max-output-bytes".into(),
        "2097152".into(),
    ]);
    exported
}
/// The native half of the comparison join: every case imports and exports, and the export
/// is a sealed v2 row set whose manifest commits to its rows. The join itself, through
/// `tools.research.bgp_compare` with its tamper controls, is
/// `tools/tests/test_product_native_compare.py`.
#[test]
fn native_per_field_exports_are_sealed_for_every_comparison_case() {
    let scratch = scratch!("bgp-comparison-fields");
    for case in ["valid", "withdraw", "incomplete", "hidden"] {
        let directory = import_export(&scratch, case);
        let raw = fs::read(directory.join("evidence.ndjson")).unwrap();
        let manifest = json::document(fs::read(directory.join("manifest.json")).unwrap());
        let objects = json::lines(&raw);
        let (terminal, rows) = objects.split_last().unwrap();
        assert_eq!(terminal, &manifest, "{case}");
        assert_eq!(
            manifest.str_at("schema"),
            "pcap-evidence.bgp.evidence-manifest.v2"
        );
        assert_eq!(manifest.str_at("comparison_fields"), "per-field-v2");
        let terminal_start = raw[..raw.len() - 1]
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(0, |newline| newline + 1);
        let row_bytes = &raw[..terminal_start];
        assert_eq!(manifest.str_at("rows_bytes"), row_bytes.len().to_string());
        assert_eq!(manifest.str_at("rows_sha256"), sha256::hex(row_bytes));
        assert!(rows
            .iter()
            .all(|row| row.str_at("schema") == "pcap-evidence.bgp.evidence-row.v2"));
        let last = rows.last().unwrap();
        let availability = last.at("field_availability");
        if case == "hidden" {
            assert_ne!(availability.str_at("status"), "complete");
        } else {
            let expected = if case == "withdraw" {
                "withdraw"
            } else {
                "announce"
            };
            assert_eq!(availability.str_at("routes[0].action"), expected, "{case}");
        }
    }
}
