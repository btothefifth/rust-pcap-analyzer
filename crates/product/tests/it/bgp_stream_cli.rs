//! Tiny independently encoded MRT sources exercised through fresh pcap-depth
//! processes. These controls own argv, sealed-input consumption, publication,
//! and checkpoint/window joins; parser continuity and scale remain separate.
use pcap_evidence_core::sha256;
use pcap_evidence_testkit::bgp::{
    self, as_path_segment, attribute, four_octet_as_capability, mrt, prefix, Open, AS_PATH,
    AS_SEQUENCE, AS_SET, AS_TRANS, NEXT_HOP, ORIGIN,
};
use pcap_evidence_testkit::json::{self, Value};
use pcap_evidence_testkit::scratch::Scratch;
use pcap_evidence_testkit::{cli, scratch};
use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
};

fn cli(args: Vec<OsString>) -> cli::Run {
    // Root may select the retained baseline executable to record feature
    // absence before building the candidate. The ordinary default is Cargo's
    // actual executable, with no helper implementation of these commands.
    let binary = std::env::var_os("PCAP_DEPTH_TEST_BINARY")
        .unwrap_or_else(|| OsString::from(env!("CARGO_BIN_EXE_pcap-depth")));
    cli::run(binary, args)
}

fn success(output: cli::Run) {
    assert!(
        output.success(),
        "CLI failed ({:?}): {}",
        output.code,
        String::from_utf8_lossy(&output.stderr)
    );
}

fn rejected(output: cli::Run) {
    assert!(
        !output.success(),
        "CLI unexpectedly succeeded: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

fn import_args(input: &Path, workspace: &Path, source: &str, checkpoint: &str) -> Vec<OsString> {
    vec![
        "bgp".into(),
        "import-mrt-stream".into(),
        input.as_os_str().into(),
        "--workspace".into(),
        workspace.as_os_str().into(),
        "--source-id".into(),
        source.into(),
        "--checkpoint".into(),
        checkpoint.into(),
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
    ]
}

fn export_args(operation: &str, stores: &[&Path], workspace: &Path) -> Vec<OsString> {
    let mut args = vec!["bgp".into(), operation.into(), stores[0].as_os_str().into()];
    for store in &stores[1..] {
        args.extend(["--with-store".into(), store.as_os_str().into()]);
    }
    args.extend([
        "--workspace".into(),
        workspace.as_os_str().into(),
        "--peer-relationship".into(),
        "unknown".into(),
        "--max-source-bytes".into(),
        "1048576".into(),
        "--max-store-bytes".into(),
        "4194304".into(),
        "--max-output-bytes".into(),
        "2097152".into(),
    ]);
    args
}

fn replace_arg(args: &mut [OsString], flag: &str, value: impl Into<OsString>) {
    let index = args.iter().position(|arg| arg == flag).unwrap();
    args[index + 1] = value.into();
}

fn window_args(
    store: &Path,
    workspace: &Path,
    basis: &str,
    scope: &str,
    start_ns: i128,
    end_ns: i128,
) -> Vec<OsString> {
    let mut args = export_args("window", &[store], workspace);
    args.extend([
        "--asn".into(),
        "65551".into(),
        "--asn-role".into(),
        "origin".into(),
        "--time-basis".into(),
        basis.into(),
        "--clock-scope".into(),
        scope.into(),
        "--start-ns".into(),
        start_ns.to_string().into(),
        "--end-ns".into(),
        end_ns.to_string().into(),
    ]);
    args
}

fn import_source(root: &Scratch, name: &str, bytes: &[u8], source: &str) -> PathBuf {
    let input = root.write(&format!("{name}.mrt"), bytes);
    let workspace = root.join(name);
    success(cli(import_args(&input, &workspace, source, name)));
    assert!(workspace.join("receipt.json").is_file());
    for artifact in ["receipt.json", "bgp.mrt-stream"] {
        assert_eq!(
            fs::read(workspace.join(format!("{artifact}.partial"))).unwrap(),
            fs::read(workspace.join(artifact)).unwrap(),
            "retained publication name differs from completed artifact"
        );
    }
    workspace.join("bgp.mrt-stream")
}

fn record(seconds: u32, kind: u16, subtype: u16, body: &[u8]) -> Vec<u8> {
    mrt::record(seconds, kind, subtype, body)
}

fn peer_table(seconds: u32, peer_last: u8, asn: u32) -> Vec<u8> {
    // Collector BGP ID, empty view, one IPv4 peer, four-octet ASN.
    let peer = mrt::peer_entry(
        mrt::PEER_AS4,
        [192, 0, 2, 2],
        &[203, 0, 113, peer_last],
        asn,
    );
    let body = mrt::peer_index_table([192, 0, 2, 1], b"", &[peer]);
    record(seconds, mrt::TABLE_DUMP_V2, mrt::PEER_INDEX_TABLE, &body)
}

fn attributes(asn: u32, set: bool) -> Vec<u8> {
    // ORIGIN=IGP; one AS_SEQUENCE or AS_SET member; NEXT_HOP=192.0.2.9.
    let segment = as_path_segment(if set { AS_SET } else { AS_SEQUENCE }, true, &[asn]);
    [
        attribute(0x40, ORIGIN, &[0]),
        attribute(0x40, AS_PATH, &segment),
        attribute(0x40, NEXT_HOP, &[192, 0, 2, 9]),
    ]
    .concat()
}

fn rib(seconds: u32, originated: u32, sequence: u32, asn: u32, set: bool) -> Vec<u8> {
    let attrs = attributes(asn, set);
    rib_with_attributes(seconds, originated, sequence, &attrs)
}

fn rib_with_attributes(seconds: u32, originated: u32, sequence: u32, attrs: &[u8]) -> Vec<u8> {
    let entry = mrt::rib_entry(0, originated, attrs);
    let body = mrt::rib(sequence, &prefix(24, &[198, 51, 100]), &[entry]);
    record(seconds, mrt::TABLE_DUMP_V2, mrt::RIB_IPV4_UNICAST, &body)
}

fn bgp(kind: u8, body: &[u8]) -> Vec<u8> {
    bgp::message(kind, body)
}

fn bgp4mp(seconds: u32, subtype: u16, payload: &[u8]) -> Vec<u8> {
    let body = mrt::Bgp4mp::ipv4(65551, 65552, [198, 51, 100, 1], [198, 51, 100, 2])
        .as4()
        .interface(7)
        .message(payload);
    record(seconds, mrt::BGP4MP, subtype, &body)
}

fn open(asn: u32, router_last: u8) -> Vec<u8> {
    Open::new(AS_TRANS, [192, 0, 2, router_last])
        .capabilities(&four_octet_as_capability(asn))
        .message()
}

fn update() -> Vec<u8> {
    bgp::update(&[], &attributes(65551, false), &[24, 198, 51, 100])
}

fn established_update() -> Vec<u8> {
    [
        bgp4mp(15, 5, &[0, 3, 0, 4]),
        bgp4mp(16, 4, &open(65551, 1)),
        bgp4mp(17, 7, &open(65552, 2)),
        bgp4mp(18, 5, &[0, 4, 0, 5]),
        bgp4mp(19, 5, &[0, 5, 0, 6]),
        bgp4mp(20, 4, &update()),
    ]
    .concat()
}

// Typed consumers of the real output artifacts. They recompute raw-byte digests and
// coordinates independently (testkit SHA-256 and MRT framing); they do not invoke a
// parser or evaluator to manufacture expected BGP results.

fn load(root: &Path, path: &str) -> Value {
    json::document(fs::read(root.join(path)).unwrap())
}

/// A JSON integer or a decimal string holding one, as Python's `int()` reads both.
#[track_caller]
fn int(value: &Value) -> i128 {
    // A wide or signed integer is a decimal string under the v2 rule.
    value
        .as_str()
        .and_then(|text| text.parse().ok().filter(|n: &i128| n.to_string() == text))
        .unwrap_or_else(|| panic!("not a decimal string: {value}"))
}

#[track_caller]
fn int_at(value: &Value, path: &str) -> i128 {
    int(value.at(path))
}

#[track_caller]
fn seconds_at(row: &Value) -> i128 {
    let value = row.at("mrt_record_time.seconds");
    value
        .as_u64()
        .filter(|n| *n <= u64::from(u32::MAX))
        .map(i128::from)
        .unwrap_or_else(|| panic!("not a u32 number: {value}"))
}

fn ordinal(row: &Value) -> i128 {
    int_at(row, "record_ordinal")
}

fn sha256_hex(bytes: &[u8]) -> String {
    pcap_evidence_testkit::sha256::hex(bytes)
}

/// Rows, manifest and sequence of one export, after checking that the manifest seals the
/// rows and that every retained publication name holds the completed bytes.
#[track_caller]
fn validate_export(root: &Path, name: &str) -> (Vec<Value>, Value, Value) {
    let directory = root.join(name);
    let data = fs::read(directory.join("evidence.ndjson")).unwrap();
    assert!(data.ends_with(b"\n"), "{name}");
    let mut rows = json::lines(&data);
    let terminal = rows.pop().unwrap();
    let terminal_start = data[..data.len() - 1]
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(0, |newline| newline + 1);
    let row_bytes = &data[..terminal_start];
    let manifest = load(&directory, "manifest.json");
    let sequence = load(&directory, "sequence.json");
    assert_eq!(terminal, manifest, "{name}: terminal manifest mismatch");
    assert_eq!(
        manifest.str_at("schema"),
        "pcap-evidence.bgp.evidence-manifest.v1"
    );
    assert!(manifest.bool_at("complete"), "{manifest}");
    assert_eq!(int_at(&manifest, "rows"), rows.len() as i128);
    assert_eq!(int_at(&manifest, "rows_bytes"), row_bytes.len() as i128);
    assert_eq!(manifest.str_at("rows_sha256"), sha256_hex(row_bytes));
    assert!(!manifest.bool_at("source_authenticated"), "{manifest}");
    assert!(!manifest.bool_at("endpoint_state_claimed"), "{manifest}");
    assert_eq!(
        sequence.str_at("schema"),
        "pcap-evidence.bgp.source-sequence.v1"
    );
    assert_eq!(manifest.at("sequence"), &sequence);
    assert!(sequence.bool_at("independent_checkpoints"), "{sequence}");
    for row in &rows {
        assert_eq!(row.str_at("schema"), "pcap-evidence.bgp.evidence-row.v5");
        assert!(row.bool_at("provisional"), "{row}");
    }
    for leaf in ["evidence.ndjson", "sequence.json", "manifest.json"] {
        assert_eq!(
            fs::read(directory.join(format!("{leaf}.partial"))).unwrap(),
            fs::read(directory.join(leaf)).unwrap(),
            "{name}/{leaf}: retained publication bytes differ"
        );
    }
    (rows, manifest, sequence)
}

/// One MRT record of a source file: offset, size, timestamp seconds and SHA-256.
struct SourceRecord {
    offset: usize,
    size: usize,
    seconds: u32,
    sha256: String,
}

fn source_coordinates(root: &Path, input: &str) -> (Vec<u8>, Vec<SourceRecord>) {
    let raw = fs::read(root.join(input)).unwrap();
    let mut records = Vec::new();
    let mut offset = 0;
    while offset < raw.len() {
        let header = &raw[offset..offset + 12];
        let seconds = u32::from_be_bytes(header[..4].try_into().unwrap());
        let length = u32::from_be_bytes(header[8..12].try_into().unwrap()) as usize;
        let size = 12 + length;
        records.push(SourceRecord {
            offset,
            size,
            seconds,
            sha256: sha256_hex(&raw[offset..offset + size]),
        });
        offset += size;
    }
    assert_eq!(offset, raw.len());
    (raw, records)
}

#[track_caller]
fn validate_source(root: &Path, rows: &[&Value], input: &str, source_id: &str, checkpoint: &str) {
    let (raw, records) = source_coordinates(root, input);
    assert!(!rows.is_empty(), "{input}");
    let ordinals: std::collections::BTreeSet<i128> = rows.iter().map(|row| ordinal(row)).collect();
    assert_eq!(
        ordinals,
        (0..records.len() as i128).collect(),
        "{input}: record ordinals"
    );
    let source_sha256 = sha256_hex(&raw);
    for row in rows {
        let record = &records[ordinal(row) as usize];
        assert_eq!(row.str_at("source_id"), source_id, "{row}");
        assert_eq!(row.str_at("checkpoint_id"), checkpoint, "{row}");
        assert_eq!(row.str_at("source_sha256"), source_sha256, "{row}");
        assert_eq!(int_at(row, "full_source_bytes"), raw.len() as i128, "{row}");
        assert_eq!(int_at(row, "record_offset"), record.offset as i128, "{row}");
        assert_eq!(int_at(row, "record_bytes"), record.size as i128, "{row}");
        assert_eq!(row.str_at("record_sha256"), record.sha256, "{row}");
        let seconds = i128::from(record.seconds);
        assert_eq!(seconds_at(row), seconds, "{row}");
        assert!(row.at("mrt_record_time.microseconds").is_null(), "{row}");
        assert_eq!(
            int_at(row, "mrt_record_time.time_ns"),
            seconds * 1_000_000_000,
            "{row}"
        );
    }
    let in_order: Vec<i128> = rows.iter().map(|row| ordinal(row)).collect();
    let mut sorted = in_order.clone();
    sorted.sort();
    assert_eq!(in_order, sorted, "{input}: rows out of record order");
}

fn all(rows: &[Value]) -> Vec<&Value> {
    rows.iter().collect()
}

fn from_source<'a>(rows: &'a [Value], source_id: &str) -> Vec<&'a Value> {
    rows.iter()
        .filter(|row| row.str_at("source_id") == source_id)
        .collect()
}

/// Whether any object inside `value` has a member whose value is the string `text`.
fn some_member_is(value: &Value, text: &str) -> bool {
    value.descendants().iter().any(|item| {
        item.as_object()
            .is_some_and(|members| members.iter().any(|(_, member)| member == text))
    })
}

/// The one row at record `wanted` that carries an observation.
#[track_caller]
fn observation_at<'a>(rows: impl Iterator<Item = &'a Value>, wanted: i128) -> &'a Value {
    let found: Vec<&Value> = rows
        .filter(|row| ordinal(row) == wanted && !row.at("observation").is_null())
        .collect();
    assert_eq!(found.len(), 1, "{found:?}");
    found[0]
}

#[test]
fn ordinary_rib_chronology_joins_native_comparison_without_admitting_incomplete_identity() {
    let root = scratch!("bgp-stream-cli");
    let mut partial = attributes(65551, false);
    // A supported partial COMMUNITY is decoded but cannot establish identity.
    partial.extend_from_slice(&[0xe0, 8, 4, 0, 0, 0, 1]);
    let mut unsupported = attributes(65551, false);
    unsupported.extend_from_slice(&[0xc0, 99, 1, 0x42]);
    let bytes = [
        peer_table(10, 9, 65551),
        rib(20, 19, 1, 65551, false),
        rib_with_attributes(21, 19, 2, &partial),
        rib_with_attributes(22, 19, 3, &unsupported),
        record(23, 64512, 99, &[0x42, 0x43]),
    ]
    .concat();
    let store = import_source(&root, "source", &bytes, "collector-a");
    success(cli(export_args(
        "chronology",
        &[&store],
        &root.join("chronology"),
    )));
    // The native/research join over these rows (`tools.research.bgp_compare native` and
    // `compare`) is tools/tests/test_product_native_compare.py.
    let (rows, manifest, _) = validate_export(&root, "chronology");
    validate_source(&root, &all(&rows), "source.mrt", "collector-a", "source");
    assert_eq!(rows.len(), 5, "{rows:?}");
    for (wanted, expected_kind) in [
        (0, "peer_index"),
        (1, "rib_entry"),
        (2, "rib_entry"),
        (3, "unsupported_rib_entry"),
        (4, "opaque_record"),
    ] {
        let row = rows.iter().find(|row| ordinal(row) == wanted).unwrap();
        assert_eq!(row.str_at("event.kind"), expected_kind, "{row}");
        if wanted == 1 || wanted == 2 {
            let parse_status = row.at("event").member("parse_status");
            assert!(parse_status.is_none_or(Value::is_null), "{row}");
            assert_eq!(row.at("observation.message_type"), &0u64, "{row}");
            let completeness = if wanted == 1 {
                "complete"
            } else {
                "incomplete"
            };
            assert_eq!(
                row.str_at("observation.routes[0].semantic_identity.completeness"),
                completeness,
                "{row}"
            );
        } else {
            assert!(row.at("observation").is_null(), "{row}");
        }
    }
    assert_eq!(int_at(&manifest, "coverage.observations"), 2);
}

#[test]
fn ordinary_stream_import_and_fresh_chronology_preserve_reverse_clock_source_order() {
    let root = scratch!("bgp-stream-cli");
    let bytes = [
        peer_table(30, 9, 65551),
        rib(20, 19, 7, 65551, false),
        record(10, 64512, 99, &[0x42, 0x43]),
    ]
    .concat();
    let store = import_source(&root, "source", &bytes, "collector-a");
    let sealed = fs::read(&store).unwrap();
    assert_eq!(&sealed[..8], b"PCBMRT02");
    let output = root.join("chronology");
    success(cli(export_args("chronology", &[&store], &output)));
    assert_eq!(
        fs::read(&store).unwrap(),
        sealed,
        "fresh consumer changed sealed input"
    );
    let (rows, manifest, sequence) = validate_export(&root, "chronology");
    validate_source(&root, &all(&rows), "source.mrt", "collector-a", "source");
    let seconds: Vec<i128> = rows.iter().map(seconds_at).collect();
    assert_eq!(seconds, [30, 20, 10]);
    assert!(rows
        .iter()
        .any(|row| !row.at("observation").is_null() && ordinal(row) == 1));
    assert!(rows
        .iter()
        .any(|row| !row.at("event").is_null() && ordinal(row) == 2));
    assert!(rows
        .iter()
        .all(|row| row.at("window_disposition").is_null() && row.at("asn_disposition").is_null()));
    let entries = sequence.array_at("entries");
    assert_eq!(entries.len(), 1, "{sequence}");
    assert_eq!(int_at(&entries[0], "ordinal"), 0);
    let raw = fs::read(root.join("source.mrt")).unwrap();
    let source_sha256 = sha256_hex(&raw);
    assert!(entries[0]
        .descendants()
        .iter()
        .any(|value| value.member_is("source_sha256", source_sha256.as_str())));
    let receipt = load(&root, "source/receipt.json");
    assert_eq!(
        receipt.str_at("schema"),
        "pcap-evidence.bgp.mrt-stream-receipt.v3"
    );
    assert_eq!(receipt.str_at("source_sha256"), source_sha256);
    assert_eq!(int_at(&receipt, "source_bytes"), raw.len() as i128);
    assert_eq!(int_at(&receipt, "record_count"), 3);
    assert_eq!(receipt.str_at("source_id"), "collector-a");
    assert_eq!(receipt.str_at("checkpoint_id"), "source");
    assert_eq!(receipt.at("seal"), entries[0].at("store_seal"));
    assert!(rows
        .iter()
        .all(|row| row.at("store_seal") == receipt.at("seal")));
    assert_eq!(int_at(&manifest, "coverage.timestamp_regressions"), 2);
    assert_eq!(int_at(&manifest, "coverage.opaque"), 1);
}

#[test]
fn ordinary_checkpoint_sequence_replays_each_source_with_its_own_pit_and_open_context() {
    let root = scratch!("bgp-stream-cli");
    let a = [
        peer_table(30, 9, 65551),
        rib(31, 29, 1, 65551, false),
        established_update(),
    ]
    .concat();
    let b = [
        peer_table(10, 42, 65599),
        rib(11, 9, 2, 65599, false),
        bgp4mp(12, 4, &update()),
    ]
    .concat();
    let first = import_source(&root, "first", &a, "collector-a");
    let second = import_source(&root, "second", &b, "collector-b");
    let combined = root.join("combined");
    let alone = root.join("alone");
    success(cli(export_args(
        "chronology",
        &[&first, &second],
        &combined,
    )));
    success(cli(export_args("chronology", &[&second], &alone)));
    // A RIB without its own PIT cannot become an independent sealed source.
    let orphan = root.join("orphan.mrt");
    fs::write(&orphan, rib(11, 9, 2, 65599, false)).unwrap();
    let refused = root.join("orphan");
    rejected(cli(import_args(&orphan, &refused, "collector-b", "orphan")));
    assert!(!refused.join("receipt.json").exists());
    assert!(!refused.join("bgp.mrt-stream").exists());
    let (rows, _, sequence) = validate_export(&root, "combined");
    let (alone, _, _) = validate_export(&root, "alone");
    let in_sequence = |wanted: i128| -> Vec<&Value> {
        rows.iter()
            .filter(|row| int_at(row, "sequence_ordinal") == wanted)
            .collect()
    };
    let (first, second) = (in_sequence(0), in_sequence(1));
    validate_source(&root, &first, "first.mrt", "collector-a", "first");
    validate_source(&root, &second, "second.mrt", "collector-b", "second");
    let order: Vec<i128> = rows
        .iter()
        .map(|row| int_at(row, "sequence_ordinal"))
        .collect();
    assert!(order.is_sorted(), "{order:?}");
    let checkpoints: Vec<&str> = sequence
        .array_at("entries")
        .iter()
        .map(|entry| entry.str_at("checkpoint_id"))
        .collect();
    assert_eq!(checkpoints, ["first", "second"]);
    let without_sequence = |row: &Value| -> Value {
        let members = row.as_object().unwrap();
        Value::Object(
            members
                .iter()
                .filter(|(name, _)| name != "sequence_ordinal")
                .cloned()
                .collect(),
        )
    };
    let second_alone: Vec<Value> = second.iter().map(|row| without_sequence(row)).collect();
    let alone: Vec<Value> = alone.iter().map(without_sequence).collect();
    assert_eq!(second_alone, alone);
    assert!(first
        .iter()
        .any(|row| !row.at("observation").is_null() && ordinal(row) == 7));
    let orphan: Vec<&&Value> = second.iter().filter(|row| ordinal(row) == 2).collect();
    assert!(!orphan.is_empty());
    assert!(orphan.iter().all(|row| row.at("observation").is_null()));
    assert!(orphan
        .iter()
        .any(|row| row.at("event").member_is("parse_status", "quarantined")));
    let rib_rows: Vec<&&Value> = second
        .iter()
        .filter(|row| !row.at("observation").is_null())
        .collect();
    assert!(!rib_rows.is_empty());
    for row in rib_rows {
        let observation = row.at("observation").to_string();
        assert!(observation.contains("203.0.113.42"), "{observation}");
        assert!(!observation.contains("203.0.113.9"), "{observation}");
    }
}

#[test]
fn ordinary_window_keeps_half_open_boundaries_and_unknown_witnesses() {
    let root = scratch!("bgp-stream-cli");
    let bytes = [
        peer_table(10, 9, 65551),
        rib(20, 19, 1, 65551, false),
        rib(30, 29, 2, 65551, false),
        rib(25, 24, 3, 65551, true),
        bgp4mp(40, 4, &bgp(4, &[])),
    ]
    .concat();
    let store = import_source(&root, "source", &bytes, "collector-a");
    for (name, basis, scope, start, end) in [
        (
            "record-window",
            "mrt-record",
            "collector-a",
            20_000_000_000,
            30_000_000_000,
        ),
        (
            "rib-window",
            "rib-originated",
            "collector-a",
            19_000_000_000,
            29_000_000_000,
        ),
        (
            "observation-window",
            "observation",
            "collector-a",
            19_000_000_000,
            29_000_000_000,
        ),
    ] {
        success(cli(window_args(
            &store,
            &root.join(name),
            basis,
            scope,
            start,
            end,
        )));
    }
    // A scope absent from the verified sequence is a selector error. A scope
    // present in a two-source sequence leaves other sources outside that scope.
    let unknown_scope = root.join("unknown-clock");
    let refusal = cli(window_args(
        &store,
        &unknown_scope,
        "mrt-record",
        "collector-b",
        20_000_000_000,
        30_000_000_000,
    ));
    fs::write(root.join("unknown-clock-error.json"), &refusal.stderr).unwrap();
    rejected(refusal);
    for artifact in ["evidence.ndjson", "sequence.json", "manifest.json"] {
        assert!(!unknown_scope.join(artifact).exists());
    }
    let other_store = import_source(&root, "clock-source", &bytes, "collector-b");
    let mut other_clock = window_args(
        &store,
        &root.join("other-clock"),
        "mrt-record",
        "collector-b",
        20_000_000_000,
        30_000_000_000,
    );
    other_clock.extend(["--with-store".into(), other_store.as_os_str().into()]);
    success(cli(other_clock));
    let mut member = window_args(
        &store,
        &root.join("member-window"),
        "mrt-record",
        "all-source-clocks",
        20_000_000_000,
        30_000_000_000,
    );
    replace_arg(&mut member, "--asn-role", "path-member");
    success(cli(member));
    let (record_rows, record_manifest, _) = validate_export(&root, "record-window");
    let (rib_rows, rib_manifest, _) = validate_export(&root, "rib-window");
    let (observation_rows, _, _) = validate_export(&root, "observation-window");
    let (other_rows, _, _) = validate_export(&root, "other-clock");
    let (member_rows, _, _) = validate_export(&root, "member-window");
    for rows in [&record_rows, &rib_rows, &observation_rows, &member_rows] {
        validate_source(&root, &all(rows), "source.mrt", "collector-a", "source");
    }
    let outside_scope = from_source(&other_rows, "collector-a");
    let chosen_scope = from_source(&other_rows, "collector-b");
    validate_source(&root, &outside_scope, "source.mrt", "collector-a", "source");
    validate_source(
        &root,
        &chosen_scope,
        "clock-source.mrt",
        "collector-b",
        "clock-source",
    );
    let scope_error = load(&root, "unknown-clock-error.json");
    assert_eq!(scope_error.str_at("error.code"), "protocol_framing");
    assert_eq!(
        scope_error.str_at("error.field"),
        "bgp_evidence_clock_scope"
    );
    for rows in [&record_rows, &rib_rows, &observation_rows] {
        let start = observation_at(rows.iter(), 1);
        let end = observation_at(rows.iter(), 2);
        let ambiguous = observation_at(rows.iter(), 3);
        assert_eq!(start.str_at("asn_disposition"), "matched", "{start}");
        assert_eq!(
            start.str_at("window_disposition"),
            "inside_label_window",
            "{start}"
        );
        assert!(start.bool_at("selected"), "{start}");
        assert_eq!(end.str_at("asn_disposition"), "matched", "{end}");
        assert_eq!(
            end.str_at("window_disposition"),
            "outside_label_window",
            "{end}"
        );
        assert!(!end.bool_at("selected"), "{end}");
        assert_eq!(
            ambiguous.str_at("asn_disposition"),
            "unknown_asn",
            "{ambiguous}"
        );
        assert!(!ambiguous.bool_at("selected"), "{ambiguous}");
    }
    assert!(outside_scope.iter().all(|row| {
        row.at("window_disposition") == "outside_clock_scope" && !row.bool_at("selected")
    }));
    assert!(observation_at(chosen_scope.iter().copied(), 1).bool_at("selected"));
    for rows in [&rib_rows, &observation_rows] {
        assert!(rows.iter().any(|row| ordinal(row) == 4
            && row.at("window_disposition") == "unknown_time"
            && !row.bool_at("selected")));
    }
    assert!(some_member_is(&rib_manifest, "unknown_time"));
    assert!(some_member_is(&record_manifest, "unknown_asn"));
    let member = observation_at(member_rows.iter(), 1);
    assert_eq!(member.str_at("asn_disposition"), "matched", "{member}");
    assert!(member.bool_at("selected"), "{member}");
}

#[test]
fn ordinary_window_distinguishes_literal_all_source_clocks_from_all_clock_selection() {
    let root = scratch!("bgp-stream-cli");
    let bytes = [peer_table(10, 9, 65551), rib(20, 19, 1, 65551, false)].concat();
    let literal = import_source(&root, "literal", &bytes, "all-source-clocks");
    let other = import_source(&root, "other", &bytes, "collector-b");
    let mut exact = window_args(
        &literal,
        &root.join("literal-window"),
        "mrt-record",
        "all-source-clocks",
        20_000_000_000,
        20_000_000_001,
    );
    let scope_flag = exact.iter().position(|arg| arg == "--clock-scope").unwrap();
    exact[scope_flag] = "--clock-source".into();
    exact.extend(["--with-store".into(), other.as_os_str().into()]);
    success(cli(exact));
    // Preserve the existing deliberate all-clock CLI spelling.
    let mut all = window_args(
        &literal,
        &root.join("all-window"),
        "mrt-record",
        "all-source-clocks",
        20_000_000_000,
        20_000_000_001,
    );
    all.extend(["--with-store".into(), other.as_os_str().into()]);
    success(cli(all));
    // Both syntaxes together are ambiguous and must fail before publication,
    // regardless of their order or whether their textual values agree.
    for (name, exact_first) in [("both-legacy-first", false), ("both-exact-first", true)] {
        let output = root.join(name);
        let mut both = window_args(
            &literal,
            &output,
            "mrt-record",
            "all-source-clocks",
            20_000_000_000,
            20_000_000_001,
        );
        let flag = both.iter().position(|arg| arg == "--clock-scope").unwrap();
        if exact_first {
            both[flag] = "--clock-source".into();
            both.extend(["--clock-scope".into(), "all-source-clocks".into()]);
        } else {
            both.extend(["--clock-source".into(), "all-source-clocks".into()]);
        }
        rejected(cli(both));
        assert!(
            !output.exists(),
            "ambiguous scope created an output workspace"
        );
    }
    // The exact literal must be present; the all-clock sentinel cannot bypass
    // ordinary source-reference admission when passed through --clock-source.
    let absent = root.join("absent-literal");
    let mut missing = window_args(
        &other,
        &absent,
        "mrt-record",
        "all-source-clocks",
        20_000_000_000,
        20_000_000_001,
    );
    let flag = missing
        .iter()
        .position(|arg| arg == "--clock-scope")
        .unwrap();
    missing[flag] = "--clock-source".into();
    let refusal = cli(missing);
    fs::write(root.join("absent-literal-error.json"), &refusal.stderr).unwrap();
    rejected(refusal);
    for artifact in ["evidence.ndjson", "sequence.json", "manifest.json"] {
        assert!(!absent.join(artifact).exists());
    }
    let (exact, exact_manifest, _) = validate_export(&root, "literal-window");
    let (all_rows, all_manifest, _) = validate_export(&root, "all-window");
    for rows in [&exact, &all_rows] {
        validate_source(
            &root,
            &from_source(rows, "all-source-clocks"),
            "literal.mrt",
            "all-source-clocks",
            "literal",
        );
        validate_source(
            &root,
            &from_source(rows, "collector-b"),
            "other.mrt",
            "collector-b",
            "other",
        );
        assert_eq!(rows.len(), 4, "{rows:?}");
    }
    assert_eq!(
        exact_manifest.str_at("window.clock_scope"),
        "all-source-clocks"
    );
    assert_eq!(exact_manifest.str_at("window.clock_scope_kind"), "source");
    assert_eq!(
        all_manifest.str_at("window.clock_scope"),
        "all-source-clocks"
    );
    assert_eq!(
        all_manifest.str_at("window.clock_scope_kind"),
        "all_source_clocks"
    );
    let selected = |rows: &[Value]| -> Vec<(String, i128)> {
        rows.iter()
            .filter(|row| row.bool_at("selected"))
            .map(|row| (row.str_at("source_id").to_string(), ordinal(row)))
            .collect()
    };
    assert_eq!(selected(&exact), [("all-source-clocks".to_string(), 1)]);
    let outside = from_source(&exact, "collector-b");
    assert_eq!(outside.len(), 2);
    assert!(outside.iter().all(|row| {
        row.at("window_disposition") == "outside_clock_scope" && !row.bool_at("selected")
    }));
    assert_eq!(
        selected(&all_rows),
        [
            ("all-source-clocks".to_string(), 1),
            ("collector-b".to_string(), 1)
        ]
    );
    assert!(!all_rows
        .iter()
        .any(|row| row.at("window_disposition") == "outside_clock_scope"));
    assert_eq!(int_at(&exact_manifest, "coverage.selected"), 1);
    assert_eq!(int_at(&all_manifest, "coverage.selected"), 2);
    let error = load(&root, "absent-literal-error.json");
    assert_eq!(error.str_at("error.code"), "protocol_framing");
    assert_eq!(error.str_at("error.field"), "bgp_evidence_clock_scope");
}

fn tree_bytes(path: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut entries = fs::read_dir(path)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect::<Vec<_>>();
    entries.sort();
    entries
        .into_iter()
        .map(|entry| {
            assert!(entry.is_file(), "unexpected nested CLI artifact");
            (entry.file_name().unwrap().into(), fs::read(entry).unwrap())
        })
        .collect()
}

#[test]
fn ordinary_import_chronology_and_window_never_overwrite_existing_workspace_bytes() {
    let root = scratch!("bgp-stream-cli");
    let bytes = [peer_table(10, 9, 65551), rib(20, 19, 1, 65551, false)].concat();
    let store = import_source(&root, "source", &bytes, "collector-a");
    let source_tree = tree_bytes(&root.join("source"));
    rejected(cli(import_args(
        &root.join("source.mrt"),
        &root.join("source"),
        "changed",
        "changed",
    )));
    assert_eq!(tree_bytes(&root.join("source")), source_tree);
    let output = root.join("chronology");
    success(cli(export_args("chronology", &[&store], &output)));
    let before = tree_bytes(&output);
    rejected(cli(export_args("chronology", &[&store], &output)));
    assert_eq!(tree_bytes(&output), before);
    rejected(cli(window_args(
        &store,
        &output,
        "mrt-record",
        "collector-a",
        0,
        30_000_000_000,
    )));
    assert_eq!(tree_bytes(&output), before);
    assert_eq!(tree_bytes(&root.join("source")), source_tree);
}

#[test]
fn ordinary_consumers_reject_corrupt_and_torn_seals_without_success_manifest() {
    let root = scratch!("bgp-stream-cli");
    let source = [peer_table(10, 9, 65551), rib(20, 19, 1, 65551, false)].concat();
    let store = import_source(&root, "source", &source, "collector-a");
    let bytes = fs::read(&store).unwrap();
    for (name, damaged) in [
        ("corrupt", {
            let mut value = bytes.clone();
            value[0] ^= 1;
            value
        }),
        ("torn", bytes[..bytes.len() - 1].to_vec()),
    ] {
        let input = root.join(format!("{name}.mrt-stream"));
        fs::write(&input, &damaged).unwrap();
        for operation in ["chronology", "window"] {
            let output = root.join(format!("{name}-{operation}"));
            let args = if operation == "window" {
                window_args(
                    &input,
                    &output,
                    "mrt-record",
                    "collector-a",
                    0,
                    30_000_000_000,
                )
            } else {
                export_args(operation, &[&input], &output)
            };
            rejected(cli(args));
            assert!(!output.join("manifest.json").exists());
            assert!(!output.join("evidence.ndjson").exists());
            assert!(!output.join("sequence.json").exists());
            assert_eq!(fs::read(&input).unwrap(), damaged);
        }
    }
    assert_eq!(fs::read(&store).unwrap(), bytes);
}

#[test]
fn ordinary_import_applies_explicit_caps_and_retains_owned_partial_on_failure() {
    let root = scratch!("bgp-stream-cli");
    let bytes = [peer_table(10, 9, 65551), rib(20, 19, 1, 65551, false)].concat();
    let input = root.join("source.mrt");
    fs::write(&input, &bytes).unwrap();
    let mut exact = import_args(&input, &root.join("exact"), "collector-a", "exact");
    replace_arg(&mut exact, "--max-source-bytes", bytes.len().to_string());
    success(cli(exact));
    for (name, flag, value) in [
        (
            "source-cap",
            "--max-source-bytes",
            (bytes.len() - 1).to_string(),
        ),
        ("store-cap", "--max-store-bytes", "1".into()),
        ("record-cap", "--max-record-bytes", "12".into()),
        ("count-cap", "--max-records", "1".into()),
        ("work-cap", "--max-work", "1".into()),
    ] {
        let workspace = root.join(name);
        let mut args = import_args(&input, &workspace, "collector-a", name);
        replace_arg(&mut args, flag, value);
        rejected(cli(args));
        assert!(!workspace.join("receipt.json").exists());
        assert!(!workspace.join("bgp.mrt-stream").exists());
        if name == "count-cap" {
            assert!(workspace.join("bgp.mrt-stream.partial").is_file());
            assert!(
                fs::metadata(workspace.join("bgp.mrt-stream.partial"))
                    .unwrap()
                    .len()
                    > 0
            );
        }
        assert_eq!(fs::read(&input).unwrap(), bytes);
    }
    let seal = fs::read(root.join("exact/bgp.mrt-stream")).unwrap();
    assert_eq!(&seal[..8], b"PCBMRT02");
    assert_ne!(sha256::digest(&seal), sha256::digest(&bytes));
}

#[test]
fn ordinary_export_output_cap_retains_partial_and_does_not_publish_complete_manifest() {
    let root = scratch!("bgp-stream-cli");
    let bytes = [peer_table(10, 9, 65551), rib(20, 19, 1, 65551, false)].concat();
    let store = import_source(&root, "source", &bytes, "collector-a");
    let sealed = fs::read(&store).unwrap();
    for operation in ["chronology", "window"] {
        let workspace = root.join(operation);
        let mut args = if operation == "window" {
            window_args(
                &store,
                &workspace,
                "mrt-record",
                "collector-a",
                0,
                30_000_000_000,
            )
        } else {
            export_args(operation, &[&store], &workspace)
        };
        replace_arg(&mut args, "--max-output-bytes", "1");
        rejected(cli(args));
        assert!(workspace.join("evidence.ndjson.partial").is_file());
        assert!(!workspace.join("evidence.ndjson").exists());
        assert!(!workspace.join("sequence.json").exists());
        assert!(!workspace.join("manifest.json").exists());
        assert_eq!(fs::read(&store).unwrap(), sealed);
    }
}

#[test]
fn shared_v3_chronology_handles_300_route_mp_reach_update_and_legacy_v2_option() {
    let root = scratch!("bgp-stream-cli-v3");
    // Build one BGP UPDATE carrying 300 IPv6 prefixes in MP_REACH_NLRI (code 14).
    // Previously a 234-route UPDATE failed with bgp_producer_route_fields /
    // bgp_mrt_imported_occurrence_fanout due to O(N^2) per-route repetition.
    let mut mp_val = Vec::new();
    mp_val.extend_from_slice(&2u16.to_be_bytes()); // AFI = IPv6
    mp_val.push(1); // SAFI = unicast
    mp_val.push(16); // next hop length
    mp_val.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    mp_val.push(0); // reserved
    for i in 0..300u16 {
        mp_val.push(48); // /48 = 6 bytes
        mp_val.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, (i >> 8) as u8, (i & 0xff) as u8]);
    }
    let mut attrs = Vec::new();
    // ORIGIN = IGP (0)
    attrs.extend_from_slice(&[0x40, 1, 1, 0]);
    // AS_PATH = AS_SEQUENCE [65001] (4-octet)
    attrs.extend_from_slice(&[0x40, 2, 6, 2, 1, 0, 0, 0xfd, 0xe9]);
    // MP_REACH_NLRI (extended length flag 0x90)
    attrs.push(0x90);
    attrs.push(14);
    attrs.extend_from_slice(&(mp_val.len() as u16).to_be_bytes());
    attrs.extend_from_slice(&mp_val);

    let mut update_body = Vec::new();
    update_body.extend_from_slice(&0u16.to_be_bytes()); // withdrawn length = 0
    update_body.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    update_body.extend_from_slice(&attrs);
    let bgp_len = (19 + update_body.len()) as u16;
    let mut bgp_msg = vec![0xff; 16];
    bgp_msg.extend_from_slice(&bgp_len.to_be_bytes());
    bgp_msg.push(2); // UPDATE
    bgp_msg.extend_from_slice(&update_body);

    // Wrap in MRT BGP4MP (type 16) MESSAGE_AS4 (subtype 4).
    let mut mrt_body = Vec::new();
    mrt_body.extend_from_slice(&65001u32.to_be_bytes()); // peer ASN
    mrt_body.extend_from_slice(&65000u32.to_be_bytes()); // local ASN
    mrt_body.extend_from_slice(&1u16.to_be_bytes()); // interface
    mrt_body.extend_from_slice(&1u16.to_be_bytes()); // address family IPv4
    mrt_body.extend_from_slice(&[198, 51, 100, 1]); // peer IP
    mrt_body.extend_from_slice(&[198, 51, 100, 2]); // local IP
    mrt_body.extend_from_slice(&bgp_msg);
    let mut mrt = Vec::new();
    mrt.extend_from_slice(&1_700_000_000u32.to_be_bytes());
    mrt.extend_from_slice(&16u16.to_be_bytes());
    mrt.extend_from_slice(&4u16.to_be_bytes());
    mrt.extend_from_slice(&(mrt_body.len() as u32).to_be_bytes());
    mrt.extend_from_slice(&mrt_body);

    let store = import_source(&root, "mp300", &mrt, "collector-mp300");
    let ws_v3 = root.join("chronology-v3");
    let mut args = export_args("chronology", &[&store], &ws_v3);
    args.extend([
        "--session-context".into(),
        "mrt-subtype".into(),
        "--max-rows".into(),
        "10000".into(),
        "--max-record-fields".into(),
        "65536".into(),
    ]);
    let out = cli(args);
    assert_eq!(
        out.code,
        Some(0),
        "300-route MP_REACH chronology failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let (rows, _, _) = validate_export(&root, "chronology-v3");
    assert_eq!(rows.len(), 1);
    let obs = rows[0].at("observation");
    assert_eq!(obs.str_at("schema"), "pcap-evidence.bgp.route-evidence.v3");
    assert_eq!(obs.at("shared_attributes").as_array().unwrap().len(), 1);
    assert_eq!(obs.at("routes").as_array().unwrap().len(), 300);
    assert!(obs
        .at("imported_attribute_occurrences")
        .as_object()
        .is_some());

    // An ASN-filtered window reads the v3 observation back, including its
    // compact MP_REACH value, and matches the origin.
    let ws_window = root.join("window-v3");
    let mut window = window_args(
        &store,
        &ws_window,
        "mrt-record",
        "all-source-clocks",
        0,
        i128::from(i64::MAX),
    );
    replace_arg(&mut window, "--asn", "65001");
    window.extend([
        "--session-context".into(),
        "mrt-subtype".into(),
        "--max-record-fields".into(),
        "65536".into(),
    ]);
    let out = cli(window);
    assert_eq!(
        out.code,
        Some(0),
        "v3 window failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let (rows, _, _) = validate_export(&root, "window-v3");
    assert_eq!(rows.len(), 1);

    // Verify --evidence-format legacy-v2 still emits evidence-row.v3 / route-evidence.v2.
    let small_bytes = [peer_table(10, 9, 65551), rib(20, 19, 1, 65551, false)].concat();
    let small_store = import_source(&root, "small", &small_bytes, "collector-small");
    let ws_v2 = root.join("chronology-legacy-v2");
    let mut v2_args = export_args("chronology", &[&small_store], &ws_v2);
    v2_args.extend(["--evidence-format".into(), "legacy-v2".into()]);
    let out_v2 = cli(v2_args);
    assert_eq!(
        out_v2.code,
        Some(0),
        "legacy-v2 failed: {}",
        String::from_utf8_lossy(&out_v2.stderr)
    );
    let text = fs::read_to_string(ws_v2.join("evidence.ndjson")).unwrap();
    let first_line = text.lines().next().unwrap();
    assert!(first_line.contains("\"pcap-evidence.bgp.evidence-row.v3\""));
}
