//! Parity between the snapshot engine and the stream engine (plan package P2.5).
//!
//! Every checked-in capture is analysed by `pcap_evidence::engine::analyze` and by
//! `pcap_evidence_stream::analyze_reader`. Both results are reduced to the typed view in
//! `view.rs` and compared subject by subject. Each difference must match exactly one row
//! of the table in `allowlist.rs`, and each row must match at least one difference, so
//! the table is the complete list of places where the engines disagree on these
//! captures and it has to shrink as packages P4 and P5 merge the engines.
//!
//! Option mapping. Both engines get the same `engine::Config` (the defaults: strict
//! parsing, `RejectConflict`, checksums observed, 120 s idle timeout, DNP3 port 20000,
//! Modbus port 502), with the snapshot's tunnel decoding switched on at the stream
//! engine's defaults (`Tunnels::default()`: depth 4, 32 contexts). The stream engine
//! takes those two values as its own `max_tunnel_depth` and `max_tunnel_contexts`. The
//! stream-only options are set so that the stream engine keeps a whole capture in one
//! reconstruction window and applies the same budgets:
//!
//! | `StreamConfig` field  | value                               | reason |
//! |-----------------------|-------------------------------------|--------|
//! | `window_payload`      | `limits.max_stream_span`            | the largest value `validate` accepts; no payload cut |
//! | `window_packets`      | `limits.max_segments_per_flow`      | same per-flow segment budget; no packet cut |
//! | `max_active_payload`  | `limits.max_retained_payload`       | same retained TCP payload budget; no eviction |
//! | `max_active_keys`     | 65 536 (the maximum)                | no key eviction |
//! | `idle_frames`         | `u64::MAX`                          | no idle-frame cut (the snapshot engine has none) |
//! | `fragment_payload`    | `limits.max_retained_payload`       | the 32 tunnel contexts share it, as in the snapshot engine |
//! | `max_plugin_bytes`    | `limits.max_application_bytes`      | application byte budget; also the stream DNP3 decoder's |
//! | `max_plugin_events`   | `limits.max_protocol_messages`      | protocol message budget; also the stream DNP3 decoder's |
//! | `max_probe_bytes`     | 4096                                | the prefix `detection::classify_flow` probes |
//! | `max_source_bytes`    | `limits.max_input_bytes`            | input size budget |
//! | `allow_port_hints`    | `true`                              | the snapshot engine always consults the configured ports |
//! | `include_payload`     | `false`                             | hashes are compared, not payload text |
//!
//! What configuration cannot align: the stream engine tracks at most 256 TCP generations
//! per key and cuts a window after `idle_timeout_ns` without traffic on its key. A cut for any
//! reason is the `WindowCuts` facet, so it cannot pass unnoticed. Both engines run the
//! same DNP3 confirmation correlator under the configured `limits`.
mod allowlist;
mod diff;
mod lossy;
mod snapshot;
mod stream;
mod view;

use pcap_evidence::engine::{Config, Tunnels};
use pcap_evidence_stream::StreamConfig;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use view::Facet;

/// Directories, relative to the repository root, whose captures are compared.
const CAPTURE_ROOTS: [&str; 4] = [
    "crates/snapshot/tests/fixtures",
    "fixtures/semantics",
    "crates/product/tests/fixtures",
    "crates/history/fixtures",
];

/// Facets both engines must populate on the checked-in captures. A reduction that stops
/// producing one of them would otherwise turn its comparison into a vacuous pass. The
/// remaining facets (`WindowCuts`, `CaptureDiagnostics`, `Dnp3UnverifiedFragments`, and
/// `UdpDatagram` on the snapshot side) have no checked-in capture that exercises them.
const POPULATED_BY_BOTH: [Facet; 23] = [
    Facet::Outcome,
    Facet::Source,
    Facet::Counts,
    Facet::PacketNamespace,
    Facet::Packet,
    Facet::Frame,
    Facet::TcpFlow,
    Facet::TcpPackets,
    Facet::TcpChunks,
    Facet::TcpGaps,
    Facet::TcpConflicts,
    Facet::Selection,
    Facet::ModbusMessages,
    Facet::ModbusRoles,
    Facet::ModbusPair,
    Facet::Dnp3Link,
    Facet::Dnp3Messages,
    Facet::Dnp3Pair,
    Facet::Dnp3Confirmation,
    Facet::Dnp3ConfirmationVerdict,
    Facet::Iec104Messages,
    Facet::Iec104Pair,
    Facet::ProtocolIssues,
];

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// A capture stored as text: `#` comment lines, then one line of hexadecimal that starts
/// with a pcap or pcapng magic number. Other `*.hex` fixtures hold named byte strings and
/// are not captures.
fn hex_capture(text: &str) -> Option<Vec<u8>> {
    const MAGIC: [[u8; 4]; 5] = [
        [0xd4, 0xc3, 0xb2, 0xa1],
        [0xa1, 0xb2, 0xc3, 0xd4],
        [0x4d, 0x3c, 0xb2, 0xa1],
        [0xa1, 0xb2, 0x3c, 0x4d],
        [0x0a, 0x0d, 0x0d, 0x0a],
    ];
    let line = text
        .lines()
        .find(|line| !line.starts_with('#') && !line.is_empty())?;
    if line.len() % 2 != 0 || !line.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let bytes: Vec<u8> = (0..line.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&line[at..at + 2], 16).expect("hexadecimal"))
        .collect();
    MAGIC
        .iter()
        .any(|magic| bytes.starts_with(magic))
        .then_some(bytes)
}

/// Every `*.pcap` and `*.pcapng` below the capture roots, plus every hex-encoded
/// capture, as root-relative paths with their bytes, sorted by path.
fn captures(repository: &Path) -> Vec<(String, Vec<u8>)> {
    fn walk(repository: &Path, relative: &str, found: &mut Vec<(String, Vec<u8>)>) {
        let directory = repository.join(relative);
        let entries = std::fs::read_dir(&directory)
            .unwrap_or_else(|error| panic!("{}: {error}", directory.display()));
        for entry in entries {
            let entry = entry.expect("directory entry");
            let name = entry.file_name().into_string().expect("UTF-8 file name");
            let path = format!("{relative}/{name}");
            let read = || {
                std::fs::read(repository.join(&path))
                    .unwrap_or_else(|error| panic!("{path}: {error}"))
            };
            if entry.file_type().expect("file type").is_dir() {
                walk(repository, &path, found);
            } else if name.ends_with(".pcap") || name.ends_with(".pcapng") {
                let bytes = read();
                found.push((path, bytes));
            } else if name.ends_with(".hex") {
                let text = String::from_utf8(read()).expect("UTF-8 hex fixture");
                if let Some(bytes) = hex_capture(&text) {
                    found.push((path, bytes));
                }
            }
        }
    }
    let mut found = Vec::new();
    for root in CAPTURE_ROOTS {
        walk(repository, root, &mut found);
    }
    found.sort();
    found
}

pub(crate) fn stream_config(base: &Config) -> StreamConfig {
    let limits = &base.limits;
    let defaults = StreamConfig::default();
    let tunnels = base.tunnels.expect("the parity snapshot decodes tunnels");
    StreamConfig {
        base: Config {
            tunnels: None,
            ..base.clone()
        },
        max_tunnel_depth: tunnels.max_depth,
        max_tunnel_contexts: tunnels.max_contexts,
        max_active_keys: 65_536,
        max_active_payload: limits.max_retained_payload,
        window_payload: limits.max_stream_span,
        window_packets: limits.max_segments_per_flow,
        idle_frames: u64::MAX,
        fragment_payload: limits.max_retained_payload,
        max_plugin_bytes: limits.max_application_bytes,
        max_plugin_events: limits.max_protocol_messages,
        max_probe_bytes: 4096,
        max_source_bytes: limits.max_input_bytes as u64,
        include_payload: false,
        allow_port_hints: true,
        ..defaults
    }
}

#[test]
fn engines_differ_only_where_the_allowlist_says() {
    let captures = captures(&repository());
    assert!(
        !captures.is_empty(),
        "no capture found below {CAPTURE_ROOTS:?}"
    );
    let rows = allowlist::rows();
    let mut matched: Vec<BTreeSet<&str>> = vec![BTreeSet::new(); rows.len()];
    // Differences the table does not accept, grouped by facet and the two values, with
    // the captures, the number of subjects and the reason.
    let mut unlisted: Vec<(diff::Difference, BTreeSet<&str>, usize, String)> = Vec::new();
    let mut problems = Vec::new();
    // Facet -> (snapshot facts, stream facts, differing subjects) over all captures.
    let mut population: BTreeMap<Facet, (usize, usize, usize)> = BTreeMap::new();
    let mut subjects = 0;
    let base = Config {
        tunnels: Some(Tunnels::default()),
        ..Config::default()
    };
    let stream_options = stream_config(&base);
    for (capture, bytes) in &captures {
        let snapshot = snapshot::reduce(bytes, &base);
        let stream = stream::reduce(bytes, &stream_options);
        for (facet, _) in snapshot.keys() {
            population.entry(*facet).or_default().0 += 1;
        }
        for (facet, _) in stream.keys() {
            population.entry(*facet).or_default().1 += 1;
        }
        let comparison = diff::compare(&snapshot, &stream);
        println!(
            "parity: {capture}: {} subjects, {} differ",
            comparison.subjects,
            comparison.differences.len()
        );
        subjects += comparison.subjects;
        for difference in comparison.differences {
            population.entry(difference.facet).or_default().2 += 1;
            match allowlist::explain(&rows, capture, &difference) {
                Ok(accepting) => {
                    for row in accepting {
                        matched[row].insert(capture);
                    }
                }
                Err(reason) => {
                    let group = unlisted.iter_mut().find(|(seen, _, _, _)| {
                        seen.facet == difference.facet
                            && seen.snapshot == difference.snapshot
                            && seen.stream == difference.stream
                    });
                    match group {
                        Some((_, captures, count, _)) => {
                            captures.insert(capture);
                            *count += 1;
                        }
                        None => unlisted.push((
                            difference,
                            BTreeSet::from([capture.as_str()]),
                            1,
                            reason,
                        )),
                    }
                }
            }
        }
    }

    println!(
        "parity: {} captures, {} facets, {subjects} subjects compared, {} allowlist rows",
        captures.len(),
        Facet::ALL.len(),
        rows.len()
    );
    for facet in Facet::ALL {
        let (snapshot, stream, differing) = population.get(&facet).copied().unwrap_or_default();
        println!(
            "parity: facet {facet:?}: snapshot {snapshot}, stream {stream}, {differing} differ"
        );
        if POPULATED_BY_BOTH.contains(&facet) && (snapshot == 0 || stream == 0) {
            problems.push(format!(
                "facet {facet:?} is no longer populated by both engines \
                 (snapshot {snapshot}, stream {stream})"
            ));
        }
    }
    for (index, (row, captures)) in rows.iter().zip(&matched).enumerate() {
        println!(
            "parity: row {index} {:?} {:?} in {} capture(s): {}",
            row.facets,
            row.class,
            captures.len(),
            row.note
        );
        let unmatched: Vec<&str> = if row.captures == ["*"] {
            Vec::from_iter(captures.is_empty().then_some("*"))
        } else {
            let named = row.captures.iter().copied();
            named.filter(|name| !captures.contains(name)).collect()
        };
        if !unmatched.is_empty() {
            problems.push(format!(
                "allowlist row {index} matches no difference any more in {unmatched:?}; \
                 remove it or those captures: {row:?}"
            ));
        }
    }
    for (difference, captures, count, reason) in &unlisted {
        problems.push(format!(
            "{reason} ({count} subject(s) in {captures:?}; first subject {:?}):\n  \
             facet    {:?}\n  snapshot {:?}\n  stream   {:?}",
            difference.subject, difference.facet, difference.snapshot, difference.stream
        ));
    }
    assert!(
        problems.is_empty(),
        "{} parity problem(s):\n{}",
        problems.len(),
        problems.join("\n")
    );
}

/// A SYN-anchored DNP3 request and response followed by payload that either of
/// two TCP generations could own (`tcp_generation_payload_uncertain`).
const DNP3_UNCERTAIN_PAYLOAD: &[&str] = &[
    "d4c3b2a1020004000000000000000000ffff00000100000000f15365000000003600000036000000",
    "020000000002020000000001080045000028000100004006f6cbc0000201c0000202a0284e200000",
    "03e80000000050028000b9ad000000f15365e8030000360000003600000002000000000202000000",
    "0001080045000028000100004006f6cbc0000202c00002014e20a02800001388000003e950128000",
    "a614000000f15365d007000036000000360000000200000000020200000000010800450000280001",
    "00004006f6cbc0000201c0000202a0284e20000003e90000138950108000a615000000f15365b80b",
    "00004a0000004a00000002000000000202000000000108004500003c000100004006f6b7c0000201",
    "c0000202a0284e20000003e9000013895018800051df000005640dc4020001005a4fc0c001010100",
    "000920d800f15365a00f00004e0000004e0000000200000000020200000000010800450000400001",
    "00004006f6b3c0000202c00002014e20a02800001389000003fd501880005c980000056411440100",
    "0200b73bc0c081000001010000094d03e89600f15365a00f00003600000036000000020000000002",
    "020000000001080045000028000100004006f6cbc0000202c00002014e20a028000013a100000000",
    "50048000a9f2000000f1536588130000360000003600000002000000000202000000000108004500",
    "0028000100004006f6cbc0000201c0000202a0284e20000003f40000000050028000b9a1000000f1",
    "5365701700004a0000004a00000002000000000202000000000108004500003c000100004006f6b7",
    "c0000201c0000202a0284e20000003f5000013945018800051c8000005640dc4020001005a4fc0c0",
    "01010100000920d8",
];

/// [`DNP3_UNCERTAIN_PAYLOAD`] with a response that acknowledges only a part of the request. It
/// was sent before the request had arrived, so it answers another one.
fn dnp3_too_early_response() -> Vec<u8> {
    let mut bytes = hex_bytes(DNP3_UNCERTAIN_PAYLOAD);
    let numbers = hex_bytes(&["00001389000003fd501880005c98"]);
    let at = bytes.windows(numbers.len()).position(|w| w == numbers);
    let at = at.expect("the response's sequence number");
    bytes[at..at + numbers.len()].copy_from_slice(&hex_bytes(&["00001389000003f5501880005ca0"]));
    bytes
}

/// A DNP3 response and its confirmation without the connection's SYN.
const DNP3_MIDSTREAM_CONFIRMATION: &[&str] = &[
    "d4c3b2a1020004000000000000000000ffff00000100000004000000000000004700000047000000",
    "02000000000202000000000108004500003900044000400626b90a0000020a0000014e209c400000",
    "07d1000003e950182000d61a000005640a44010000046788c0e581000068f5050000000000000045",
    "0000004500000002000000000202000000000108004500003700054000400626ba0a0000010a0000",
    "029c404e20000003e9000007e25018200010cd0000056408c4000401009a19c0c500b70a",
];

fn hex_bytes(lines: &[&str]) -> Vec<u8> {
    let text = lines.concat();
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

/// `dnp3_tcp.pcap` with frame 7 stamped at frame 3's time: a capture clock
/// reversal inside the flow.
fn dnp3_clock_reversal(repository: &Path) -> Vec<u8> {
    let mut bytes =
        std::fs::read(repository.join("crates/snapshot/tests/fixtures/dnp3_tcp.pcap")).unwrap();
    let mut records = Vec::new();
    let mut at = 24;
    while at < bytes.len() {
        records.push(at);
        at += 16 + u32::from_le_bytes(bytes[at + 8..at + 12].try_into().unwrap()) as usize;
    }
    let (third, seventh) = (records[2], records[6]);
    let stamp = bytes[third..third + 8].to_vec();
    bytes[seventh..seventh + 8].copy_from_slice(&stamp);
    bytes
}

/// One Modbus connection whose client gives every request the identifier 7, or
/// each its own. `back` is the frame stamped before the first one. With `swapped`, the
/// capture holds each response just before its request.
fn modbus_polls(reused: bool, handshake: bool, back: Option<usize>, swapped: bool) -> Vec<u8> {
    use pcap_evidence_testkit::{
        modbus::adu,
        tiny_capture::{capture, tcp},
    };
    let mut frames = vec![tcp(false, 100, 0, 2, &[]), tcp(true, 500, 101, 0x12, &[])];
    if !handshake {
        frames.clear();
    }
    let (mut client, mut server) = (101, 501);
    for poll in 0..3u8 {
        let id = if reused { 7 } else { u16::from(poll) };
        let request = adu(id, 1, &[3, 0, 100, 0, 1]);
        let response = adu(id, 1, &[3, 2, 0, poll]);
        frames.push(tcp(false, client, server, 0x18, &request));
        client += request.len() as u32;
        frames.push(tcp(true, server, client, 0x18, &response));
        server += response.len() as u32;
        if swapped {
            let last = frames.len() - 1;
            frames.swap(last - 1, last);
        }
    }
    let mut bytes = capture(&frames);
    if let Some(back) = back {
        let at = capture(&frames[..back]).len();
        bytes[at..at + 8].fill(0);
    }
    bytes
}

#[test]
fn both_engines_pair_modbus_by_order_only_when_the_identifier_is_reused() {
    let base = Config {
        tunnels: Some(Tunnels::default()),
        modbus_ports: vec![2000],
        ..Config::default()
    };
    let stream_options = stream_config(&base);
    let rows = allowlist::rows();
    const UNIQUE: &str = "matching_identifiers_not_causality";
    for (reused, handshake, back, swapped, reason) in [
        (false, true, None, false, UNIQUE),
        (true, true, None, false, "matched_by_order"),
        (
            true,
            false,
            None,
            false,
            "matched_by_order_unverified_boundary",
        ),
        // What the packets acknowledge shows the order, also if the clock ran backwards or the
        // capture holds a request after its response. But the second response is so early that
        // the clock was set back, and it can be from another connection.
        (false, true, Some(5), false, UNIQUE),
        (true, true, Some(5), false, "matched_by_order"),
        (false, true, None, true, UNIQUE),
        (false, false, None, true, "candidate_unverified_boundary"),
        (true, true, None, true, "matched_by_order"),
        (
            true,
            false,
            None,
            true,
            "matched_by_order_unverified_boundary",
        ),
    ] {
        let bytes = modbus_polls(reused, handshake, back, swapped);
        let name =
            format!("reused {reused}, handshake {handshake}, back {back:?}, swapped {swapped}");
        let analysis = pcap_evidence::engine::analyze(&bytes, base.clone()).unwrap();
        let reasons: Vec<_> = analysis
            .transactions
            .iter()
            .map(|t| t.verdict.reason())
            .collect();
        let second = back.map_or(reason, |_| "response_time_before_request");
        assert_eq!(reasons, [reason, second, reason], "{name}");
        let comparison = diff::compare(
            &snapshot::reduce(&bytes, &base),
            &stream::reduce(&bytes, &stream_options),
        );
        assert!(comparison.subjects > 0, "{name}: nothing compared");
        for difference in comparison.differences {
            assert!(
                allowlist::explain(&rows, "modbus_polls", &difference).is_ok(),
                "{name}: {difference:?}"
            );
        }
    }
}

/// Review reproductions outside the fixture corpus: both engines reach the same
/// verdicts under the same names.
#[test]
fn review_reproductions_differ_only_where_the_allowlist_says() {
    let repository = repository();
    let base = Config {
        tunnels: Some(Tunnels::default()),
        ..Config::default()
    };
    let stream_options = stream_config(&base);
    let rows = allowlist::rows();
    let cases = [
        ("dnp3_uncertain_payload", hex_bytes(DNP3_UNCERTAIN_PAYLOAD)),
        (
            "dnp3_midstream_confirmation",
            hex_bytes(DNP3_MIDSTREAM_CONFIRMATION),
        ),
        ("dnp3_clock_reversal", dnp3_clock_reversal(&repository)),
        ("dnp3_too_early_response", dnp3_too_early_response()),
    ];
    for (name, bytes) in &cases {
        let snapshot = snapshot::reduce(bytes, &base);
        let stream = stream::reduce(bytes, &stream_options);
        let comparison = diff::compare(&snapshot, &stream);
        assert!(comparison.subjects > 0, "{name}: nothing compared");
        for difference in comparison.differences {
            assert!(
                allowlist::explain(&rows, name, &difference).is_ok(),
                "{name}: {difference:?}"
            );
        }
    }
    // The verdicts themselves.
    let verdicts = |bytes: &[u8]| {
        let analysis = pcap_evidence::engine::analyze(bytes, base.clone()).unwrap();
        let transactions: Vec<_> = analysis
            .transactions
            .iter()
            .map(|t| t.verdict.reason())
            .collect();
        let confirmations: Vec<_> = analysis
            .dnp3_confirmation_candidates
            .iter()
            .map(|c| c.verdict.reason())
            .collect();
        (transactions, confirmations)
    };
    assert_eq!(verdicts(&cases[0].1).0, ["candidate_unverified_boundary"]);
    assert_eq!(verdicts(&cases[1].1).1, ["unverified_stream_boundary"]);
    // The times say nothing about what a response is to.
    assert_eq!(
        verdicts(&cases[2].1).0,
        ["no_request_required", "matching_identifiers_not_causality"]
    );
    assert_eq!(
        verdicts(&cases[3].1).0,
        [
            "request_may_lie_in_transport_loss",
            "response_may_lie_in_transport_loss"
        ]
    );
}
