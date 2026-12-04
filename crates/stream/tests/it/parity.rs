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
const POPULATED_BY_BOTH: [Facet; 21] = [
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

fn stream_config(base: &Config) -> StreamConfig {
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
