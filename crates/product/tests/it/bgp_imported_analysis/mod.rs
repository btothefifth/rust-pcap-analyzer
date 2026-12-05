//! Source-built imported analysis regressions with independent wire witnesses.
use pcap_evidence_bgp::{
    import::bmp::container::{BmpLimits, BmpSource},
    import::mrt::container::{MrtLimits, MrtSource},
    persisted::{analysis::ExpectationProfile, Query, VerifiedStore},
    session::observer::SourcePartition,
    store::bmp_blob as bgp_bmp_store,
    store::mrt_blob::{self as bgp_mrt_store, MrtReplayOptions},
    wire::PeerRelationship,
};
use pcap_evidence_core::depth::Limits;
use pcap_evidence_testkit::bgp::{
    self as wire, as_path_segment, attribute, bmp as bmp_wire, mrt as mrt_wire, Open,
};
use pcap_evidence_testkit::{
    cli as runner,
    json::{self, Value},
    scratch,
    scratch::Scratch,
};
use std::{
    collections::BTreeSet,
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Fixture {
    root: Scratch,
    path: PathBuf,
    store: VerifiedStore,
}
fn open(asn: u16, id: u8) -> Vec<u8> {
    Open::new(asn, [192, 0, 2, id]).message()
}
/// ORIGIN, AS_PATH 65001 in `width` octets, NEXT_HOP 192.0.2.9, LOCAL_PREF 100;
/// NLRI 203.0.113.0/24.
fn update(width: usize) -> Vec<u8> {
    let attributes = [
        attribute(0x40, wire::ORIGIN, &[0]),
        attribute(
            0x40,
            wire::AS_PATH,
            &as_path_segment(wire::AS_SEQUENCE, width != 2, &[65001]),
        ),
        attribute(0x40, wire::NEXT_HOP, &[192, 0, 2, 9]),
        attribute(0x40, wire::LOCAL_PREF, &100u32.to_be_bytes()),
    ]
    .concat();
    wire::update(&[], &attributes, &wire::prefix(24, &[203, 0, 113]))
}
fn bmp(kind: u8, body: &[u8]) -> Vec<u8> {
    bmp_wire::message(kind, body)
}
/// Peer 192.0.2.`id`, AS 65001, BGP ID 192.0.2.`id`, `flags`, 100.000000 s.
fn peer_header(id: u8, flags: u8) -> bmp_wire::PeerHeader {
    bmp_wire::PeerHeader::ipv4([192, 0, 2, id], 65001, [192, 0, 2, id])
        .flags(flags)
        .time(100, 0)
}
fn peer(id: u8, flags: u8) -> Vec<u8> {
    peer_header(id, flags).bytes()
}
fn up(id: u8) -> Vec<u8> {
    bmp_wire::PeerUp {
        local_address: bmp_wire::mapped([192, 0, 2, 254]),
        local_port: 179,
        remote_port: 40000,
        sent_open: open(65000, 254),
        received_open: open(65001, id),
        information: Vec::new(),
    }
    .message(&peer_header(id, 0))
}
fn rm(id: u8, flags: u8) -> Vec<u8> {
    bmp_wire::route_monitoring(&peer_header(id, flags), &update(4))
}
fn bmp_bytes(routes: bool, gap: bool, after: bool, recovery: bool) -> (Vec<u8>, usize, usize) {
    let mut b = up(1);
    if !routes {
        return (b, 0, 0);
    }
    b.extend(rm(1, 0));
    b.extend(rm(1, 0x40));
    b.extend(up(2));
    b.extend(rm(2, 0));
    let start = b.len();
    if gap {
        b.extend(bmp(0, &peer(1, 0)));
    }
    let end = b.len();
    if after {
        b.extend(rm(1, 0));
        b.extend(rm(1, 0x40));
        b.extend(rm(2, 0));
    }
    if recovery {
        b.extend(up(1));
        b.extend(rm(1, 0));
        b.extend(rm(1, 0x40));
    }
    (b, start, end)
}
/// A BGP4MP record at 100 s: peer AS 65001 at 192.0.2.1, local AS 65000 at 192.0.2.254,
/// interface 7, then `payload` as given (FSM states or a BGP message).
fn mrt(sub: u16, payload: &[u8]) -> Vec<u8> {
    let header =
        mrt_wire::Bgp4mp::ipv4(65001, 65000, [192, 0, 2, 1], [192, 0, 2, 254]).interface(7);
    mrt_wire::record(100, mrt_wire::BGP4MP, sub, &header.message(payload))
}
fn mrt_bytes(gap: bool, reset: bool) -> Vec<u8> {
    let mut b = [
        mrt(0, &[0, 3, 0, 4]),
        mrt(1, &open(65001, 1)),
        mrt(6, &open(65000, 254)),
        mrt(0, &[0, 4, 0, 5]),
        mrt(0, &[0, 5, 0, 6]),
        mrt(1, &update(2)),
        mrt(6, &update(2)),
    ]
    .concat();
    if gap {
        b.extend(mrt(1, &[]));
    }
    if reset {
        b.extend(mrt(0, &[0, 6, 0, 1]));
    }
    b
}
fn fixture(format: &str, bytes: &[u8], checkpoint: &str) -> Fixture {
    fixture_labeled(format, bytes, "source-a", checkpoint)
}
fn fixture_labeled(format: &str, bytes: &[u8], source: &str, checkpoint: &str) -> Fixture {
    fixture_labeled_with_limits(format, bytes, source, checkpoint, Limits::default())
}
fn fixture_labeled_with_limits(
    format: &str,
    bytes: &[u8],
    source: &str,
    checkpoint: &str,
    limits: Limits,
) -> Fixture {
    let root = scratch!("bgp-imported-analysis");
    let path = root.join("source.store");
    let options = MrtReplayOptions {
        peer_relationship: Some(PeerRelationship::Internal),
        ..Default::default()
    };
    if format == "bmp" {
        bgp_bmp_store::create_with_options(
            &path,
            bytes,
            BmpSource {
                source_id: source.into(),
                checkpoint_id: checkpoint.into(),
            },
            1_048_576,
            BmpLimits::default(),
            limits.clone(),
            bgp_bmp_store::BmpReplayOptions {
                peer_relationship: options.peer_relationship,
            },
        )
        .unwrap();
    } else {
        bgp_mrt_store::create_with_options(
            &path,
            bytes,
            MrtSource {
                source_id: source.into(),
                checkpoint_id: checkpoint.into(),
            },
            1_048_576,
            MrtLimits::default(),
            limits.clone(),
            options,
        )
        .unwrap();
    }
    let store =
        VerifiedStore::load(&path, 1_048_576, MrtLimits::default(), limits, options).unwrap();
    Fixture { root, path, store }
}
fn profile(store: &VerifiedStore, session: &str, prefix: &str, presence: &str) -> String {
    let o = store
        .observations()
        .iter()
        .find(|o| !o.routes().is_empty() && o.source().session.as_deref() == Some(session))
        .unwrap();
    let c = o.import_context().unwrap();
    let partition = SourcePartition::from_import_context(c, &Limits::default()).unwrap();
    format!("schema=pcap-evidence.bgp.expectation-profile.v1\nprovenance=source-built-fixture\ntime_basis=source_occurrence_order\ncoverage=caller_declared_complete\nexpectation=row|{presence}|{}|{}|{}|{}|{}|{}|{}|absent|1|1|{prefix}|absent|origin:65001|unknown|unknown|unknown|unknown\n",c.source_id,partition.partition_id,c.session,c.generation,c.direction.map_or_else(||"absent".into(),|d|d.to_string()),c.peer.as_deref().unwrap_or("absent"),c.checkpoint_id)
}
fn changes(f: &Fixture, q: &Query) -> String {
    f.store.changes(q, &Limits::default()).unwrap()
}
/// Events whose `native_continuity` is truthy must exist exactly when `expected`,
/// and every one stays within source-a/checkpoint-a and `peer`.
fn assert_continuity_effects(output: &str, expected: bool, peer: &str) {
    let d = json::document(output);
    let effects: Vec<&Value> = d
        .array_at("events")
        .iter()
        .filter(|e| e.member("native_continuity").is_some_and(Value::truthy))
        .collect();
    assert_eq!(!effects.is_empty(), expected, "{output}");
    assert!(effects
        .iter()
        .all(|e| e.at("source_id") == "source-a" && e.at("checkpoint_id") == "checkpoint-a"));
    assert!(effects
        .iter()
        .flat_map(|e| e.array_at("native_continuity"))
        .all(|x| x.at("source_id") == "source-a" && x.at("peer") == peer));
}
/// Every value counts once toward `.0`; `.1` totals the arrays held by members
/// called `spans`, `packets`, `provenance` or `ranges`, at any depth.
fn census(value: &Value) -> (usize, usize) {
    let mut nodes = 1;
    let mut spans = 0;
    let mut visit = |item: &Value, carried: usize| {
        let (n, s) = census(item);
        nodes += n;
        spans += s + carried;
    };
    match value {
        Value::Array(items) => items.iter().for_each(|item| visit(item, 0)),
        Value::Object(members) => {
            for (name, item) in members {
                let carried = match item {
                    Value::Array(items)
                        if ["spans", "packets", "provenance", "ranges"]
                            .contains(&name.as_str()) =>
                    {
                        items.len()
                    }
                    _ => 0,
                };
                visit(item, carried);
            }
        }
        _ => {}
    }
    (nodes, spans)
}
fn expect(f: &Fixture, session: &str, prefix: &str, presence: &str, status: &str) {
    let text = profile(&f.store, session, prefix, presence);
    let p = ExpectationProfile::parse(text.as_bytes(), &Limits::default()).unwrap();
    let out = f.store.expectations(&p, &Limits::default()).unwrap();
    let context = f
        .store
        .observations()
        .iter()
        .find(|o| o.source().session.as_deref() == Some(session))
        .unwrap()
        .import_context()
        .unwrap();
    let d = json::document(&out);
    let r = d.array_at("results");
    assert_eq!(r.len(), 1, "{out}");
    let r = &r[0];
    assert_eq!(r.at("id"), "row", "{out}");
    assert_eq!(r.at("status"), status, "{out}");
    assert_eq!(r.at("scope.session"), session, "{out}");
    assert_eq!(r.at("scope.prefix"), prefix, "{out}");
    assert_eq!(r.at("scope.source_id"), context.source_id.as_str(), "{out}");
    assert_eq!(
        r.at("scope.checkpoint_id"),
        context.checkpoint_id.as_str(),
        "{out}"
    );
    assert!(r.at("scope.captured_lifecycle").is_null(), "{out}");
}
fn cli(f: &Fixture, command: &str, extra: &[&str]) -> String {
    cli_with_relationship(f, command, extra, Some("internal"))
}
fn cli_with_relationship(
    f: &Fixture,
    command: &str,
    extra: &[&str],
    relationship: Option<&str>,
) -> String {
    let out = f.root.join(format!(
        "{command}-{}.json",
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let mut args = vec!["bgp", command, f.path.to_str().unwrap()];
    if let Some(relationship) = relationship {
        args.extend(["--peer-relationship", relationship]);
    }
    args.extend(["--output", out.to_str().unwrap()]);
    args.extend(extra);
    runner::run(env!("CARGO_BIN_EXE_pcap-depth"), &args).expect_success();
    fs::read_to_string(out).unwrap()
}
fn mrt_boundary_witness(gap: bool, reset: bool) {
    let f = fixture("mrt", &mrt_bytes(gap, reset), "checkpoint-a");
    let session = f
        .store
        .observations()
        .iter()
        .find(|o| !o.routes().is_empty())
        .unwrap()
        .source()
        .session
        .clone()
        .unwrap();
    expect(&f, &session, "198.51.100.0/24", "absent", "unresolved");
    expect(&f, &session, "203.0.113.0/24", "present", "supported");
    let out = f
        .store
        .changes(
            &Query {
                session: Some(session),
                generation: Some(0),
                direction: Some(0),
                ..Query::default()
            },
            &Limits::default(),
        )
        .unwrap();
    assert!(
        out.contains("source_metadata_or_boundary_no_route_action"),
        "{out}"
    );
}

fn encode_optional_text(value: &str) -> String {
    let mut out = String::from("text:");
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}
fn v2_profile(text: &str) -> String {
    text.lines()
        .map(|line| {
            if line.starts_with("schema=") {
                return "schema=pcap-evidence.bgp.expectation-profile.v2".into();
            }
            if let Some(row) = line.strip_prefix("expectation=") {
                let mut fields: Vec<String> = row.split('|').map(String::from).collect();
                for i in [2, 4] {
                    fields[i] = encode_optional_text(&fields[i]);
                }
                for i in [7, 8] {
                    fields[i] = if fields[i] == "absent" {
                        "none".into()
                    } else {
                        encode_optional_text(&fields[i])
                    };
                }
                return format!("expectation={}", fields.join("|"));
            }
            line.to_string()
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n"
}
fn checkpoint_profile(f: &Fixture, checkpoint: &str, prefix: &str, presence: &str) -> String {
    // Build the ordinary profile using the same exact native partition, then
    // independently encode the optional labels for the actual checkpoint.
    let o = f
        .store
        .observations()
        .iter()
        .find(|o| !o.routes().is_empty() && o.source().session.as_deref() == Some("bmp:0:pre"))
        .unwrap();
    let c = o.import_context().unwrap();
    let p = SourcePartition::from_import_context(c, &Limits::default()).unwrap();
    format!("schema=pcap-evidence.bgp.expectation-profile.v2\nprovenance=source-built-fixture\ntime_basis=source_occurrence_order\ncoverage=caller_declared_complete\nexpectation=row|{presence}|{}|{}|{}|{}|0|{}|{}|absent|1|1|{prefix}|absent|origin:65001|unknown|unknown|unknown|unknown\n",
        encode_optional_text(&c.source_id),p.partition_id,encode_optional_text(&c.session),c.generation,encode_optional_text(c.peer.as_ref().unwrap()),encode_optional_text(checkpoint))
}

mod change_classification;
mod continuity_boundaries;
mod output_limits;
mod profile_labels;
