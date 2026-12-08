//! Finite synthetic witnesses through sealed replay and the public consumers.
//! Expected relations/statuses come from independently authored wire inputs.
use pcap_evidence_bgp::{
    analysis::association::*,
    import::bmp::container::{BmpLimits, BmpSource},
    import::mrt::container::{MrtLimits, MrtSource},
    model::source::ImportedSourceEventKind,
    persisted::{AttributeScope, PolicyProfile, Query, VerifiedStore},
    pipeline::captured::CapturedSessionPipeline,
    rib::adj_rib_in::VersionDisposition,
    store::bmp_blob as bgp_bmp_store,
    store::captured::{self as bgp_store, JournalWriter},
    store::mrt_blob::{self as bgp_mrt_store, MrtReplayOptions},
    wire::PcapMetadata,
};
use pcap_evidence_core::depth::Limits;
use pcap_evidence_core::json::Integer;
use pcap_evidence_core::{
    json::Json,
    provenance::{EvidenceBytes, PacketId},
    sha256, ErrorCode,
};
use pcap_evidence_testkit::bgp::{
    self, as_path_segment, attribute, bmp, mrt, prefix, Open, AS_PATH, AS_SEQUENCE, KEEPALIVE,
    MP_REACH_NLRI, MULTI_EXIT_DISC, NEXT_HOP, ORIGIN,
};
use pcap_evidence_testkit::json::{self, Value};
use pcap_evidence_testkit::scratch;
use std::{collections::BTreeSet, fs, path::Path};
fn limits() -> Limits {
    Limits {
        fields: 65536,
        work: 32 * 1024 * 1024,
        retained_bytes: 32 * 1024 * 1024,
        ..Limits::default()
    }
}
fn wire(med: u32, opaque: bool) -> Vec<u8> {
    wire_nlri(med, opaque, &prefix(24, &[203, 0, 113]))
}
/// [`wire`]'s attributes announcing `nlri` (encoded prefixes) instead.
fn wire_nlri(med: u32, opaque: bool, nlri: &[u8]) -> Vec<u8> {
    let mut attrs = [
        attribute(0x40, ORIGIN, &[0]),
        attribute(
            0x40,
            AS_PATH,
            &as_path_segment(AS_SEQUENCE, false, &[65001]),
        ),
        attribute(0x40, NEXT_HOP, &[192, 0, 2, 9]),
        attribute(0x80, MULTI_EXIT_DISC, &med.to_be_bytes()),
    ]
    .concat();
    if opaque {
        attrs.extend(attribute(0x80, 99, &[7]));
    }
    bgp::update(&[], &attrs, nlri)
}
/// The OPEN both directions exchange: AS 65001, hold 90, no parameters.
fn open_message(identifier: u8) -> Vec<u8> {
    Open::new(65001, [192, 0, 2, identifier]).message()
}
fn send(
    w: &mut JournalWriter,
    ns: [u8; 32],
    session: u64,
    frame: u64,
    label: &str,
    bytes: Vec<u8>,
) {
    let e = EvidenceBytes::from_packet(
        &bytes,
        PacketId {
            capture: ns,
            frame,
            record_offset: frame * 100,
        },
        0,
    );
    w.message(
        session,
        &e,
        &PcapMetadata {
            source_id: "capture".into(),
            record_id: label.into(),
            observed_at_ns: Some(frame as i64),
            session: Some(session),
            direction: Some(0),
            peer: Some(format!("192.0.2.{session}")),
            local: Some("192.0.2.254".into()),
        },
    )
    .unwrap();
}
fn opens(w: &mut JournalWriter, ns: [u8; 32], session: u64, base: u64) {
    for d in [0u8, 1] {
        let b = open_message(d + 1);
        let e = EvidenceBytes::from_packet(
            &b,
            PacketId {
                capture: ns,
                frame: base + u64::from(d),
                record_offset: (base + u64::from(d)) * 100,
            },
            0,
        );
        w.message(
            session,
            &e,
            &PcapMetadata {
                source_id: "capture".into(),
                record_id: format!("open-{base}-{d}"),
                observed_at_ns: Some(base as i64),
                session: Some(session),
                direction: Some(d),
                peer: Some(format!("192.0.2.{session}")),
                local: Some("192.0.2.254".into()),
            },
        )
        .unwrap();
    }
}
fn writer(path: &Path, ns: [u8; 32]) -> JournalWriter {
    JournalWriter::create(path, "capture".into(), ns, 1024 * 1024, limits()).unwrap()
}
fn load(path: &Path) -> VerifiedStore {
    VerifiedStore::load(
        path,
        1024 * 1024,
        MrtLimits::default(),
        limits(),
        MrtReplayOptions::default(),
    )
    .unwrap()
}
fn get<'a>(v: &'a Json, k: &str) -> &'a Json {
    let Json::Object(f) = v else {
        panic!("object required")
    };
    &f.iter().find(|(n, _)| *n == k).unwrap().1
}
/// A member that must hold a JSON integer or a decimal string holding one.
#[track_caller]
fn int_at(value: &Value, path: &str) -> i128 {
    let found = value.at(path);
    // A wide or signed integer is a decimal string under the v2 rule.
    found
        .as_str()
        .and_then(|text| text.parse().ok().filter(|n: &i128| n.to_string() == text))
        .unwrap_or_else(|| panic!("{path} is not a decimal string: {found}"))
}
/// How many distinct JSON values `values` holds.
fn distinct<'a>(values: impl IntoIterator<Item = &'a Value>) -> usize {
    values
        .into_iter()
        .map(Value::to_string)
        .collect::<BTreeSet<_>>()
        .len()
}
/// The route whose prefix is `wanted`; panics if there is none.
#[track_caller]
fn route<'a>(x: &'a Value, wanted: &str) -> &'a Value {
    x.array_at("routes")
        .iter()
        .find(|r| r.at("prefix") == wanted)
        .unwrap_or_else(|| panic!("no route for {wanted}"))
}
/// Every occurrence reference under `routes` (or, without them, `alternatives`).
fn occurrence_refs(x: &Value) -> Vec<&Value> {
    let rows = x
        .member("routes")
        .or_else(|| x.member("alternatives"))
        .map_or(&[][..], |rows| rows.as_array().expect("rows are an array"));
    rows.iter()
        .flat_map(|r| r.array_at("version_occurrences"))
        .flat_map(|v| v.array_at("occurrences"))
        .collect()
}
/// Pins `output` as `tests/fixtures/schema_samples/<name>.json`.
/// `tools/tests/test_product_schemas.py` validates every occurrence reference in
/// the pinned samples against `docs/schemas/bgp.route-occurrence-reference.schema.json`;
/// pinning keeps that validation on exactly these outputs. Set
/// `UPDATE_SCHEMA_SAMPLES=1` to rewrite the samples after an intended output change.
#[track_caller]
fn schema_sample(name: &str, output: &str) {
    assert!(
        !occurrence_refs(&json::document(output)).is_empty(),
        "{name} has no occurrence references"
    );
    pin_sample(&format!("{name}.json"), output);
}
/// Pins `output` under `tests/fixtures/schema_samples/`, where
/// `tools/tests/test_product_schemas.py` validates it against its schema.
fn pin_sample(name: &str, output: &str) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/schema_samples")
        .join(name);
    if std::env::var("UPDATE_SCHEMA_SAMPLES").as_deref() == Ok("1") {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, output).unwrap();
    }
    let pinned = fs::read_to_string(&path).unwrap_or_default();
    assert!(
        pinned == output,
        "{} differs from this output; rerun with UPDATE_SCHEMA_SAMPLES=1 if intended",
        path.display()
    );
}
fn policy() -> Policy {
    Policy {
        policy_id: "finite-explicit".into(),
        session: DimensionRule::Ignore,
        generation: DimensionRule::Ignore,
        flow: DimensionRule::Ignore,
        direction: DirectionRule::Ignore,
        spatial: SpatialRule::EqualPrefix,
        time: TimePolicy::Ignore {
            reason: "explicitly_ignored_finite_test".into(),
        },
    }
}
fn single(path: &Path, n: u8, med: u32, opaque: bool) {
    let ns = [n; 32];
    let mut w = writer(path, ns);
    opens(&mut w, ns, 1, 100);
    send(&mut w, ns, 1, 1, "same-label", wire(med, opaque));
    w.seal().unwrap();
}

#[test]
fn accepted_versions_keep_exact_occurrences_across_reused_labels_and_lifecycles() {
    let s = scratch!("bgp-closure");
    let path = s.join("history");
    let ns = [10; 32];
    let mut w = writer(&path, ns);
    opens(&mut w, ns, 1, 100);
    send(&mut w, ns, 1, 1, "shared", wire(10, false));
    send(&mut w, ns, 1, 2, "changed", wire(20, false));
    w.end_session(1).unwrap();
    opens(&mut w, ns, 1, 200);
    send(&mut w, ns, 1, 3, "shared", wire(30, false));
    opens(&mut w, ns, 2, 300);
    send(&mut w, ns, 2, 4, "shared", wire(40, false));
    w.seal().unwrap();
    let store = load(&path);
    let versions = store.retained_route_versions().collect::<Vec<_>>();
    assert_eq!(versions.len(), 4);
    assert!(versions
        .iter()
        .any(|(_, _, v)| v.disposition == VersionDisposition::Replaced));
    let mut occurrence_ids = std::collections::BTreeSet::new();
    for (key, life, version) in &versions {
        assert_eq!(version.occurrences.len(), 1);
        let o = &version.occurrences[0];
        let observation = &store.observations()[o.observation_index];
        let route = &observation.routes()[o.route_index];
        assert_eq!(route.prefix(), &key.prefix);
        assert_eq!(
            observation.source().session.as_deref(),
            Some(key.scope.session.as_str())
        );
        assert_eq!(
            get(&o.occurrence_ref, "captured_lifecycle"),
            &life.unwrap().json()
        );
        assert_eq!(
            get(&o.occurrence_ref, "normalized_observation_sha256"),
            &sha256::hex(&observation.sha256()).into()
        );
        occurrence_ids.insert(get(&o.occurrence_ref, "source_occurrence_id").encode());
    }
    assert_eq!(occurrence_ids.len(), 4);
    let full = store.query_evidence(&Query::default(), &limits()).unwrap();
    let x = json::document(&full);
    assert_eq!(x.str_at("schema"), "pcap-evidence.bgp.persisted-query.v4");
    let refs: Vec<&Value> = x
        .array_at("routes")
        .iter()
        .flat_map(|r| r.array_at("version_occurrences"))
        .flat_map(|v| v.array_at("occurrences"))
        .collect();
    assert_eq!(refs.len(), 4);
    assert!(refs.iter().all(|o| {
        o.str_at("provenance.coordinate_system") == "captured_packet"
            && o.at("provenance.captured_evidence.spans").truthy()
    }));
    let clock = format!("capture:{}", "0a".repeat(32));
    assert!(refs.iter().all(|o| o.str_at("clock.clock_id") == clock));
}

#[test]
fn policy_preserves_withdrawn_and_superseded_exclusions_and_suppresses_historical_active() {
    let s = scratch!("bgp-closure");
    let path = s.join("history");
    let ns = [11; 32];
    let mut w = writer(&path, ns);
    opens(&mut w, ns, 1, 100);
    send(&mut w, ns, 1, 1, "active", wire(10, false));
    w.end_session(1).unwrap();
    opens(&mut w, ns, 1, 200);
    send(&mut w, ns, 1, 2, "before-withdraw", wire(20, false));
    let withdrawal = bgp::update(&prefix(24, &[203, 0, 113]), &[], &[]);
    send(&mut w, ns, 1, 3, "withdraw", withdrawal);
    w.end_session(1).unwrap();
    opens(&mut w, ns, 1, 300);
    send(&mut w, ns, 1, 4, "before-reset", wire(30, false));
    w.reset(1, "reset", "explicit-generation").unwrap();
    opens(&mut w, ns, 1, 400);
    send(&mut w, ns, 1, 5, "current", wire(40, false));
    w.seal().unwrap();
    let p=PolicyProfile::parse(b"schema=pcap-evidence.bgp.persisted-policy.v1\nprovenance=finite\ncomparison_context=finite\nmissing_local_preference=100\nmed_rule=skip\nage_rule=skip\n",&limits()).unwrap();
    let result = load(&path)
        .policy(&Query::default(), &p, &limits())
        .unwrap();
    let x = json::document(&result);
    let excluded: Vec<&Value> = x
        .array_at("policy_results")
        .iter()
        .flat_map(|p| p.array_at("excluded"))
        .collect();
    let statuses = excluded
        .iter()
        .map(|e| e.at("status").to_string())
        .collect::<BTreeSet<_>>();
    for status in ["withdrawn", "superseded", "unresolved"] {
        assert!(statuses.contains(&format!("{status:?}")), "{status}");
    }
    assert_eq!(
        x.array_at("alternatives").len() as i64
            - distinct(excluded.iter().map(|e| e.at("id"))) as i64,
        1
    );
}

#[test]
fn semantic_relation_is_separate_from_current_admission_and_keeps_source_occurrences() {
    let s = scratch!("bgp-closure");
    let a = s.join("a");
    let b = s.join("b");
    let c = s.join("c");
    let d = s.join("d");
    single(&a, 12, 10, false);
    single(&b, 13, 10, false);
    single(&c, 14, 20, false);
    single(&d, 15, 10, true);
    let left = load(&a);
    for (path, expected) in [(&b, "equal"), (&c, "distinct"), (&d, "unavailable")] {
        let right = load(path);
        let full = left
            .associate_evidence(&right, "explicit-shared", &policy(), &limits())
            .unwrap();
        let x = json::document(&full);
        let r = x.at("association_report");
        assert_eq!(r.str_at("schema"), "pcap-evidence.bgp.association.v7");
        let relations: Vec<&Value> = r
            .array_at("associations")
            .iter()
            .map(|a| a.at("semantic_relation"))
            .collect();
        assert_eq!(relations, [&Value::String(expected.into())]);
        assert_eq!(x.at("occurrences_merged"), &false);
        assert_eq!(r.at("best_path_selected"), &false);
        assert_eq!(r.at("source_authority_established"), &false);
        assert_eq!(r.array_at("route_evidence").len(), 1);
        assert_eq!(r.array_at("internal_evidence").len(), 1);
        let sides = r
            .array_at("selection_notes")
            .iter()
            .map(|n| n.at("witness.side").to_string())
            .collect::<BTreeSet<_>>();
        assert_eq!(
            sides,
            BTreeSet::from(["\"left\"".into(), "\"right\"".into()])
        );
    }
    let legacy = left
        .associate(&load(&b), "explicit-shared", &policy(), &limits())
        .unwrap();
    let x = json::document(&legacy);
    assert_eq!(
        x.str_at("association_report.schema"),
        "pcap-evidence.bgp.association.v6"
    );
    assert!(x
        .array_at("association_report.associations")
        .iter()
        .all(|a| a.member("semantic_relation").is_none()));
}

#[test]
fn route_free_and_rejected_container_notes_preserve_boundaries_without_routes() {
    let s = scratch!("bgp-closure");
    let a = s.join("a");
    let b = s.join("b");
    let ns = [16; 32];
    let mut w = writer(&a, ns);
    opens(&mut w, ns, 1, 100);
    w.gap(1, "gap", "source-gap").unwrap();
    w.reset(1, "reset", "source-reset").unwrap();
    // A KEEPALIVE declaring one body byte.
    let bad = bgp::message_with_length(KEEPALIVE, 20, &[0]);
    send(&mut w, ns, 1, 1, "rejected", bad);
    w.end_session(1).unwrap();
    w.clear().unwrap();
    w.seal().unwrap();
    let mut other = writer(&b, [17; 32]);
    opens(&mut other, [17; 32], 2, 200);
    other.seal().unwrap();
    let archive = bgp_store::replay(&a, 1024 * 1024, limits()).unwrap();
    assert_eq!(archive.source_events.len(), 5);
    let rejected = archive
        .source_events
        .iter()
        .find(|e| e.kind == bgp_store::CapturedSourceEventKind::RejectedContainer)
        .expect("the KEEPALIVE is a rejected container");
    let cause = rejected
        .cause
        .as_deref()
        .expect("a rejection names its cause");
    assert!(json::is_vocabulary(cause), "{cause}");
    assert!(archive
        .source_events
        .windows(2)
        .all(|v| v[0].source_record_index < v[1].source_record_index));
    assert!(archive
        .source_events
        .iter()
        .all(|e| e.source_start < e.source_end));
    let full = load(&a)
        .associate_evidence(&load(&b), "route-free", &policy(), &limits())
        .unwrap();
    let x = json::document(&full);
    let r = x.at("association_report");
    assert!(r.array_at("route_evidence").is_empty());
    assert!(r.array_at("internal_evidence").is_empty());
    let kinds = r
        .array_at("selection_notes")
        .iter()
        .map(|n| n.at("source_event_kind").to_string())
        .collect::<BTreeSet<_>>();
    for kind in [
        "open",
        "gap",
        "reset",
        "rejected_container",
        "end_session",
        "clear",
    ] {
        assert!(kinds.contains(&format!("{kind:?}")), "{kind}");
    }
    assert_eq!(r.at("associations[0].semantic_relation"), "unavailable");
    let mut exact = limits();
    exact.output_bytes = full.len();
    assert_eq!(
        load(&a)
            .associate_evidence(&load(&b), "route-free", &policy(), &exact)
            .unwrap(),
        full
    );
    exact.output_bytes -= 1;
    assert_eq!(
        load(&a)
            .associate_evidence(&load(&b), "route-free", &policy(), &exact)
            .unwrap_err()
            .code,
        ErrorCode::LimitExceeded
    );
    let mut low = limits();
    low.elements = 1;
    assert_eq!(
        load(&a)
            .associate_evidence(&load(&b), "route-free", &policy(), &low)
            .unwrap_err()
            .code,
        ErrorCode::LimitExceeded
    );
}

#[test]
fn imported_collector_refs_keep_source_ranges_and_exact_output_limit() {
    fn record(subtype: u16, body: &[u8]) -> Vec<u8> {
        mrt::record(12, mrt::TABLE_DUMP_V2, subtype, body)
    }
    let peers = mrt::peer_index_table(
        [192, 0, 2, 1],
        b"v",
        &[mrt::peer_entry(
            mrt::PEER_AS4,
            [192, 0, 2, 2],
            &[203, 0, 113, 9],
            65551,
        )],
    );
    let attrs = [
        attribute(0x40, ORIGIN, &[0]),
        attribute(0x40, AS_PATH, &as_path_segment(AS_SEQUENCE, true, &[65551])),
        attribute(0x40, NEXT_HOP, &[192, 0, 2, 9]),
    ]
    .concat();
    let rib = mrt::rib(
        7,
        &prefix(24, &[203, 0, 113]),
        &[mrt::rib_entry(0, 10, &attrs)],
    );
    let raw = [record(1, &peers), record(2, &rib)].concat();
    let s = scratch!("bgp-closure");
    let path = s.join("import");
    bgp_mrt_store::create(
        &path,
        &raw,
        MrtSource {
            source_id: "collector".into(),
            checkpoint_id: "checkpoint".into(),
        },
        1024 * 1024,
        MrtLimits::default(),
        limits(),
    )
    .unwrap();
    let store = load(&path);
    let full = store.query_evidence(&Query::default(), &limits()).unwrap();
    schema_sample("imported-collector-query", &full);
    let x = json::document(&full);
    let o = x.at("routes[0].version_occurrences[0].occurrences[0]");
    assert!(o.at("captured_lifecycle").is_null());
    assert_eq!(o.str_at("provenance.coordinate_system"), "source_relative");
    assert!(o.at("provenance.captured_evidence").is_null());
    assert!(o.at("provenance.import_context.provenance").truthy());
    assert!(o
        .array_at("provenance.import_context.provenance")
        .iter()
        .all(|s| int_at(s, "start") < int_at(s, "end")));
    let mut exact = limits();
    exact.output_bytes = full.len();
    assert_eq!(
        store.query_evidence(&Query::default(), &exact).unwrap(),
        full
    );
    exact.output_bytes -= 1;
    assert_eq!(
        store
            .query_evidence(&Query::default(), &exact)
            .unwrap_err()
            .code,
        ErrorCode::LimitExceeded
    );
}

#[test]
fn mixed_route_and_gap_association_keeps_boundary_scope_without_synthetic_withdrawal() {
    let s = scratch!("bgp-closure");
    let a = s.join("mixed-a");
    let b = s.join("mixed-b");
    let ns = [21; 32];
    let mut w = writer(&a, ns);
    opens(&mut w, ns, 1, 100);
    send(&mut w, ns, 1, 1, "route-before-gap", wire(10, false));
    w.gap(1, "gap-after-route", "exact-source-gap").unwrap();
    w.seal().unwrap();
    single(&b, 22, 10, false);
    let full = load(&a)
        .associate_evidence(&load(&b), "mixed", &policy(), &limits())
        .unwrap();
    let x = json::document(&full);
    let r = x.at("association_report");
    assert_eq!(r.array_at("route_evidence").len(), 1);
    assert_eq!(r.array_at("internal_evidence").len(), 1);
    assert!(r.array_at("selection_notes").iter().any(|n| {
        n.member("source_event_kind").is_some_and(|k| k == "gap") && n.at("witness.side") == "left"
    }));
    assert_eq!(r.at("associations[0].semantic_relation"), "equal");
    assert_eq!(x.at("occurrences_merged"), &false);
    assert!(!r.at("source_authority_established").truthy() && !r.at("best_path_selected").truthy());
}

#[test]
fn bmp_monitoring_container_never_claims_embedded_kind_without_bound_observation() {
    fn open(asn: u16, id: u8) -> Vec<u8> {
        Open::new(asn, [10, 0, 0, id]).message()
    }
    fn peer(seconds: u32) -> bmp::PeerHeader {
        bmp::PeerHeader::ipv4([192, 0, 2, 1], 65001, [10, 0, 0, 1])
            .flags(bmp::FLAG_TWO_OCTET_AS)
            .time(seconds, 7)
    }
    let up = bmp::PeerUp {
        local_address: bmp::mapped([192, 0, 2, 254]),
        local_port: 179,
        remote_port: 40000,
        sent_open: open(65000, 254),
        received_open: open(65001, 1),
        information: Vec::new(),
    }
    .message(&peer(100));
    let mut raw = up.clone();
    for (index, message) in [open(65001, 1), bgp::keepalive(), wire(10, false)]
        .into_iter()
        .enumerate()
    {
        raw.extend(bmp::route_monitoring(&peer(101 + index as u32), &message));
    }
    // Preserve the adverse OPEN/KEEPALIVE + quarantined UPDATE prefix.
    // A new verified PeerUp owns restoration of the reported context; the
    // same two-octet UPDATE then supplies the positive bound occurrence.
    raw.extend(up);
    raw.extend(bmp::route_monitoring(&peer(105), &wire(10, false)));
    let scratch = scratch!("bgp-closure");
    let path = scratch.join("monitoring");
    let archive = bgp_bmp_store::create(
        &path,
        &raw,
        BmpSource {
            source_id: "bmp-typed-events".into(),
            checkpoint_id: "checkpoint".into(),
        },
        1024 * 1024,
        BmpLimits::default(),
        limits(),
    )
    .unwrap();
    let replay = bgp_bmp_store::replay(&path, 1024 * 1024, BmpLimits::default(), limits()).unwrap();
    let full_output = archive.encoded_len_bounded(usize::MAX).unwrap();
    let unchanged_source = fs::read(&path).unwrap();
    let mut exact = limits();
    exact.output_bytes = full_output;
    let bounded =
        bgp_bmp_store::replay(&path, 1024 * 1024, BmpLimits::default(), exact.clone()).unwrap();
    assert_eq!(bounded.json(), archive.json());
    exact.output_bytes -= 1;
    assert_eq!(
        bgp_bmp_store::replay(&path, 1024 * 1024, BmpLimits::default(), exact)
            .err()
            .expect("one-below BMP output must be rejected")
            .code,
        ErrorCode::LimitExceeded
    );
    assert_eq!(fs::read(&path).unwrap(), unchanged_source);
    for archive in [&archive, &replay] {
        assert_eq!(
            get(archive.bmp_events[4].json(), "status"),
            &Json::from("reported_peer_up")
        );
        for ordinal in [1usize, 2, 3, 5] {
            let events: Vec<_> = archive
                .source_events
                .iter()
                .filter(|e| e.source_record_index == ordinal)
                .collect();
            let containers: Vec<_> = events
                .iter()
                .filter(|e| e.observation_index.is_none())
                .collect();
            assert_eq!(containers.len(), 1);
            let observations: Vec<_> = events
                .iter()
                .filter(|e| e.observation_index.is_some())
                .collect();
            match ordinal.cmp(&3) {
                std::cmp::Ordering::Less => {
                    // RouteMonitoring's declared grammar requires UPDATE. OPEN/KEEPALIVE
                    // containers are opaque rejected inputs, without invented observations.
                    assert_eq!(containers[0].kind, ImportedSourceEventKind::Opaque);
                    assert!(observations.is_empty());
                }
                std::cmp::Ordering::Equal => {
                    assert_eq!(containers[0].kind, ImportedSourceEventKind::SessionMetadata);
                    assert!(observations.is_empty());
                    assert_eq!(
                        get(archive.bmp_events[ordinal].json(), "status"),
                        &Json::from("quarantined_route_monitoring")
                    );
                    assert_eq!(
                        get(archive.bmp_events[ordinal].json(), "issues"),
                        &Json::array([Json::from("missing_unambiguous_reported_peer_up")])
                    );
                }
                std::cmp::Ordering::Greater => {
                    assert_eq!(containers[0].kind, ImportedSourceEventKind::SessionMetadata);
                    assert_eq!(observations.len(), 1);
                    assert_eq!(observations[0].kind, ImportedSourceEventKind::Update);
                    let observed = archive
                        .state
                        .observations()
                        .get(observations[0].observation_index.unwrap())
                        .unwrap();
                    assert_eq!(observations[0].context.as_ref(), observed.import_context());
                    assert_eq!(observed.routes().len(), 1);
                    assert_eq!(observed.routes()[0].prefix().address, "203.0.113.0");
                    assert_eq!(
                        get(archive.bmp_events[ordinal].json(), "status"),
                        &Json::from("decoded_route_monitoring_candidate")
                    );
                }
            }
            assert_eq!(
                events
                    .iter()
                    .filter(|e| e.kind == ImportedSourceEventKind::Update)
                    .count(),
                usize::from(ordinal == 5)
            );
        }
    }
}

#[test]
fn identical_attributes_under_conflicting_record_labels_keep_exact_version_occurrences() {
    let scratch = scratch!("bgp-closure");
    let path = scratch.join("conflicting-label");
    let ns = [23; 32];
    let mut w = writer(&path, ns);
    opens(&mut w, ns, 1, 100);
    send(&mut w, ns, 1, 1, "same-label", wire(10, false));
    let second = wire_nlri(
        10,
        false,
        &[prefix(24, &[203, 0, 113]), prefix(24, &[204, 0, 113])].concat(),
    );
    send(&mut w, ns, 1, 2, "same-label", second);
    send(&mut w, ns, 1, 3, "after-conflict", bgp::keepalive());
    opens(&mut w, ns, 2, 200);
    let sibling = wire_nlri(10, false, &prefix(24, &[205, 0, 113]));
    send(&mut w, ns, 2, 201, "sibling", sibling);
    w.seal().unwrap();
    let store = load(&path);
    assert!(store.captured_source_events().iter().any(|event| matches!(
        event.kind,
        bgp_store::CapturedSourceEventKind::RejectedContainer
    ) && event.record_id.as_deref()
        == Some("after-conflict")
        && event.scopes.iter().any(|scope| scope.session == 1)));
    let full = store.query_evidence(&Query::default(), &limits()).unwrap();
    let x = json::document(&full);
    let r = route(&x, "203.0.113.0/24");
    assert_eq!(r.str_at("status"), "unresolved");
    let v = r.array_at("version_occurrences");
    assert_eq!(v.len(), 2);
    let lengths = |path: &str| -> Vec<usize> { v.iter().map(|a| a.array_at(path).len()).collect() };
    assert_eq!(lengths("occurrences"), [1, 1]);
    assert_eq!(
        lengths("occurrences[0].normalized_observation.routes"),
        [1, 2]
    );
    assert_eq!(
        distinct(
            v.iter()
                .map(|a| a.at("occurrences[0].source_occurrence_id"))
        ),
        2
    );
    assert_eq!(
        distinct(
            v.iter()
                .map(|a| a.at("occurrences[0].normalized_observation_sha256"))
        ),
        2
    );
    let b = route(&x, "204.0.113.0/24");
    assert_eq!(b.array_at("version_occurrences").len(), 1);
    let v = b.at("version_occurrences[0]");
    assert_eq!(v.str_at("disposition"), "conflicting");
    assert_eq!(v.array_at("occurrences").len(), 1);
    let o = v.at("occurrences[0]");
    assert_eq!(o.at("route_index"), &json::dec(1));
    assert_eq!(o.at("native_origin.route_index"), &json::dec(1));
    assert_eq!(o.array_at("normalized_observation.routes").len(), 2);
    assert_eq!(route(&x, "205.0.113.0/24").str_at("status"), "active");
    assert_eq!(
        full,
        load(&path)
            .query_evidence(&Query::default(), &limits())
            .unwrap()
    );
    for version_index in 0..=1 {
        let query = Query {
            prefix: Some("203.0.113.0/24".into()),
            attribute_scope: Some(AttributeScope::AnyRetainedVersion),
            version_index: Some(version_index),
            ..Query::default()
        };
        let selected = store.query_evidence(&query, &limits()).unwrap();
        let x = json::document(&selected);
        let a = x.array_at("attribute_matches");
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].at("version_index"), &json::dec(version_index));
        let o = a[0].at("occurrence");
        assert_eq!(
            o.at("native_origin.version_index"),
            &json::dec(version_index)
        );
        assert_eq!(o.at("route_index"), &json::dec(0));
        assert_eq!(
            o.array_at("normalized_observation.routes").len(),
            version_index + 1
        );
    }
}

#[test]
fn repeated_source_occurrences_keep_one_native_version_and_exact_replay_origins() {
    for (name, second_frame, second_label, expected_origins) in [
        ("immutable", 1, "first", 1),
        ("native-replay", 2, "first", 2),
        ("repeat", 2, "second", 2),
    ] {
        let scratch = scratch!("bgp-closure");
        let path = scratch.join(name);
        let ns = [24; 32];
        let mut w = writer(&path, ns);
        opens(&mut w, ns, 1, 100);
        send(&mut w, ns, 1, 1, "first", wire(10, false));
        send(&mut w, ns, 1, second_frame, second_label, wire(10, false));
        w.seal().unwrap();
        let archive = bgp_store::replay(&path, 1024 * 1024, limits()).unwrap();
        // Actual sealed replay owns source/native/snapshot element admission.
        // Locate its finite exact boundary, then require the adjacent rejection.
        let mut below = 0usize;
        let mut admitted = limits().elements;
        while admitted - below > 1 {
            let mid = below + (admitted - below) / 2;
            let mut bounded = limits();
            bounded.elements = mid;
            match bgp_store::replay(&path, 1024 * 1024, bounded) {
                Ok(_) => admitted = mid,
                Err(error) => {
                    assert_eq!(error.code, ErrorCode::LimitExceeded);
                    below = mid;
                }
            }
        }
        let mut bounded = limits();
        bounded.elements = admitted;
        bgp_store::replay(&path, 1024 * 1024, bounded.clone()).unwrap();
        bounded.elements = admitted - 1;
        assert_eq!(
            bgp_store::replay(&path, 1024 * 1024, bounded)
                .unwrap_err()
                .code,
            ErrorCode::LimitExceeded
        );
        let entry = archive
            .route_entries
            .iter()
            .find(|e| e.key.prefix.address == "203.0.113.0")
            .unwrap();
        assert_eq!(
            entry.status,
            pcap_evidence_bgp::rib::adj_rib_in::RouteStatus::Active
        );
        assert_eq!(entry.versions.len(), 1);
        assert_eq!(entry.versions[0].occurrences.len(), expected_origins);
        let store = load(&path);
        let versions: Vec<_> = store.retained_route_versions().collect();
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].2.native_version_index, Some(0));
        assert_eq!(versions[0].2.occurrences.len(), 2);
        assert!(versions[0]
            .2
            .occurrences
            .iter()
            .all(|o| o.native_event_index.is_some()));
        let full = store.query_evidence(&Query::default(), &limits()).unwrap();
        assert_eq!(store.state_evidence(&limits()).unwrap(), full);
        let profile=PolicyProfile::parse(b"schema=pcap-evidence.bgp.persisted-policy.v1\nprovenance=finite\ncomparison_context=finite\nmissing_local_preference=100\nmed_rule=skip\nage_rule=skip\n",&limits()).unwrap();
        let policy_output = store
            .policy_evidence(&Query::default(), &profile, &limits())
            .unwrap();
        schema_sample(&format!("repeated-{name}-policy"), &policy_output);
        schema_sample(&format!("repeated-{name}-query"), &full);
        let mut exact = limits();
        exact.output_bytes = full.len();
        assert_eq!(
            store.query_evidence(&Query::default(), &exact).unwrap(),
            full
        );
        exact.output_bytes -= 1;
        assert_eq!(
            store
                .query_evidence(&Query::default(), &exact)
                .unwrap_err()
                .code,
            ErrorCode::LimitExceeded
        );
        let x = json::document(&full);
        let v = x.array_at("routes[0].version_occurrences");
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].at("native_version_index"), &json::dec(0));
        assert_eq!(
            v[0].str_at("origin_binding"),
            "verified_native_version_occurrences"
        );
        let o = v[0].array_at("occurrences");
        assert_eq!(o.len(), 2);
        assert_eq!(distinct(o.iter().map(|a| a.at("source_occurrence_id"))), 2);
        assert!(o.iter().all(|a| {
            a.at("schema") == "pcap-evidence.bgp.route-occurrence-reference.v4"
                && *a.at("native_origin.version_index") == json::dec(0)
                && a.at("native_origin.observation_sha256") == a.at("normalized_observation_sha256")
                && a.at("native_origin.route_index") == a.at("route_index")
        }));
    }
}

#[test]
fn captured_actual_receipt_output_is_exact_and_one_below_is_atomic() {
    let ns = [25; 32];
    let mut inputs = Vec::new();
    for index in 0..4usize {
        let frame = index as u64 + 1;
        let bytes = if index < 2 {
            open_message(index as u8 + 1)
        } else {
            wire(10, false)
        };
        let evidence = EvidenceBytes::from_packet(
            &bytes,
            PacketId {
                capture: ns,
                frame,
                record_offset: frame * 100,
            },
            0,
        );
        let metadata = PcapMetadata {
            source_id: "capture".into(),
            record_id: if index == 3 {
                "last".repeat(256)
            } else {
                format!("record-{frame}")
            },
            observed_at_ns: Some(frame as i64),
            session: Some(1),
            direction: Some(if index == 1 { 1 } else { 0 }),
            peer: Some("192.0.2.1".into()),
            local: Some("192.0.2.254".into()),
        };
        inputs.push((evidence, metadata));
    }
    let mut probe = CapturedSessionPipeline::new(ns, "capture".into(), 1, limits()).unwrap();
    let mut receipts = Vec::new();
    for (evidence, metadata) in &inputs {
        receipts.push(
            probe
                .apply_message(evidence, metadata.clone())
                .unwrap()
                .normalized,
        );
    }
    let exact_size = receipts
        .last()
        .unwrap()
        .encoded_len_bounded(usize::MAX)
        .unwrap();
    assert!(receipts[..3]
        .iter()
        .all(|value| value.encoded_len_bounded(usize::MAX).unwrap() < exact_size));
    let mut exact = limits();
    exact.output_bytes = exact_size;
    let mut admitted =
        CapturedSessionPipeline::new(ns, "capture".into(), 1, exact.clone()).unwrap();
    for ((evidence, metadata), expected) in inputs.iter().zip(&receipts) {
        assert_eq!(
            admitted
                .apply_message(evidence, metadata.clone())
                .unwrap()
                .normalized,
            *expected
        );
    }
    assert_eq!(
        admitted.rib().entries().values().next().unwrap().versions[0]
            .occurrences
            .len(),
        2
    );
    exact.output_bytes -= 1;
    let mut denied = CapturedSessionPipeline::new(ns, "capture".into(), 1, exact).unwrap();
    for (evidence, metadata) in &inputs[..3] {
        denied.apply_message(evidence, metadata.clone()).unwrap();
    }
    let before_wire = denied.wire_state().clone();
    let before_observer = denied.observer().events().to_vec();
    let before_native = denied.rib().events().to_vec();
    let before_entries = denied.rib().entries().clone();
    for _ in 0..2 {
        assert_eq!(
            denied
                .apply_message(&inputs[3].0, inputs[3].1.clone())
                .unwrap_err()
                .code,
            ErrorCode::LimitExceeded
        );
        assert_eq!(denied.wire_state(), &before_wire);
        assert_eq!(denied.observer().events(), before_observer);
        assert_eq!(denied.rib().events(), before_native);
        assert_eq!(denied.rib().entries(), &before_entries);
        assert!(!denied.tainted());
    }
}

/// The fixture OPEN (AS 65001, identifier 192.0.2.1) with hold time `hold_time`.
fn continuity_open(hold_time: u16) -> Open {
    Open {
        hold_time,
        ..Open::new(65001, [192, 0, 2, 1])
    }
}
fn continuity_mp_gap() -> Vec<u8> {
    let attrs = [
        attribute(0x40, ORIGIN, &[0]),
        attribute(
            0x40,
            AS_PATH,
            &as_path_segment(AS_SEQUENCE, false, &[65001]),
        ),
        attribute(0x40, NEXT_HOP, &[192, 0, 2, 9]),
        attribute(
            0x80,
            MP_REACH_NLRI,
            &[0, 25, 1, 4, 192, 0, 2, 9, 0, 24, 203, 0, 113],
        ),
    ]
    .concat();
    bgp::update(&[], &attrs, &[])
}
#[test]
fn decoded_continuity_is_bound_to_source_and_cached_replay_is_inert() {
    let scratch = scratch!("bgp-closure");
    let path = scratch.join("continuity.store");
    let ns = [23; 32];
    let mut writer = JournalWriter::create(&path, "capture".into(), ns, 1 << 20, limits()).unwrap();
    opens(&mut writer, ns, 1, 100);
    send(&mut writer, ns, 1, 1, "before", wire(1, false));
    send(&mut writer, ns, 1, 2, "native-gap", continuity_mp_gap());
    send(&mut writer, ns, 1, 3, "after-gap", wire(1, false));
    send(&mut writer, ns, 1, 2, "native-gap", continuity_mp_gap());
    send(&mut writer, ns, 1, 4, "after-replay", wire(1, false));
    writer.seal().unwrap();
    for archive in [
        bgp_store::replay(&path, 1 << 20, limits()).unwrap(),
        bgp_store::replay(&path, 1 << 20, limits()).unwrap(),
    ] {
        let events: Vec<_> = archive
            .source_events
            .iter()
            .filter(|e| e.continuity.is_some())
            .collect();
        assert_eq!(events.len(), 2);
        for (event, index, applied) in [(events[0], 3, true), (events[1], 5, false)] {
            let c = event.continuity.as_ref().unwrap();
            assert_eq!(c.observation_index, index);
            assert_eq!(c.observation_sha256, archive.observations[index].sha256());
            assert_eq!(c.decision.newly_applied, applied);
            assert_eq!(c.decision.reason, "decoded_update_opaque_route_evidence");
            assert_eq!(event.kind.name(), "decoded_gap");
            assert_eq!(
                event.source_record_index,
                archive.observation_evidence[index].source_record_index
            );
            assert_eq!(
                event.journal_record_sha256,
                archive.observation_evidence[index].journal_record_sha256
            );
            assert_eq!(event.packet_spans.len(), 1);
            assert_eq!(event.packet_spans[0].packet.frame, 2);
            assert_eq!(
                get(&event.json(), "schema"),
                &Json::from("pcap-evidence.bgp.captured-source-event.v6")
            );
            assert!(archive.observations[index].routes().is_empty());
        }
        pin_sample(
            "captured_source_event/decoded-gap-continuity.json",
            &Json::array(events.iter().map(|e| e.json())).encode(),
        );
    }
}
#[test]
fn decoded_continuity_family_preserves_actual_gap_reset_and_conflict_outcomes() {
    for case in [
        "ordinary",
        "contradictory-open",
        "protocol-reset",
        "identity-conflict",
        "empty",
        "eor",
    ] {
        let scratch = scratch!("bgp-closure");
        let path = scratch.join("family.store");
        let ns = [24; 32];
        let mut writer =
            JournalWriter::create(&path, "capture".into(), ns, 1 << 20, limits()).unwrap();
        if case == "ordinary" {
            send(
                &mut writer,
                ns,
                1,
                100,
                "unilateral",
                continuity_open(90)
                    .capabilities(&bgp::capability(bgp::CAPABILITY_ADD_PATH, &[0, 1, 1, 2]))
                    .message(),
            );
        } else {
            opens(&mut writer, ns, 1, 100);
            send(&mut writer, ns, 1, 1, "before", wire(1, false));
        }
        let (label, bytes) = match case {
            "ordinary" => ("boundary", wire(1, false)),
            "contradictory-open" => ("boundary", continuity_open(91).message()),
            "protocol-reset" => ("boundary", bgp::message(bgp::NOTIFICATION, &[6, 0])),
            "identity-conflict" => ("before", wire(9, false)),
            "empty" => (
                "boundary",
                bgp::update(&[], &attribute(0x40, ORIGIN, &[0]), &[]),
            ),
            "eor" => ("boundary", bgp::update(&[], &[], &[])),
            _ => unreachable!(),
        };
        send(&mut writer, ns, 1, 2, label, bytes);
        writer.seal().unwrap();
        let archive = bgp_store::replay(&path, 1 << 20, limits()).unwrap();
        let events: Vec<_> = archive
            .source_events
            .iter()
            .filter(|e| e.continuity.is_some())
            .collect();
        if matches!(case, "empty" | "eor") {
            assert!(events.is_empty());
            continue;
        }
        assert_eq!(events.len(), 1, "{case}");
        let c = events[0].continuity.as_ref().unwrap();
        assert!(c.decision.newly_applied);
        assert_eq!(c.decision.is_reset(), case == "protocol-reset");
        assert_eq!(
            c.observation_sha256,
            archive.observations[c.observation_index].sha256()
        );
        assert_eq!(c.decision.scope.session, "1");
        let mut other = c.decision.scope.clone();
        other.session = "2".into();
        assert!(!c.decision.affects_scope(&other));
        if case == "protocol-reset" {
            assert_eq!(c.decision.generations(), (0, 1));
        }
        if case == "identity-conflict" {
            assert_eq!(
                c.decision.native_status,
                Some(pcap_evidence_bgp::rib::adj_rib_in::ApplyStatus::IdentityConflict)
            );
        }
    }
}
