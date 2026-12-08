//! Tiny independently constructed journals exercise selector behavior at sealed replay.
use crate::refusal::refusal;
use pcap_evidence_bgp::{
    import::mrt::container::MrtLimits,
    model::source::ClockPolicy,
    persisted::{
        AsnRole, AsnSelector, AttributeScope, PrefixRelation, PrefixSelector, Query,
        ReportedTimeWindow, VerifiedStore,
    },
    store::captured::JournalWriter,
    store::mrt_blob::MrtReplayOptions,
    wire::PcapMetadata,
};
use pcap_evidence_core::depth::Limits;
use pcap_evidence_core::provenance::{EvidenceBytes, PacketId};
use pcap_evidence_core::ErrorCode;
use pcap_evidence_testkit::bgp::{self, as_path_segment, attribute, mrt, prefix, Open};
use pcap_evidence_testkit::json::{self, Value};
use pcap_evidence_testkit::{cli, scratch};
use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
};
struct Scratch(pcap_evidence_testkit::scratch::Scratch);
impl Scratch {
    fn new() -> Self {
        Self(scratch!("bgp-selectors"))
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}
/// An OPEN from `asn` with `identifier`, hold time 90 and no optional parameters.
fn open(asn: u16, identifier: [u8; 4]) -> Vec<u8> {
    Open::new(asn, identifier).message()
}
fn update(asn: u16, community: u16, large: [u32; 3], next_hop: [u8; 4]) -> Vec<u8> {
    update_with(asn, community, large, next_hop, &[])
}
/// ORIGIN, a two-octet AS_PATH `asn`, NEXT_HOP, COMMUNITIES 64512:`community`, one
/// LARGE_COMMUNITY, then `extra` attributes as given; NLRI 203.0.113.0/24.
fn update_with(
    asn: u16,
    community: u16,
    large: [u32; 3],
    next_hop: [u8; 4],
    extra: &[u8],
) -> Vec<u8> {
    let large: Vec<u8> = large.iter().flat_map(|v| v.to_be_bytes()).collect();
    let attributes = [
        attribute(0x40, bgp::ORIGIN, &[0]),
        attribute(
            0x40,
            bgp::AS_PATH,
            &as_path_segment(bgp::AS_SEQUENCE, false, &[u32::from(asn)]),
        ),
        attribute(0x40, bgp::NEXT_HOP, &next_hop),
        attribute(
            0xc0,
            bgp::COMMUNITIES,
            &[[0xfc, 0x00], community.to_be_bytes()].concat(),
        ),
        attribute(0xc0, bgp::LARGE_COMMUNITY, &large),
        extra.to_vec(),
    ]
    .concat();
    bgp::update(&[], &attributes, &prefix(24, &[203, 0, 113]))
}
/// The fixture's AS 65010 UPDATE with a raw extended community attribute (type 16)
/// holding `value`, then `extra` attributes.
fn raw_update(value: &[u8], extra: &[u8]) -> Vec<u8> {
    let attributes = [attribute(0xc0, 16, value), extra.to_vec()].concat();
    update_with(65010, 100, [64512, 1, 2], [192, 0, 2, 9], &attributes)
}
fn message(writer: &mut JournalWriter, bytes: &[u8], frame: u64, direction: u8) {
    message_time(
        writer,
        bytes,
        frame,
        direction,
        Some(if frame == 3 { -10 } else { 0 }),
    );
}
fn message_time(
    writer: &mut JournalWriter,
    bytes: &[u8],
    frame: u64,
    direction: u8,
    observed_at_ns: Option<i64>,
) {
    let evidence = EvidenceBytes::from_packet(
        bytes,
        PacketId {
            capture: [7; 32],
            frame,
            record_offset: frame * 100,
        },
        0,
    );
    writer
        .message(
            1,
            &evidence,
            &PcapMetadata {
                source_id: "capture-q".into(),
                record_id: format!("record-{frame}"),
                observed_at_ns,
                session: Some(1),
                direction: Some(direction),
                peer: Some("192.0.2.1".into()),
                local: Some("192.0.2.100".into()),
            },
        )
        .unwrap();
}
fn fixture(path: &Path, withdraw: bool) {
    fixture_clock(path, withdraw, false);
}
fn fixture_clock(path: &Path, withdraw: bool, missing_time: bool) {
    let mut writer = JournalWriter::create(
        path,
        "capture-q".into(),
        [7; 32],
        1024 * 1024,
        Limits::default(),
    )
    .unwrap();
    for direction in 0..2 {
        let open = open(65001, [192, 0, 2, direction + 1]);
        message(&mut writer, &open, u64::from(direction) + 1, direction);
    }
    message_time(
        &mut writer,
        &update(65010, 100, [64512, 1, 2], [192, 0, 2, 9]),
        3,
        0,
        if missing_time { None } else { Some(-10) },
    );
    message_time(
        &mut writer,
        &update(65020, 200, [64512, 3, 4], [192, 0, 2, 10]),
        4,
        0,
        if missing_time { None } else { Some(0) },
    );
    if withdraw {
        message_time(
            &mut writer,
            &bgp::update(&prefix(24, &[203, 0, 113]), &[], &[]),
            5,
            0,
            if missing_time { None } else { Some(0) },
        );
    }
    writer.seal().unwrap();
}
fn load(path: &Path) -> VerifiedStore {
    VerifiedStore::load(
        path,
        1024 * 1024,
        MrtLimits::default(),
        Limits::default(),
        MrtReplayOptions::default(),
    )
    .unwrap()
}
fn route_count(text: &str) -> usize {
    // Native current is a top-level route member, absent from normalized observations.
    json::document(text).find_all("native_current").len()
}
/// The selector coverage object of a persisted query result.
fn coverage(output: &Value) -> &Value {
    output.at("selector_coverage")
}
#[test]
fn canonical_prefix_and_selector_contract_rejects_aliases_and_conflicts() {
    for value in [
        "203.0.113.1/24",
        "203.0.113.0/024",
        "2001:0db8::/32",
        "2001:db8::1/32",
        "0.0.0.0/33",
    ] {
        assert!(
            PrefixSelector::parse(value, PrefixRelation::Contains).is_err(),
            "{value}"
        );
    }
    assert!(PrefixSelector::parse("0.0.0.0/0", PrefixRelation::Contains).is_ok());
    assert!(PrefixSelector::parse("::/0", PrefixRelation::ContainedBy).is_ok());
    let q = Query {
        prefix: Some("203.0.113.0/24".into()),
        prefix_selector: Some(
            PrefixSelector::parse("203.0.113.0/24", PrefixRelation::Exact).unwrap(),
        ),
        ..Query::default()
    };
    assert_eq!(
        refusal(q.validate()),
        (ErrorCode::ProtocolFraming, "bgp_query_prefix")
    );
    assert_eq!(
        refusal(
            Query {
                asn: Some(AsnSelector {
                    asn: 0,
                    role: AsnRole::Origin
                }),
                ..Query::default()
            }
            .validate()
        ),
        (ErrorCode::ProtocolFraming, "bgp_query_selector")
    );
    assert_eq!(
        refusal(
            Query {
                direction: Some(2),
                ..Query::default()
            }
            .validate()
        ),
        (ErrorCode::ProtocolFraming, "bgp_query_selector")
    );
    assert_eq!(
        refusal(
            Query {
                time_window: Some(ReportedTimeWindow {
                    source: "capture-q".into(),
                    clock_policy: ClockPolicy::Unknown,
                    clock_id: "clock".into(),
                    start_ns: -10,
                    end_ns: 0
                }),
                ..Query::default()
            }
            .validate()
        ),
        (ErrorCode::ProtocolFraming, "bgp_query_clock")
    );
}
#[test]
fn historical_attributes_never_match_current_and_conjunction_stays_in_one_version() {
    let scratch = Scratch::new();
    let path = scratch.path("journal");
    fixture(&path, false);
    let store = load(&path);
    let old = Query {
        asn: Some(AsnSelector {
            asn: 65010,
            role: AsnRole::Origin,
        }),
        community: Some((64512u32 << 16) | 100),
        large_community: Some([64512, 1, 2]),
        next_hop: Some("192.0.2.9".parse().unwrap()),
        ..Query::default()
    };
    assert_eq!(
        route_count(&store.query(&old, &Limits::default()).unwrap()),
        0
    );
    let retained = Query {
        attribute_scope: Some(AttributeScope::AnyRetainedVersion),
        ..old.clone()
    };
    let output = store.query(&retained, &Limits::default()).unwrap();
    assert_eq!(route_count(&output), 1, "{output}");
    let output = json::document(&output);
    assert!(output.any_member("disposition", "replaced"), "{output}");
    assert!(!output.find_all("source_occurrence_id").is_empty());
    assert!(!output.find_all("normalized_observation").is_empty());
    let split = Query {
        community: Some((64512u32 << 16) | 200),
        ..retained.clone()
    };
    assert_eq!(
        route_count(&store.query(&split, &Limits::default()).unwrap()),
        0
    );
    let current = Query {
        asn: Some(AsnSelector {
            asn: 65020,
            role: AsnRole::PathMember,
        }),
        community: Some((64512u32 << 16) | 200),
        large_community: Some([64512, 3, 4]),
        next_hop: Some("192.0.2.10".parse().unwrap()),
        ..Query::default()
    };
    assert_eq!(
        route_count(&store.query(&current, &Limits::default()).unwrap()),
        1
    );
    let legacy = store.query(&Query::default(), &Limits::default()).unwrap();
    assert!(!legacy.contains("selector_coverage"));
    let legacy = json::document(&legacy);
    assert_eq!(
        legacy.str_at("schema"),
        "pcap-evidence.bgp.persisted-query.v3"
    );
    assert!(legacy.find_all("selector_coverage").is_empty());
}
#[test]
fn withdrawn_current_and_missing_reported_clock_are_uncertainty_not_absence() {
    let scratch = Scratch::new();
    let path = scratch.path("journal");
    fixture(&path, true);
    let store = load(&path);
    let current = Query {
        community: Some((64512u32 << 16) | 200),
        ..Query::default()
    };
    let output = store.query(&current, &Limits::default()).unwrap();
    assert_eq!(route_count(&output), 0);
    assert!(output.contains("current_attributes_unavailable"));
    let output = json::document(&output);
    assert_eq!(coverage(&output).dec_at("selector_uncertain_rows"), 1);
    assert_eq!(
        coverage(&output).str_at("coverage_scope"),
        "selector_fields"
    );
    assert_eq!(coverage(&output).str_at("source_coverage"), "unknown");
    let retained = Query {
        attribute_scope: Some(AttributeScope::AnyRetainedVersion),
        ..current
    };
    assert_eq!(
        route_count(&store.query(&retained, &Limits::default()).unwrap()),
        1
    );
    let clock = Query {
        time_window: Some(ReportedTimeWindow {
            source: "capture-q".into(),
            clock_policy: ClockPolicy::SourceLabel,
            clock_id: "capture-clock".into(),
            start_ns: -10,
            end_ns: 0,
        }),
        ..retained
    };
    let output = store.query(&clock, &Limits::default()).unwrap();
    assert_eq!(route_count(&output), 0);
    assert_eq!(
        coverage(&json::document(&output)).dec_at("selector_uncertain_rows"),
        0
    );
    let untimed = scratch.path("untimed");
    fixture_clock(&untimed, true, true);
    let store = load(&untimed);
    let output = store.query(&clock, &Limits::default()).unwrap();
    assert_eq!(route_count(&output), 0);
    assert!(output.contains("missing_reported_clock_or_time"));
    assert_eq!(
        coverage(&json::document(&output)).dec_at("selector_uncertain_rows"),
        1
    );
}
#[test]
fn prefix_containment_is_directional_and_full_output_limits_are_exact() {
    let scratch = Scratch::new();
    let path = scratch.path("journal");
    fixture(&path, false);
    let store = load(&path);
    for (prefix, relation, count) in [
        ("203.0.112.0/23", PrefixRelation::Contains, 1),
        ("203.0.113.0/25", PrefixRelation::Contains, 0),
        ("203.0.113.0/25", PrefixRelation::ContainedBy, 1),
        ("2001:db8::/32", PrefixRelation::Contains, 0),
    ] {
        let q = Query {
            prefix_selector: Some(PrefixSelector::parse(prefix, relation).unwrap()),
            ..Query::default()
        };
        assert_eq!(
            route_count(&store.query(&q, &Limits::default()).unwrap()),
            count
        );
    }
    let q = Query {
        attribute_scope: Some(AttributeScope::AnyRetainedVersion),
        ..Query::default()
    };
    let output = store.query(&q, &Limits::default()).unwrap();
    let exact = Limits {
        output_bytes: output.len(),
        ..Limits::default()
    };
    assert_eq!(store.query(&q, &exact).unwrap(), output);
    assert_eq!(
        refusal(store.query(
            &q,
            &Limits {
                output_bytes: output.len() - 1,
                ..exact
            }
        )),
        (ErrorCode::LimitExceeded, "bgp_persisted_projection")
    );
}
#[test]
fn cli_rejects_duplicate_partial_and_noncanonical_selectors_before_store_io() {
    let scratch = Scratch::new();
    let missing = scratch.path("missing");
    for flags in [
        vec!["--asn", "65010"],
        vec!["--asn", "065010", "--asn-role", "origin"],
        vec!["--generation", "00"],
        vec!["--direction", "2"],
        vec!["--next-hop", "2001:0db8::1"],
        vec!["--community", "64512:01"],
        vec!["--extended-community", "000000000000000A"],
        vec!["--partition", "x", "--partition", "y"],
        vec!["--reported-start-ns", "-0"],
        vec!["--prefix-mode", "contains"],
        vec!["--evidence", "legacy", "--generation", "0"],
    ] {
        let output = scratch.path("result");
        let mut args: Vec<OsString> = vec![
            "bgp".into(),
            "query".into(),
            missing.clone().into(),
            "--output".into(),
            output.clone().into(),
        ];
        args.extend(flags.iter().map(OsString::from));
        let result = cli::run(env!("CARGO_BIN_EXE_pcap-depth"), &args);
        assert!(!result.success(), "{flags:?}");
        assert!(!output.exists());
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(
            stderr.contains("Usage") || stderr.contains("usage"),
            "{flags:?}: {stderr}"
        );
    }
}

#[test]
fn reported_clock_windows_use_exact_occurrences_and_half_open_boundaries() {
    use pcap_evidence_bgp::{import::mrt::container::MrtSource, store::mrt_blob as bgp_mrt_store};
    let attributes = [
        attribute(0x40, bgp::ORIGIN, &[0]),
        attribute(
            0x40,
            bgp::AS_PATH,
            &as_path_segment(bgp::AS_SEQUENCE, true, &[65551]),
        ),
        attribute(0x40, bgp::NEXT_HOP, &[192, 0, 2, 9]),
    ]
    .concat();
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
    let rib = mrt::rib(
        7,
        &prefix(24, &[203, 0, 113]),
        &[
            mrt::rib_entry(0, 10, &attributes),
            mrt::rib_entry(0, 11, &attributes),
        ],
    );
    let scratch = Scratch::new();
    let path = scratch.path("mrt");
    bgp_mrt_store::create(
        &path,
        &[
            mrt::record(11, mrt::TABLE_DUMP_V2, mrt::PEER_INDEX_TABLE, &peers),
            mrt::record(12, mrt::TABLE_DUMP_V2, mrt::RIB_IPV4_UNICAST, &rib),
        ]
        .concat(),
        MrtSource {
            source_id: "collector-q".into(),
            checkpoint_id: "checkpoint-q".into(),
        },
        1024 * 1024,
        MrtLimits::default(),
        Limits::default(),
    )
    .unwrap();
    let store = load(&path);
    for (start, end, count) in [
        (10_000_000_000, 11_000_000_000, 1),
        (11_000_000_000, 12_000_000_000, 1),
        (-10, 0, 0),
        (10_000_000_001, 11_000_000_000, 0),
    ] {
        let query = Query {
            attribute_scope: Some(AttributeScope::AnyRetainedVersion),
            asn: Some(AsnSelector {
                asn: 65551,
                role: AsnRole::Origin,
            }),
            time_window: Some(ReportedTimeWindow {
                source: "collector-q".into(),
                clock_policy: ClockPolicy::SourceLabel,
                clock_id: "mrt-originated-seconds".into(),
                start_ns: start,
                end_ns: end,
            }),
            ..Query::default()
        };
        let output = store.query(&query, &Limits::default()).unwrap();
        assert_eq!(route_count(&output), count, "{output}");
        assert_eq!(
            coverage(&json::document(&output)).dec_at("selector_uncertain_rows"),
            0
        );
    }
    let query = Query {
        attribute_scope: Some(AttributeScope::AnyRetainedVersion),
        time_window: Some(ReportedTimeWindow {
            source: "collector-q".into(),
            clock_policy: ClockPolicy::IngestionLabel,
            clock_id: "mrt-originated-seconds".into(),
            start_ns: 10_000_000_000,
            end_ns: 12_000_000_000,
        }),
        ..Query::default()
    };
    assert_eq!(
        route_count(&store.query(&query, &Limits::default()).unwrap()),
        0
    );
}

#[test]
fn cli_full_output_is_create_new_and_counts_the_newline_exactly() {
    let scratch = Scratch::new();
    let input = scratch.path("journal");
    fixture(&input, false);
    let run = |output: &Path, maximum: Option<usize>| {
        let mut args: Vec<OsString> = vec![
            "bgp".into(),
            "query".into(),
            input.clone().into(),
            "--output".into(),
            output.into(),
            "--attribute-scope".into(),
            "any-retained-version".into(),
        ];
        if let Some(maximum) = maximum {
            args.extend(["--max-output-bytes".into(), maximum.to_string().into()]);
        }
        cli::run(env!("CARGO_BIN_EXE_pcap-depth"), &args)
    };
    let initial = scratch.path("initial");
    run(&initial, None).expect_success();
    let bytes = fs::read(&initial).unwrap();
    assert_eq!(bytes.last(), Some(&b'\n'));
    let exact = scratch.path("exact");
    run(&exact, Some(bytes.len())).expect_success();
    assert_eq!(fs::read(&exact).unwrap(), bytes);
    let below = scratch.path("below");
    assert!(!run(&below, Some(bytes.len() - 1)).success());
    assert!(!below.exists());
    let protected = scratch.path("protected");
    fs::write(&protected, b"retain-original").unwrap();
    assert!(!run(&protected, None).success());
    assert_eq!(fs::read(&protected).unwrap(), b"retain-original");
}

#[test]
fn observation_events_match_raw_unknown_communities_without_admitting_native_versions() {
    use pcap_evidence_bgp::persisted::PolicyProfile;
    let scratch = Scratch::new();
    let path = scratch.path("journal");
    let mut writer = JournalWriter::create(
        &path,
        "capture-q".into(),
        [7; 32],
        1024 * 1024,
        Limits::default(),
    )
    .unwrap();
    for direction in 0..2 {
        message(
            &mut writer,
            &open(65001, [192, 0, 2, direction + 1]),
            u64::from(direction) + 1,
            direction,
        );
    }
    let raw = [0x80, 0x99, 0, 1, 2, 3, 4, 5];
    let update = raw_update(&raw, &[]);
    message(&mut writer, &update, 3, 0);
    writer.seal().unwrap();
    let store = load(&path);
    let retained = Query {
        attribute_scope: Some(AttributeScope::AnyRetainedVersion),
        extended_community: Some(raw),
        ..Query::default()
    };
    let native = store.query(&retained, &Limits::default()).unwrap();
    assert_eq!(route_count(&native), 0);
    assert!(native.contains("missing_version_occurrence"));
    let events = Query {
        attribute_scope: Some(AttributeScope::ObservationEvent),
        ..retained
    };
    let output = store.query(&events, &Limits::default()).unwrap();
    let parsed = json::document(&output);
    assert!(parsed.array_at("routes").is_empty());
    assert!(parsed.array_at("attribute_matches").is_empty());
    let matches = parsed.array_at("observation_matches");
    assert!(matches[0].as_object().is_some(), "{parsed}");
    assert!(matches
        .iter()
        .any(|m| m.member_is("semantics_unknown", &true)));
    assert!(matches
        .iter()
        .any(|m| m.member_is("native_version_claimed", &false)));
    assert!(parsed.any_member("route_index", &json::dec(0)), "{parsed}");
    assert!(!parsed.find_all("source_occurrence_id").is_empty());
    let exact = Limits {
        output_bytes: output.len(),
        ..Limits::default()
    };
    assert_eq!(store.query(&events, &exact).unwrap(), output);
    assert_eq!(
        refusal(store.query(
            &events,
            &Limits {
                output_bytes: output.len() - 1,
                ..exact
            }
        )),
        (ErrorCode::LimitExceeded, "bgp_persisted_projection")
    );
    let known_false_unknown = Query {
        asn: Some(AsnSelector {
            asn: 65010,
            role: AsnRole::Origin,
        }),
        extended_community: Some([0; 8]),
        ..events.clone()
    };
    let output = store
        .query(&known_false_unknown, &Limits::default())
        .unwrap();
    assert!(output.contains("unresolved_asn"));
    let output = json::document(&output);
    assert_eq!(coverage(&output).dec_at("selector_uncertain_rows"), 0);
    assert_eq!(coverage(&output).dec_at("excluded_rows"), 1);
    assert_eq!(coverage(&output).dec_at("field_unavailable_rows"), 1);
    let profile=PolicyProfile::parse(b"schema=pcap-evidence.bgp.persisted-policy.v1\nprovenance=selector-fixture\ncomparison_context=offline-fixture\nmissing_local_preference=100\nmed_rule=skip\nage_rule=skip\n",&Limits::default()).unwrap();
    assert_eq!(
        refusal(store.policy(&events, &profile, &Limits::default())),
        (
            ErrorCode::ProtocolFraming,
            "bgp_persisted_policy_observation_event"
        )
    );
    assert_eq!(
        refusal(
            Query {
                status: Some("rejected".into()),
                ..events.clone()
            }
            .validate()
        ),
        (ErrorCode::ProtocolFraming, "bgp_query_scope")
    );
    assert_eq!(
        refusal(
            Query {
                version_index: Some(0),
                ..events
            }
            .validate()
        ),
        (ErrorCode::ProtocolFraming, "bgp_query_scope")
    );
}

#[test]
fn captured_raw_values_preserve_malformed_neighbors_and_literal_nonmatches() {
    let raw = [0x80, 0x99, 0, 1, 2, 3, 4, 5];
    let scratch = Scratch::new();
    for (name, malformed_value) in [
        ("valid-raw-malformed-neighbor", false),
        ("malformed-raw", true),
    ] {
        let path = scratch.path(name);
        let mut writer = JournalWriter::create(
            &path,
            "capture-q".into(),
            [7; 32],
            1024 * 1024,
            Limits::default(),
        )
        .unwrap();
        for direction in 0..2 {
            message(
                &mut writer,
                &open(65001, [192, 0, 2, direction + 1]),
                u64::from(direction) + 1,
                direction,
            );
        }
        // A malformed MED neighbor retains its RFC disposition and raw evidence.
        let wire = raw_update(
            if malformed_value { &raw[..7] } else { &raw },
            &attribute(0xc0, bgp::MULTI_EXIT_DISC, &[0, 1, 2]),
        );
        message(&mut writer, &wire, 3, 0);
        writer.seal().unwrap();
        let store = load(&path);
        let query = Query {
            attribute_scope: Some(AttributeScope::ObservationEvent),
            extended_community: Some(raw),
            ..Query::default()
        };
        let output = store.query(&query, &Limits::default()).unwrap();
        assert!(
            output.contains("malformed_path_attribute_retained") || malformed_value,
            "{output}"
        );
        let parsed = json::document(&output);
        if malformed_value {
            assert!(
                parsed.array_at("observation_matches").is_empty(),
                "{output}"
            );
            assert!(output.contains("unresolved_extended_community"), "{output}");
        } else {
            let matches = parsed.array_at("observation_matches");
            assert!(matches[0].as_object().is_some(), "{output}");
            assert!(output.contains("8099000102030405"), "{output}");
            assert!(
                matches
                    .iter()
                    .any(|m| m.member_is("native_version_claimed", &false)),
                "{output}"
            );
            let nonmatch = Query {
                extended_community: Some([0; 8]),
                ..query
            };
            let negative = json::document(store.query(&nonmatch, &Limits::default()).unwrap());
            assert!(
                negative.array_at("observation_matches").is_empty(),
                "{negative}"
            );
            assert_eq!(
                coverage(&negative).dec_at("selector_uncertain_rows"),
                0,
                "{negative}"
            );
        }
    }
}

#[test]
fn captured_raw_values_validate_digest_ranges_and_keep_attribute_identity() {
    use pcap_evidence_bgp::{
        rib::candidate_state::Observation, session::decode::decode_pcap,
        session::layout::SessionState,
    };
    use pcap_evidence_core::json::Json;
    let limits = Limits::default();
    let mut state = SessionState::default();
    let metadata = |frame, direction| PcapMetadata {
        source_id: "capture-q".into(),
        record_id: format!("r-{frame}"),
        observed_at_ns: Some(0),
        session: Some(1),
        direction: Some(direction),
        peer: Some("192.0.2.1".into()),
        local: Some("192.0.2.100".into()),
    };
    let evidence = |wire: &[u8], frame| {
        EvidenceBytes::from_packet(
            wire,
            PacketId {
                capture: [7; 32],
                frame,
                record_offset: frame * 100,
            },
            0,
        )
    };
    for direction in 0..2 {
        let wire = open(65001, [192, 0, 2, direction + 1]);
        decode_pcap(
            &evidence(&wire, u64::from(direction) + 1),
            metadata(u64::from(direction) + 1, direction),
            &mut state,
            &limits,
        )
        .unwrap();
    }
    let wire = raw_update(&[0x80, 0x99, 0, 1, 2, 3, 4, 5], &[]);
    let value = decode_pcap(&evidence(&wire, 3), metadata(3, 0), &mut state, &limits).unwrap();
    let valid = Observation::from_normalized(&value, None, &limits).unwrap();
    assert!(
        json::document(value.encode_bounded(limits.output_bytes).unwrap())
            .any_member("value_hex", "8099000102030405")
    );
    fn range(value: &mut Json) -> &mut Vec<(&'static str, Json)> {
        let Json::Object(root) = value else { panic!() };
        let Json::Array(routes) = &mut root.iter_mut().find(|(k, _)| *k == "routes").unwrap().1
        else {
            panic!()
        };
        let Json::Object(route) = &mut routes[0] else {
            panic!()
        };
        let Json::Array(ranges) = &mut route
            .iter_mut()
            .find(|(k, _)| *k == "attribute_ranges")
            .unwrap()
            .1
        else {
            panic!()
        };
        let raw=ranges.iter_mut().find(|v|matches!(v,Json::Object(xs) if xs.iter().any(|(k,v)|*k=="type" && v==&Json::from(16u8)))).unwrap();
        let Json::Object(raw) = raw else { panic!() };
        raw
    }
    let mut legacy = value.clone();
    range(&mut legacy).retain(|(k, _)| *k != "value_hex");
    let old = Observation::from_normalized(&legacy, None, &limits).unwrap();
    assert_eq!(
        old.routes()[0].attribute_identity(),
        valid.routes()[0].attribute_identity()
    );
    for replacement in ["8099000102030404", "80990001020304", "809900010203040A"] {
        let mut invalid = value.clone();
        range(&mut invalid)
            .iter_mut()
            .find(|(k, _)| *k == "value_hex")
            .unwrap()
            .1 = replacement.into();
        assert!(
            Observation::from_normalized(&invalid, None, &limits).is_err(),
            "{replacement}"
        );
    }
    // Same raw bytes and unchanged value digest isolate lowercase validation.
    let wire = raw_update(&[0x80, 0x99, 0, 1, 2, 3, 4, 0xab], &[]);
    let mut alphabetic =
        decode_pcap(&evidence(&wire, 4), metadata(4, 0), &mut state, &limits).unwrap();
    Observation::from_normalized(&alphabetic, None, &limits).unwrap();
    range(&mut alphabetic)
        .iter_mut()
        .find(|(k, _)| *k == "value_hex")
        .unwrap()
        .1 = "80990001020304AB".into();
    assert_eq!(
        refusal(Observation::from_normalized(&alphabetic, None, &limits)),
        (ErrorCode::ProtocolFraming, "bgp_state_semantic_identity")
    );
}

#[test]
fn imported_raw_extended_community_event_uses_same_literal_selector() {
    use pcap_evidence_bgp::{import::mrt::container::MrtSource, store::mrt_blob as bgp_mrt_store};
    /// A BGP4MP record between AS 65001 at 198.51.100.1 and AS 65002 at 198.51.100.2.
    fn record(subtype: u16, payload: &[u8]) -> Vec<u8> {
        let header = mrt::Bgp4mp::ipv4(65001, 65002, [198, 51, 100, 1], [198, 51, 100, 2]);
        mrt::record(12, mrt::BGP4MP, subtype, &header.message(payload))
    }
    // BGP4MP has a validated wire occurrence inventory. TABLE_DUMP_V2's
    // documented safe-subset normalizer intentionally omits unsupported16.
    let raw = [0x80, 0x99, 0, 1, 2, 3, 4, 5];
    let peer_open = open(65001, [198, 51, 100, 1]);
    let local_open = open(65002, [198, 51, 100, 2]);
    let wire = raw_update(&raw, &[]);
    let mrt = [
        record(0, &[0, 3, 0, 4]),
        record(1, &peer_open),
        record(6, &local_open),
        record(0, &[0, 4, 0, 5]),
        record(0, &[0, 5, 0, 6]),
        record(1, &wire),
    ]
    .concat();
    let scratch = Scratch::new();
    let path = scratch.path("mrt");
    bgp_mrt_store::create(
        &path,
        &mrt,
        MrtSource {
            source_id: "collector-q".into(),
            checkpoint_id: "checkpoint-q".into(),
        },
        1024 * 1024,
        MrtLimits::default(),
        Limits::default(),
    )
    .unwrap();
    let store = load(&path);
    let query = Query {
        attribute_scope: Some(AttributeScope::ObservationEvent),
        extended_community: Some(raw),
        ..Query::default()
    };
    let output = json::document(store.query(&query, &Limits::default()).unwrap());
    let matches = output.array_at("observation_matches");
    assert!(matches[0].as_object().is_some(), "{output}");
    assert!(
        matches
            .iter()
            .any(|m| m.member_is("semantics_unknown", &true)),
        "{output}"
    );
    assert!(output.any_member("source_kind", "imported"), "{output}");
    assert!(
        matches
            .iter()
            .any(|m| m.member_is("native_version_claimed", &false)),
        "{output}"
    );
    let retained = Query {
        attribute_scope: Some(AttributeScope::AnyRetainedVersion),
        ..query.clone()
    };
    let native = store.query(&retained, &Limits::default()).unwrap();
    assert_eq!(route_count(&native), 0, "{native}");
    assert!(native.contains("missing_version_occurrence"), "{native}");
    let negative = store
        .query(
            &Query {
                extended_community: Some([0; 8]),
                ..query
            },
            &Limits::default(),
        )
        .unwrap();
    let negative = json::document(&negative);
    assert!(
        negative.array_at("observation_matches").is_empty(),
        "{negative}"
    );
    assert_eq!(
        coverage(&negative).dec_at("selector_uncertain_rows"),
        0,
        "{negative}"
    );
}
