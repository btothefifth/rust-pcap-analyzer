//! `SessionContext::MrtSubtype`: a mid-session BGP4MP source (no STATE_CHANGE,
//! no OPEN) decodes by its MRT subtype's declared grammar only when the opt-in
//! mode is selected, labels every such event and observation, and leaves every
//! case with present session evidence exactly as the default replay treats it.
//! Fixtures are synthetic and built here from RFC 6396/8050 layouts.
use pcap_evidence_bgp::{
    import::mrt::container::{MrtLimits, MrtSource},
    model::path_id::PathId,
    store::mrt_blob::{self as bgp_mrt_store, MrtReplayArchive, MrtReplayOptions},
    wire::SessionContext,
};
use pcap_evidence_core::depth::Limits;
use pcap_evidence_testkit::bgp::{
    self, as_path_segment, attribute, mrt, prefix, Open, AS_PATH, AS_SEQUENCE, FLAG_OPTIONAL,
    FLAG_TRANSITIVE, MP_REACH_NLRI, NEXT_HOP, ORIGIN,
};
use pcap_evidence_testkit::{cli, json, scratch};
use std::path::Path;

const BASIS: &str = "mrt_subtype_declared";
const ISSUE: &str = "session_state_not_observed";

/// One BGP4MP peer with four-octet container ASNs (the AS4 subtypes).
fn peer(last_octet: u8, peer_as: u32, local_as: u32) -> mrt::Bgp4mp {
    mrt::Bgp4mp::ipv4(
        peer_as,
        local_as,
        [198, 51, 100, last_octet],
        [198, 51, 100, 254],
    )
    .as4()
}

fn message(peer: &mrt::Bgp4mp, subtype: u16, seconds: u32, bgp_message: &[u8]) -> Vec<u8> {
    mrt::record(seconds, mrt::BGP4MP, subtype, &peer.message(bgp_message))
}

fn state(peer: &mrt::Bgp4mp, seconds: u32, old: u16, new: u16) -> Vec<u8> {
    mrt::record(
        seconds,
        mrt::BGP4MP,
        mrt::STATE_CHANGE_AS4,
        &peer.state_change(old, new),
    )
}

/// ORIGIN IGP and a one-number four-octet AS_SEQUENCE.
fn base_attributes(asn: u32) -> Vec<u8> {
    [
        attribute(FLAG_TRANSITIVE, ORIGIN, &[0]),
        attribute(
            FLAG_TRANSITIVE,
            AS_PATH,
            &as_path_segment(AS_SEQUENCE, true, &[asn]),
        ),
    ]
    .concat()
}

/// 198.51.100.0/24 with NEXT_HOP 192.0.2.9.
fn ipv4_update(asn: u32) -> Vec<u8> {
    bgp::update(
        &[],
        &[
            base_attributes(asn),
            attribute(FLAG_TRANSITIVE, NEXT_HOP, &[192, 0, 2, 9]),
        ]
        .concat(),
        &prefix(24, &[198, 51, 100]),
    )
}

/// MP_REACH_NLRI IPv6 unicast 2001:db8:1::/48 via 2001:db8::9 (RFC 4760).
fn ipv6_update(asn: u32) -> Vec<u8> {
    let mut reach = vec![0, 2, 1, 16];
    reach.extend([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]);
    reach.push(0);
    reach.extend(prefix(48, &[0x20, 0x01, 0x0d, 0xb8, 0, 1]));
    bgp::update(
        &[],
        &[
            base_attributes(asn),
            attribute(FLAG_OPTIONAL, MP_REACH_NLRI, &reach),
        ]
        .concat(),
        &[],
    )
}

/// 203.0.113.0/24 behind ADD-PATH path identifier 7 (RFC 7911 NLRI).
fn add_path_update(asn: u32) -> Vec<u8> {
    let mut nlri = 7u32.to_be_bytes().to_vec();
    nlri.extend(prefix(24, &[203, 0, 113]));
    bgp::update(
        &[],
        &[
            base_attributes(asn),
            attribute(FLAG_TRANSITIVE, NEXT_HOP, &[192, 0, 2, 9]),
        ]
        .concat(),
        &nlri,
    )
}

/// Peer A has no session evidence; peers B–D each carry evidence that the
/// mode must not bridge: a known non-Established state (B), an OPEN outside
/// a reported opening state (C), and a NOTIFICATION after a bridged UPDATE (D).
fn mid_session_source() -> Vec<u8> {
    let a = peer(1, 65_551, 65_552);
    let b = peer(11, 65_561, 65_552);
    let c = peer(21, 64_512, 64_513);
    let d = peer(31, 65_571, 65_552);
    [
        message(&a, mrt::MESSAGE_AS4, 100, &ipv4_update(65_551)),
        message(&a, mrt::MESSAGE_AS4, 101, &ipv6_update(65_551)),
        message(&a, mrt::MESSAGE_AS4_ADDPATH, 102, &add_path_update(65_551)),
        state(&b, 103, 1, 2),
        message(&b, mrt::MESSAGE_AS4, 104, &ipv4_update(65_561)),
        message(
            &c,
            mrt::MESSAGE_AS4,
            105,
            &Open::new(64_512, [198, 51, 100, 21]).message(),
        ),
        message(&c, mrt::MESSAGE_AS4, 106, &ipv4_update(64_512)),
        message(&d, mrt::MESSAGE_AS4, 107, &ipv4_update(65_571)),
        message(&d, mrt::MESSAGE_AS4, 108, &bgp::message(3, &[6, 0])),
        message(&d, mrt::MESSAGE_AS4, 109, &ipv4_update(65_571)),
    ]
    .concat()
}

/// A reported Established session whose bilateral OPENs carry no four-octet
/// AS capability, followed by an AS4-subtype UPDATE.
fn observed_two_octet_session_with_as4_update() -> Vec<u8> {
    let e = peer(41, 64_520, 64_521);
    [
        state(&e, 200, 1, 3),
        state(&e, 201, 3, 4),
        message(
            &e,
            mrt::MESSAGE_AS4,
            202,
            &Open::new(64_520, [198, 51, 100, 41]).message(),
        ),
        message(
            &e,
            mrt::MESSAGE_AS4_LOCAL,
            203,
            &Open::new(64_521, [198, 51, 100, 254]).message(),
        ),
        state(&e, 204, 4, 5),
        state(&e, 205, 5, 6),
        message(&e, mrt::MESSAGE_AS4, 206, &ipv4_update(64_520)),
    ]
    .concat()
}

fn import(path: &Path, bytes: &[u8], session_context: SessionContext) -> MrtReplayArchive {
    bgp_mrt_store::create_with_options(
        path,
        bytes,
        MrtSource {
            source_id: "session-context-fixture".into(),
            checkpoint_id: "mid-session".into(),
        },
        4 * 1024 * 1024,
        MrtLimits::default(),
        Limits::default(),
        MrtReplayOptions {
            session_context,
            ..MrtReplayOptions::default()
        },
    )
    .expect("synthetic BGP4MP source imports")
}

fn events(archive: &MrtReplayArchive) -> Vec<json::Value> {
    archive
        .bgp4mp_events
        .iter()
        .map(|event| json::document(event.json().encode()))
        .collect()
}

fn issues(event: &json::Value) -> Vec<&str> {
    event
        .array_at("issues")
        .iter()
        .map(|issue| issue.as_str().expect("issue text"))
        .collect()
}

fn assert_quarantined(event: &json::Value, issue: &str) {
    assert_eq!(event.str_at("parse_status"), "quarantined");
    assert!(issues(event).contains(&issue), "{issue}");
    assert!(!issues(event).contains(&ISSUE));
    assert_ne!(event.str_at("detail.capability_context_basis"), BASIS);
}

#[test]
fn default_replay_quarantines_a_mid_session_source_without_session_evidence() {
    let scratch = scratch!("pcap-bgp4mp-session-context");
    let archive = import(
        &scratch.join("default.mrt-store"),
        &mid_session_source(),
        SessionContext::Observed,
    );
    assert!(archive.bgp4mp_candidates.is_empty());
    let events = events(&archive);
    for index in [0, 1, 2, 4, 6, 7, 9] {
        assert_quarantined(&events[index], "update_without_known_established_state");
    }
    assert!(!archive
        .bgp4mp_events
        .iter()
        .any(|event| event.json().encode().contains(BASIS)));
}

#[test]
fn mrt_subtype_context_decodes_only_absent_evidence_and_labels_it() {
    let scratch = scratch!("pcap-bgp4mp-session-context");
    let archive = import(
        &scratch.join("subtype.mrt-store"),
        &mid_session_source(),
        SessionContext::MrtSubtype,
    );
    let events = events(&archive);

    // Peer A (and peer D before its NOTIFICATION): decoded by the subtype.
    for index in [0, 1, 2, 7] {
        let event = &events[index];
        assert_eq!(event.str_at("parse_status"), "decoded_update_candidate");
        assert_eq!(event.str_at("detail.capability_context_basis"), BASIS);
        assert_eq!(issues(event)[0], ISSUE);
        assert!(!event.bool_at("endpoint_state_claimed"));
    }
    let a = events[0].str_at("session");
    let routes: Vec<_> = archive
        .bgp4mp_candidates
        .iter()
        .filter(|candidate| candidate.session == a)
        .map(|candidate| {
            (
                candidate.prefix.afi,
                candidate.prefix.address.clone(),
                candidate.prefix.length,
                candidate.path_id,
            )
        })
        .collect();
    assert_eq!(
        routes,
        [
            (1, "198.51.100.0".to_owned(), 24, PathId::Absent),
            (2, "2001:db8:1::".to_owned(), 48, PathId::Absent),
            (1, "203.0.113.0".to_owned(), 24, PathId::Present(7)),
        ]
    );
    // The AS4 subtype fixes the AS_PATH width; every observation carries the
    // label in its own issues, not only in the session event.
    for candidate in &archive.bgp4mp_candidates {
        let observation = &archive.state.observations()[candidate.observation_index];
        let normalized = observation.normalized().encode();
        let document = json::document(&normalized);
        assert!(document
            .array_at("issues")
            .iter()
            .any(|issue| issue.as_str() == Some(ISSUE)));
        assert!(normalized.contains(BASIS));
        if candidate.session == a {
            assert!(normalized.contains("65551"));
        }
    }
    assert_eq!(archive.bgp4mp_candidates.len(), 4);

    // Present evidence is never bridged.
    assert_quarantined(&events[4], "update_without_known_established_state"); // B: Connect
    assert_eq!(
        events[5].str_at("parse_status"),
        "quarantined_open_fsm_state"
    );
    assert_quarantined(&events[6], "update_without_known_established_state"); // C: OPEN seen
    assert_eq!(
        events[8].str_at("parse_status"),
        "decoded_notification_reset"
    );
    assert_quarantined(&events[9], "update_without_known_established_state"); // D: after NOTIFICATION
}

#[test]
fn mrt_subtype_context_keeps_open_width_conflicts_quarantined() {
    let scratch = scratch!("pcap-bgp4mp-session-context");
    let bytes = observed_two_octet_session_with_as4_update();
    let mut last = Vec::new();
    for (name, context) in [
        ("observed", SessionContext::Observed),
        ("subtype", SessionContext::MrtSubtype),
    ] {
        let archive = import(&scratch.join(format!("{name}.mrt-store")), &bytes, context);
        assert!(archive.bgp4mp_candidates.is_empty(), "{name}");
        let events = events(&archive);
        assert_eq!(events[2].str_at("parse_status"), "decoded_open");
        assert_eq!(events[3].str_at("parse_status"), "decoded_open");
        let update = events.last().expect("UPDATE event");
        assert_quarantined(update, "container_asn_width_conflicts_with_bilateral_open");
        last.push(archive.bgp4mp_events.last().unwrap().json().encode());
    }
    // The mode changes nothing once session evidence exists.
    assert_eq!(last[0], last[1]);
}

#[test]
fn mrt_subtype_context_is_a_cli_flag_on_replaying_commands() {
    let scratch = scratch!("pcap-bgp4mp-session-context");
    let source = scratch.join("mid-session.mrt");
    std::fs::write(&source, mid_session_source()).unwrap();
    let depth = |arguments: &[&str]| cli::run(env!("CARGO_BIN_EXE_pcap-depth"), arguments);
    let path = |name: &str| scratch.join(name).display().to_string();

    let imported = depth(&[
        "bgp",
        "import-mrt",
        &source.display().to_string(),
        "--workspace",
        &path("imported"),
        "--source-id",
        "collector-a",
        "--checkpoint",
        "dump-a",
    ]);
    assert!(imported.success(), "{}", imported.stderr_text());
    // The import receipt counts the default replay; it cannot carry the label.
    let receipt = std::fs::read_to_string(scratch.join("imported/receipt.json")).unwrap();
    assert_eq!(
        json::document(&receipt).str_at("bgp4mp_route_candidates"),
        "0"
    );
    let import_with_mode = depth(&[
        "bgp",
        "import-mrt",
        &source.display().to_string(),
        "--workspace",
        &path("refused-import"),
        "--source-id",
        "collector-a",
        "--checkpoint",
        "dump-a",
        "--session-context",
        "mrt-subtype",
    ]);
    assert!(!import_with_mode.success());
    assert!(!scratch.join("refused-import").exists());
    let store = path("imported/bgp.mrt");
    for (context, decoded) in [("observed", false), ("mrt-subtype", true)] {
        let output = path(&format!("export-{context}.ndjson"));
        let run = depth(&[
            "bgp",
            "export",
            &store,
            "--output",
            &output,
            "--session-context",
            context,
        ]);
        assert!(run.success(), "{}", run.stderr_text());
        let text = std::fs::read_to_string(&output).unwrap();
        assert_eq!(text.contains(BASIS), decoded, "{context}");
        assert_eq!(text.contains(ISSUE), decoded, "{context}");
    }

    // Summary outputs that do not repeat each observation's issues refuse
    // the mode; their full-evidence forms carry the label.
    let refused_summary = depth(&[
        "bgp",
        "query",
        &store,
        "--output",
        &path("summary.json"),
        "--session-context",
        "mrt-subtype",
    ]);
    assert!(!refused_summary.success());
    assert!(!scratch.join("summary.json").exists());
    let full = depth(&[
        "bgp",
        "query",
        &store,
        "--evidence",
        "full",
        "--output",
        &path("full.json"),
        "--session-context",
        "mrt-subtype",
    ]);
    assert!(full.success(), "{}", full.stderr_text());
    let full = std::fs::read_to_string(scratch.join("full.json")).unwrap();
    assert!(full.contains(ISSUE) && full.contains(BASIS));

    let stream = depth(&[
        "bgp",
        "import-mrt-stream",
        &source.display().to_string(),
        "--workspace",
        &path("stream"),
        "--source-id",
        "collector-a",
        "--checkpoint",
        "dump-a",
    ]);
    assert!(stream.success(), "{}", stream.stderr_text());
    let chronology = depth(&[
        "bgp",
        "chronology",
        &path("stream/bgp.mrt-stream"),
        "--workspace",
        &path("chronology"),
        "--session-context",
        "mrt-subtype",
    ]);
    assert!(chronology.success(), "{}", chronology.stderr_text());
    let rows = std::fs::read_to_string(scratch.join("chronology/evidence.ndjson")).unwrap();
    assert!(rows.matches(ISSUE).count() >= 4);

    let refused = depth(&[
        "bgp",
        "export",
        &store,
        "--output",
        &path("refused.ndjson"),
        "--session-context",
        "inferred",
    ]);
    assert!(!refused.success());
    assert!(!scratch.join("refused.ndjson").exists());
}

/// A 200-route UPDATE replicates its attribute evidence per route past the
/// default per-record field budget. The export fails explicitly; an explicit
/// `--max-record-fields` raises the budget, never past the whole-batch
/// profile's 65,536.
#[test]
fn many_route_update_needs_an_explicit_record_field_budget() {
    let scratch = scratch!("pcap-bgp4mp-session-context");
    let mut nlri = Vec::new();
    for third in 0..200u8 {
        nlri.extend(prefix(24, &[10, 0, third]));
    }
    let wide = bgp::update(
        &[],
        &[
            base_attributes(65_551),
            attribute(FLAG_TRANSITIVE, NEXT_HOP, &[192, 0, 2, 9]),
        ]
        .concat(),
        &nlri,
    );
    let source = scratch.join("wide.mrt");
    std::fs::write(
        &source,
        message(&peer(1, 65_551, 65_552), mrt::MESSAGE_AS4, 100, &wide),
    )
    .unwrap();
    let depth = |arguments: &[&str]| cli::run(env!("CARGO_BIN_EXE_pcap-depth"), arguments);
    let path = |name: &str| scratch.join(name).display().to_string();
    let stream = depth(&[
        "bgp",
        "import-mrt-stream",
        &source.display().to_string(),
        "--workspace",
        &path("stream"),
        "--source-id",
        "collector-a",
        "--checkpoint",
        "dump-a",
    ]);
    assert!(stream.success(), "{}", stream.stderr_text());
    let chronology = |workspace: &str, fields: Option<&str>| {
        let store = path("stream/bgp.mrt-stream");
        let workspace = path(workspace);
        let mut arguments = vec![
            "bgp",
            "chronology",
            store.as_str(),
            "--workspace",
            workspace.as_str(),
            "--session-context",
            "mrt-subtype",
        ];
        if let Some(fields) = fields {
            arguments.extend(["--max-record-fields", fields]);
        }
        depth(&arguments)
    };
    let default = chronology("default", None);
    assert!(!default.success());
    assert!(default.stderr_text().contains("bgp_producer_route_fields"));
    assert!(!scratch.join("default/manifest.json").exists());
    assert!(!chronology("over", Some("65537")).success());
    assert!(!scratch.join("over").exists());
    let raised = chronology("raised", Some("65536"));
    assert!(raised.success(), "{}", raised.stderr_text());
    let rows = std::fs::read_to_string(scratch.join("raised/evidence.ndjson")).unwrap();
    assert!(rows.contains(BASIS) && rows.contains(ISSUE));
}

#[test]
fn a_collector_file_with_hundreds_of_peer_sessions_replays() {
    // More peer sessions than the per-record element budget (1,024).
    let scratch = scratch!("pcap-bgp4mp-session-context");
    let source = scratch.join("collector.mrt");
    let records: Vec<u8> = (0..1_100u32)
        .flat_map(|n| {
            let [.., high, low] = n.to_be_bytes();
            let peer = mrt::Bgp4mp::ipv4(
                65_000 + n,
                65_552,
                [198, 51, high, low],
                [198, 51, 100, 254],
            );
            state(&peer.as4(), 100, 1, 2)
        })
        .collect();
    std::fs::write(&source, records).unwrap();
    let depth = |arguments: &[&str]| cli::run(env!("CARGO_BIN_EXE_pcap-depth"), arguments);
    let path = |name: &str| scratch.join(name).display().to_string();
    let stream = depth(&[
        "bgp",
        "import-mrt-stream",
        &source.display().to_string(),
        "--workspace",
        &path("stream"),
        "--source-id",
        "collector-a",
        "--checkpoint",
        "dump-a",
    ]);
    assert!(stream.success(), "{}", stream.stderr_text());
    let chronology = depth(&[
        "bgp",
        "chronology",
        &path("stream/bgp.mrt-stream"),
        "--workspace",
        &path("chronology"),
    ]);
    assert!(chronology.success(), "{}", chronology.stderr_text());
}

#[test]
fn summary_rows_of_a_session_context_replay_are_refused_in_the_library() {
    // Summary rows cite witnesses without their issues, so the label would be lost.
    use pcap_evidence_bgp::persisted::{Query, VerifiedStore};
    let scratch = scratch!("pcap-bgp4mp-session-context");
    let path = scratch.join("subtype.mrt-store");
    import(&path, &mid_session_source(), SessionContext::Observed);
    let load = |session_context| {
        VerifiedStore::load(
            &path,
            4 * 1024 * 1024,
            MrtLimits::default(),
            Limits::default(),
            MrtReplayOptions {
                session_context,
                ..MrtReplayOptions::default()
            },
        )
        .unwrap()
    };
    let summary = Query::default();
    let subtype = load(SessionContext::MrtSubtype);
    let refused = subtype.query(&summary, &Limits::default()).unwrap_err();
    assert_eq!(refused.field, "bgp_persisted_options");
    let full = subtype
        .query_evidence(&summary, &Limits::default())
        .unwrap();
    assert!(full.contains(BASIS) && full.contains(ISSUE));
    load(SessionContext::Observed)
        .query(&summary, &Limits::default())
        .unwrap();
}
