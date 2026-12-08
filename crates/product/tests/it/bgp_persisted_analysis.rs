//! Finite source-built witnesses. Assertions derive from the explicit wire
//! announcements and caller expectations, not the analysis result builder.
use crate::refusal::refusal;
use pcap_evidence_bgp::{
    import::mrt::container::MrtLimits,
    persisted::{analysis::ExpectationProfile, Query, VerifiedStore},
    store::captured::JournalWriter,
    store::mrt_blob::MrtReplayOptions,
    wire::PcapMetadata,
};
use pcap_evidence_core::depth::Limits;
use pcap_evidence_core::ErrorCode;
use pcap_evidence_core::{
    provenance::{EvidenceBytes, PacketId},
    sha256,
};
use pcap_evidence_testkit::bgp::{self, as_path_segment, attribute, bmp, mrt, prefix, Open};
use pcap_evidence_testkit::{
    json::{self, Value},
    scratch,
    scratch::Scratch,
};
use std::fs;
fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    bgp::message(kind, body)
}
/// ORIGIN, a two-octet AS_PATH 65001, NEXT_HOP 192.0.2.9 and MULTI_EXIT_DISC `med`;
/// with `partial`, also a LARGE_COMMUNITY whose flags carry the partial bit. NLRI
/// 203.0.113.0/24.
fn update(med: u32, partial: bool) -> Vec<u8> {
    let mut attributes = [
        attribute(0x40, bgp::ORIGIN, &[0]),
        attribute(
            0x40,
            bgp::AS_PATH,
            &as_path_segment(bgp::AS_SEQUENCE, false, &[65001]),
        ),
        attribute(0x40, bgp::NEXT_HOP, &[192, 0, 2, 9]),
        attribute(0x80, bgp::MULTI_EXIT_DISC, &med.to_be_bytes()),
    ]
    .concat();
    if partial {
        attributes.extend(attribute(
            0xe0,
            bgp::LARGE_COMMUNITY,
            &[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3],
        ));
    }
    bgp::update(&[], &attributes, &prefix(24, &[203, 0, 113]))
}
/// An OPEN from AS 65001 with BGP identifier `192.0.2.<id>`.
fn open(id: u8) -> Vec<u8> {
    Open::new(65001, [192, 0, 2, id]).message()
}
/// An UPDATE with no withdrawn routes, attributes or NLRI: the IPv4 End-of-RIB marker.
fn end_of_rib() -> Vec<u8> {
    bgp::update(&[], &[], &[])
}
fn append(w: &mut JournalWriter, bytes: &[u8], record: &str, frame: u64, direction: u8, time: i64) {
    append_optional_time(w, bytes, record, frame, direction, Some(time));
}
fn append_optional_time(
    w: &mut JournalWriter,
    bytes: &[u8],
    record: &str,
    frame: u64,
    direction: u8,
    time: Option<i64>,
) {
    let e = EvidenceBytes::from_packet(
        bytes,
        PacketId {
            capture: [7; 32],
            frame,
            record_offset: frame * 100,
        },
        0,
    );
    w.message(
        1,
        &e,
        &PcapMetadata {
            source_id: "capture-a".into(),
            record_id: record.into(),
            observed_at_ns: time,
            session: Some(1),
            direction: Some(direction),
            peer: Some("192.0.2.1".into()),
            local: Some("192.0.2.100".into()),
        },
    )
    .unwrap();
}
fn fixture(updates: &[(u32, bool)], gap: bool) -> (Scratch, VerifiedStore) {
    let s = scratch!("bgp-analysis");
    let path = s.join("source.store");
    let mut w = JournalWriter::create(
        &path,
        "capture-a".into(),
        [7; 32],
        1_048_576,
        Limits::default(),
    )
    .unwrap();
    for d in [0, 1] {
        let open = open(d + 1);
        append(&mut w, &open, &format!("open-{d}"), 100 + d as u64, d, 10);
    }
    for (i, &(med, partial)) in updates.iter().enumerate() {
        append(
            &mut w,
            &update(med, partial),
            &format!("update-{i}"),
            i as u64 + 1,
            0,
            100 - i as i64,
        );
        if gap && i == 0 {
            w.gap(1, "gap-1", "synthetic bounded gap").unwrap();
        }
    }
    w.seal().unwrap();
    let v = VerifiedStore::load(
        &path,
        1_048_576,
        MrtLimits::default(),
        Limits::default(),
        MrtReplayOptions::default(),
    )
    .unwrap();
    (s, v)
}
fn profile(presence: &str, prefix: &str, asn: &str, coverage: &str) -> String {
    format!("schema=pcap-evidence.bgp.expectation-profile.v1\nprovenance=explicit-synthetic-caller\ntime_basis=source_occurrence_order\ncoverage={coverage}\nexpectation=row-1|{presence}|capture-a|capture-namespace-sha256:{}:captured-lifecycle:0|1|0|0|192.0.2.1|absent|0|1|1|{prefix}|absent|{asn}|unknown|unknown|unknown|unknown\n",sha256::hex(&[7;32]))
}
/// The status of the single expectation in an expectation result.
fn expectation_status(output: &str) -> String {
    json::document(output)
        .str_at("results[0].status")
        .to_string()
}
/// Whether a changes result's selector coverage has a witness whose route did not match.
fn not_matched_witness(output: &Value) -> bool {
    output
        .array_at("selector_coverage.witnesses")
        .iter()
        .any(|witness| witness.member_is("match_disposition", "not_matched"))
}
/// Whether a changes result has an event of `kind`.
fn has_event(output: &Value, kind: &str) -> bool {
    output
        .array_at("events")
        .iter()
        .any(|event| event.member_is("kind", kind))
}
#[test]
fn repeated_occurrences_and_complete_changes_follow_source_order() {
    let (_s, v) = fixture(&[(1, false), (1, false), (9, false)], false);
    let out = v.changes(&Query::default(), &Limits::default()).unwrap();
    let document = json::document(&out);
    let e: Vec<&Value> = document
        .array_at("events")
        .iter()
        .filter(|x| x.at("kind") == "announce")
        .collect();
    let record_ids = |events: &[&Value], path: &str| -> Vec<String> {
        events.iter().map(|x| x.str_at(path).to_string()).collect()
    };
    assert_eq!(
        record_ids(&e, "reference.record_id"),
        ["update-0", "update-1", "update-2"]
    );
    assert_eq!(
        record_ids(&e, "difference"),
        [
            "first_announcement_in_observed_segment",
            "unchanged_repeated_announcement",
            "complete_attribute_identity_changed"
        ]
    );
    assert!(e[0].at("before_reference").is_null());
    assert_eq!(
        record_ids(&e[1..], "before_reference.observation.record_id"),
        ["update-0", "update-1"]
    );
    assert!(e.iter().all(|x| {
        let scope = x.at("native_scope");
        scope.at("session") == "1"
            && *scope.at("generation") == json::dec(0)
            && *scope.at("direction") == 0u64
            && scope.at("peer") == "192.0.2.1"
            && *scope.at("captured_lifecycle") == json::dec(0)
    }));
    assert_eq!(document.at("route_installation_claimed"), &false, "{out}");
}
#[test]
fn observed_match_supports_present_and_contradicts_absent_with_all_repeats() {
    let (_s, v) = fixture(&[(1, false), (1, false)], false);
    for (presence, status) in [("present", "supported"), ("absent", "contradicted")] {
        let p = ExpectationProfile::parse(
            profile(presence, "203.0.113.0/24", "origin:65001", "unknown").as_bytes(),
            &Limits::default(),
        )
        .unwrap();
        let out = v.expectations(&p, &Limits::default()).unwrap();
        assert_eq!(expectation_status(&out), status, "{out}");
        assert!(out.contains("update-0"));
        assert!(out.contains("update-1"));
        assert_eq!(
            json::document(&out).str_at("verified_source_coverage"),
            "unknown"
        );
    }
}
#[test]
fn nonmatching_unknown_coverage_and_partial_attributes_remain_unresolved() {
    let (_s, v) = fixture(&[(1, false)], false);
    let p = ExpectationProfile::parse(
        profile("absent", "203.0.113.0/24", "origin:65002", "unknown").as_bytes(),
        &Limits::default(),
    )
    .unwrap();
    assert_eq!(
        expectation_status(&v.expectations(&p, &Limits::default()).unwrap()),
        "unresolved"
    );
    let (_s, v) = fixture(&[(1, true)], false);
    let p = ExpectationProfile::parse(
        profile(
            "absent",
            "203.0.113.0/24",
            "origin:65002",
            "caller_declared_complete",
        )
        .as_bytes(),
        &Limits::default(),
    )
    .unwrap();
    assert_eq!(
        expectation_status(&v.expectations(&p, &Limits::default()).unwrap()),
        "unresolved"
    );
}
#[test]
fn complete_coverage_declaration_remains_explicitly_conditional() {
    let (_s, v) = fixture(&[(1, false)], false);
    let p = ExpectationProfile::parse(
        profile(
            "absent",
            "203.0.113.0/24",
            "origin:65002",
            "caller_declared_complete",
        )
        .as_bytes(),
        &Limits::default(),
    )
    .unwrap();
    let out = v.expectations(&p, &Limits::default()).unwrap();
    assert_eq!(expectation_status(&out), "supported", "{out}");
    assert!(out.contains("conditional_on_caller_declared_complete_coverage"));
    assert_eq!(
        json::document(&out).str_at("verified_source_coverage"),
        "unknown"
    );
}
#[test]
fn gaps_break_comparisons_and_block_conditional_absence() {
    let (_s, v) = fixture(&[(1, false), (1, false)], true);
    let out = v.changes(&Query::default(), &Limits::default()).unwrap();
    assert!(has_event(&json::document(&out), "gap"), "{out}");
    assert!(!out.contains("unchanged_repeated_announcement"));
    let p = ExpectationProfile::parse(
        profile(
            "absent",
            "203.0.113.0/24",
            "origin:65002",
            "caller_declared_complete",
        )
        .as_bytes(),
        &Limits::default(),
    )
    .unwrap();
    let out = v.expectations(&p, &Limits::default()).unwrap();
    assert_eq!(expectation_status(&out), "unresolved", "{out}");
    assert!(out.contains("gap-1"));
}
#[test]
fn empty_sealed_store_cannot_establish_absence() {
    let s = scratch!("bgp-analysis");
    let path = s.join("empty.store");
    JournalWriter::create(&path, "capture-a".into(), [7; 32], 4096, Limits::default())
        .unwrap()
        .seal()
        .unwrap();
    let v = VerifiedStore::load(
        &path,
        4096,
        MrtLimits::default(),
        Limits::default(),
        MrtReplayOptions::default(),
    )
    .unwrap();
    let p = ExpectationProfile::parse(
        profile(
            "absent",
            "203.0.113.0/24",
            "unknown",
            "caller_declared_complete",
        )
        .as_bytes(),
        &Limits::default(),
    )
    .unwrap();
    let out = v.expectations(&p, &Limits::default()).unwrap();
    assert_eq!(expectation_status(&out), "unresolved", "{out}");
    assert!(out.contains("no_observed_exact_scope"));
}
#[test]
fn strict_profiles_reject_aliases_duplicates_and_mixed_scope() {
    let valid = profile("present", "203.0.113.0/24", "origin:65001", "unknown");
    for invalid in [
        valid.replace("|1|0|0|", "|1|00|0|"),
        valid.replace("|absent|0|1|1|", "|checkpoint|0|1|1|"),
        valid.replace("203.0.113.0/24", "203.0.113.1/24"),
        valid.replace("origin:65001", "origin:0"),
        format!("{valid}coverage=unknown\n"),
        valid.replace('\n', "\r\n"),
    ] {
        assert!(ExpectationProfile::parse(invalid.as_bytes(), &Limits::default()).is_err());
    }
}
#[test]
fn exact_output_byte_boundary_and_one_below_are_distinct() {
    let (_s, v) = fixture(&[(1, false)], false);
    let p = ExpectationProfile::parse(
        profile("present", "203.0.113.0/24", "origin:65001", "unknown").as_bytes(),
        &Limits::default(),
    )
    .unwrap();
    let out = v.expectations(&p, &Limits::default()).unwrap();
    let mut limit = Limits {
        output_bytes: out.len(),
        ..Limits::default()
    };
    assert_eq!(v.expectations(&p, &limit).unwrap(), out);
    limit.output_bytes -= 1;
    assert_eq!(
        refusal(v.expectations(&p, &limit)),
        (ErrorCode::LimitExceeded, "bgp_analysis_output")
    );
    let out = v.changes(&Query::default(), &Limits::default()).unwrap();
    let mut limit = Limits {
        output_bytes: out.len(),
        ..Limits::default()
    };
    assert_eq!(v.changes(&Query::default(), &limit).unwrap(), out);
    limit.output_bytes -= 1;
    assert_eq!(
        refusal(v.changes(&Query::default(), &limit)),
        (ErrorCode::LimitExceeded, "bgp_analysis_output")
    );
}
#[test]
fn explicit_eor_reset_end_and_lifecycle_reuse_are_retained() {
    let s = scratch!("bgp-analysis");
    let path = s.join("boundaries.store");
    let mut w = JournalWriter::create(
        &path,
        "capture-a".into(),
        [7; 32],
        1_048_576,
        Limits::default(),
    )
    .unwrap();
    for d in [0, 1] {
        append(
            &mut w,
            &open(d + 1),
            &format!("open-{d}"),
            100 + d as u64,
            d,
            10,
        );
    }
    append(&mut w, &update(1, false), "before-eor", 1, 0, 100);
    append(&mut w, &end_of_rib(), "eor", 2, 0, 101);
    w.reset(1, "explicit-reset", "synthetic reset").unwrap();
    w.end_session(1).unwrap();
    for d in [0, 1] {
        append(
            &mut w,
            &open(d + 1),
            &format!("reopen-{d}"),
            110 + d as u64,
            d,
            11,
        );
    }
    append(&mut w, &update(1, false), "reused-session-update", 3, 0, 99);
    w.end_session(1).unwrap();
    w.seal().unwrap();
    let v = VerifiedStore::load(
        &path,
        1_048_576,
        MrtLimits::default(),
        Limits::default(),
        MrtReplayOptions::default(),
    )
    .unwrap();
    let out = v.changes(&Query::default(), &Limits::default()).unwrap();
    let document = json::document(&out);
    for kind in ["end_of_rib", "reset", "end_session"] {
        assert!(has_event(&document, kind), "{kind}: {out}");
    }
    assert!(
        document.any_member("captured_lifecycle", &json::dec(1)),
        "{out}"
    );
    assert!(!out.contains("unchanged_repeated_announcement"));
}
#[test]
fn exact_profile_input_and_work_admission_boundaries() {
    let text = profile("present", "203.0.113.0/24", "origin:65001", "unknown");
    let mut limit = Limits {
        input_bytes: text.len(),
        ..Limits::default()
    };
    assert!(ExpectationProfile::parse(text.as_bytes(), &limit).is_ok());
    limit.input_bytes -= 1;
    assert_eq!(
        refusal(ExpectationProfile::parse(text.as_bytes(), &limit)),
        (ErrorCode::LimitExceeded, "bgp_expectation_profile")
    );
    let mut limit = Limits {
        work: text.len() * 6 + 4096,
        ..Limits::default()
    };
    assert!(ExpectationProfile::parse(text.as_bytes(), &limit).is_ok());
    limit.work -= 1;
    assert_eq!(
        refusal(ExpectationProfile::parse(text.as_bytes(), &limit)),
        (ErrorCode::LimitExceeded, "bgp_expectation_profile")
    );
    let mut limit = Limits {
        retained_bytes: text.len() * 6 + 4096,
        ..Limits::default()
    };
    assert!(ExpectationProfile::parse(text.as_bytes(), &limit).is_ok());
    limit.retained_bytes -= 1;
    assert_eq!(
        refusal(ExpectationProfile::parse(text.as_bytes(), &limit)),
        (ErrorCode::LimitExceeded, "bgp_expectation_profile")
    );
}
#[test]
fn scope_absence_tokens_and_lifecycle_are_exact() {
    let (_s, v) = fixture(&[(1, false)], false);
    for input in [
        profile(
            "present",
            "203.0.113.0/24",
            "origin:65001",
            "caller_declared_complete",
        )
        .replace("|192.0.2.1|absent|0|", "|absent|absent|0|"),
        profile(
            "present",
            "203.0.113.0/24",
            "origin:65001",
            "caller_declared_complete",
        )
        .replace(":captured-lifecycle:0", ":captured-lifecycle:1")
        .replace("|192.0.2.1|absent|0|", "|192.0.2.1|absent|1|"),
    ] {
        let p = ExpectationProfile::parse(input.as_bytes(), &Limits::default()).unwrap();
        let out = v.expectations(&p, &Limits::default()).unwrap();
        assert_eq!(expectation_status(&out), "unresolved", "{out}");
        assert!(out.contains("no_observed_exact_scope"));
    }
    let out = v
        .changes(
            &Query {
                source: Some("unrelated-source".into()),
                ..Query::default()
            },
            &Limits::default(),
        )
        .unwrap();
    assert!(json::document(&out).array_at("events").is_empty(), "{out}");
}
#[test]
fn changes_reject_terminal_row_selectors() {
    let (_s, v) = fixture(&[(1, false)], false);
    assert_eq!(
        refusal(v.changes(
            &Query {
                status: Some("active".into()),
                ..Query::default()
            },
            &Limits::default()
        )),
        (ErrorCode::ProtocolFraming, "bgp_changes_query")
    );
    assert_eq!(
        refusal(v.changes(
            &Query {
                version_index: Some(0),
                ..Query::default()
            },
            &Limits::default()
        )),
        (ErrorCode::ProtocolFraming, "bgp_changes_query")
    );
}
fn imported_update(width: usize, local_pref: bool) -> Vec<u8> {
    let mut attributes = [
        attribute(0x40, bgp::ORIGIN, &[0]),
        attribute(
            0x40,
            bgp::AS_PATH,
            &as_path_segment(bgp::AS_SEQUENCE, width != 2, &[65001]),
        ),
        attribute(0x40, bgp::NEXT_HOP, &[192, 0, 2, 9]),
    ]
    .concat();
    if local_pref {
        attributes.extend(attribute(0x40, bgp::LOCAL_PREF, &100u32.to_be_bytes()));
    }
    bgp::update(&[], &attributes, &prefix(24, &[203, 0, 113]))
}
/// BGP4MP between peer AS 65001 at `192.0.2.<peer>` and local AS 65000 at 192.0.2.254,
/// interface 7, or BMP from one peer (192.0.2.1, AS 65001) with pre- and post-policy
/// Route Monitoring. `gap` adds an UPDATE without LOCAL_PREF before the last one;
/// `sibling` adds a second peer (MRT) or the post-policy stream (BMP).
fn imported_source(format: &str, gap: bool, sibling: bool) -> Vec<u8> {
    let open = |asn: u16, id: u8| Open::new(asn, [192, 0, 2, id]).message();
    if format == "mrt" {
        let record = |peer: u8, subtype: u16, payload: &[u8]| {
            let header =
                mrt::Bgp4mp::ipv4(65001, 65000, [192, 0, 2, peer], [192, 0, 2, 254]).interface(7);
            mrt::record(100, mrt::BGP4MP, subtype, &header.message(payload))
        };
        let mut records = vec![
            record(1, 0, &[0, 3, 0, 4]),
            record(1, 1, &open(65001, 1)),
            record(1, 6, &open(65000, 254)),
            record(1, 0, &[0, 4, 0, 5]),
            record(1, 0, &[0, 5, 0, 6]),
            record(1, 1, &imported_update(2, true)),
        ];
        if sibling {
            // A separate peer owns a separate canonical session/partition.
            // The opposite direction of peer 1 shares its Gap scope.
            records.extend([
                record(2, 0, &[0, 3, 0, 4]),
                record(2, 1, &open(65001, 2)),
                record(2, 6, &open(65000, 254)),
                record(2, 0, &[0, 4, 0, 5]),
                record(2, 0, &[0, 5, 0, 6]),
                record(2, 1, &imported_update(2, true)),
            ]);
        }
        if gap {
            records.push(record(1, 1, &imported_update(2, false)));
        }
        records.push(record(1, 1, &imported_update(2, true)));
        if sibling {
            records.push(record(2, 1, &imported_update(2, true)));
        }
        records.concat()
    } else {
        let peer = |flags: u8| {
            bmp::PeerHeader::ipv4([192, 0, 2, 1], 65001, [192, 0, 2, 1])
                .flags(flags)
                .time(100, 0)
        };
        let rm = |flags: u8, complete: bool| {
            bmp::route_monitoring(&peer(flags), &imported_update(4, complete))
        };
        let up = bmp::PeerUp {
            local_address: bmp::mapped([192, 0, 2, 254]),
            local_port: 179,
            remote_port: 40000,
            sent_open: open(65000, 254),
            received_open: open(65001, 1),
            information: Vec::new(),
        }
        .message(&peer(0));
        let mut records = vec![up, rm(0, true)];
        if sibling {
            records.push(rm(0x40, true));
        }
        if gap {
            records.push(rm(0, false));
        }
        records.push(rm(0, true));
        if sibling {
            records.push(rm(0x40, true));
        }
        records.concat()
    }
}
fn native_import_fixture(format: &str, gap: bool, sibling: bool) -> (Scratch, VerifiedStore) {
    use pcap_evidence_bgp::{
        import::bmp::container::{BmpLimits, BmpSource},
        import::mrt::container::MrtSource,
        store::bmp_blob as bgp_bmp_store,
        store::mrt_blob as bgp_mrt_store,
        wire::PeerRelationship,
    };
    let scratch = scratch!("bgp-analysis");
    let path = scratch.join("source.store");
    let bytes = imported_source(format, gap, sibling);
    let options = MrtReplayOptions {
        peer_relationship: Some(PeerRelationship::Internal),
        ..Default::default()
    };
    if format == "mrt" {
        bgp_mrt_store::create_with_options(
            &path,
            &bytes,
            MrtSource {
                source_id: "collector".into(),
                checkpoint_id: "checkpoint-a".into(),
            },
            1_048_576,
            MrtLimits::default(),
            Limits::default(),
            options,
        )
        .unwrap();
    } else {
        bgp_bmp_store::create_with_options(
            &path,
            &bytes,
            BmpSource {
                source_id: "collector".into(),
                checkpoint_id: "checkpoint-a".into(),
            },
            1_048_576,
            BmpLimits::default(),
            Limits::default(),
            bgp_bmp_store::BmpReplayOptions {
                peer_relationship: options.peer_relationship,
            },
        )
        .unwrap();
    }
    let store = VerifiedStore::load(
        &path,
        1_048_576,
        MrtLimits::default(),
        Limits::default(),
        options,
    )
    .unwrap();
    (scratch, store)
}
#[test]
fn native_mrt_and_bmp_route_free_gaps_break_exact_predecessors() {
    for format in ["mrt", "bmp"] {
        let (_s, positive) = native_import_fixture(format, false, false);
        let out = positive
            .changes(&Query::default(), &Limits::default())
            .unwrap();
        assert!(
            out.contains("unchanged_repeated_announcement"),
            "{format}: {out}"
        );
        let (_s, negative) = native_import_fixture(format, true, false);
        let native_gap = negative
            .imported_source_events()
            .iter()
            .find(|e| {
                matches!(
                    e.kind,
                    pcap_evidence_bgp::model::source::ImportedSourceEventKind::ContinuityGap
                ) && e.observation_index.is_some()
            })
            .expect("owning route-free native gap reaches typed archive");
        let observation = &negative.observations()[native_gap.observation_index.unwrap()];
        assert!(observation.routes().is_empty());
        let out = negative
            .changes(&Query::default(), &Limits::default())
            .unwrap();
        assert!(
            out.contains(r#""kind":"continuity_gap""#),
            "{format}: {out}"
        );
        assert!(
            !out.contains("unchanged_repeated_announcement"),
            "{format}: {out}"
        );
    }
}
#[test]
fn filtered_native_gap_cannot_bridge_selected_events_and_sibling_remains_valid() {
    for format in ["mrt", "bmp"] {
        let (_s, store) = native_import_fixture(format, true, true);
        let scopes: Vec<_> = store
            .observations()
            .iter()
            .filter(|observation| !observation.routes().is_empty())
            .filter_map(|observation| observation.import_context())
            .map(|context| pcap_evidence_bgp::rib::adj_rib_in::RibScope {
                source: pcap_evidence_bgp::session::observer::SourcePartition::from_import_context(
                    context,
                    &Limits::default(),
                )
                .unwrap(),
                session: context.session.clone(),
                generation: context.generation,
                direction: context.direction,
                peer: context.peer.clone(),
            })
            .collect();
        let main = &scopes[0];
        let sibling = scopes
            .iter()
            .find(|scope| scope.source != main.source || scope.session != main.session)
            .expect("sibling has an independent canonical partition or session");
        let effects: Vec<_> = store
            .imported_source_events()
            .iter()
            .flat_map(|event| &event.native_continuity)
            .filter(|effect| !effect.is_reset())
            .collect();
        assert!(effects.iter().any(|effect| effect.affects_scope(main)));
        assert!(effects.iter().all(|effect| !effect.affects_scope(sibling)));
        // A known nonmatching next hop excludes every announcement, but the
        // complete source predecessor/boundary walk still executes.
        let out = store
            .changes(
                &Query {
                    next_hop: Some("192.0.2.8".parse().unwrap()),
                    ..Query::default()
                },
                &Limits::default(),
            )
            .unwrap();
        assert!(out.contains(r#""kind":"continuity_gap""#), "{out}");
        assert!(!out.contains("unchanged_repeated_announcement"));
        let all = store
            .changes(&Query::default(), &Limits::default())
            .unwrap();
        assert_eq!(
            all.matches("unchanged_repeated_announcement").count(),
            1,
            "one exact sibling remains continuous: {format}: {all}"
        );
    }
}
#[test]
fn captured_partition_profile_copies_query_native_partition_exactly() {
    let (_s, store) = fixture(&[(1, false)], false);
    let partition = format!(
        "capture-namespace-sha256:{}:captured-lifecycle:0",
        sha256::hex(&[7; 32])
    );
    let query = Query {
        partition: Some(partition.clone()),
        prefix: Some("203.0.113.0/24".into()),
        ..Query::default()
    };
    assert!(store
        .query(&query, &Limits::default())
        .unwrap()
        .contains(&partition));
    assert!(has_event(
        &json::document(store.changes(&query, &Limits::default()).unwrap()),
        "announce"
    ));
    let p = ExpectationProfile::parse(
        profile("present", "203.0.113.0/24", "origin:65001", "unknown").as_bytes(),
        &Limits::default(),
    )
    .unwrap();
    assert_eq!(
        expectation_status(&store.expectations(&p, &Limits::default()).unwrap()),
        "supported"
    );
    let invalid = profile("present", "203.0.113.0/24", "origin:65001", "unknown")
        .replace(":captured-lifecycle:0", ":captured-lifecycle:1");
    assert_eq!(
        refusal(ExpectationProfile::parse(
            invalid.as_bytes(),
            &Limits::default()
        )),
        (ErrorCode::ProtocolFraming, "bgp_expectation_profile")
    );
}
#[test]
fn unknown_generation_boundary_remains_uncertain_after_first_observed_generation() {
    let scratch = scratch!("bgp-analysis");
    let path = scratch.join("initial-gap.store");
    let mut writer = JournalWriter::create(
        &path,
        "capture-a".into(),
        [7; 32],
        1_048_576,
        Limits::default(),
    )
    .unwrap();
    writer
        .gap(1, "gap-before-generation", "synthetic initial gap")
        .unwrap();
    for d in [0, 1] {
        append(
            &mut writer,
            &open(d + 1),
            &format!("open-{d}"),
            100 + d as u64,
            d,
            10,
        );
    }
    append(&mut writer, &update(1, false), "valid-after-gap", 1, 0, 100);
    writer.seal().unwrap();
    let store = VerifiedStore::load(
        &path,
        1_048_576,
        MrtLimits::default(),
        Limits::default(),
        MrtReplayOptions::default(),
    )
    .unwrap();
    assert_eq!(store.captured_source_events()[0].scopes[0].generation, None);
    let p = ExpectationProfile::parse(
        profile(
            "absent",
            "203.0.113.0/24",
            "origin:65002",
            "caller_declared_complete",
        )
        .as_bytes(),
        &Limits::default(),
    )
    .unwrap();
    let out = store.expectations(&p, &Limits::default()).unwrap();
    assert_eq!(expectation_status(&out), "unresolved", "{out}");
    assert!(out.contains("gap-before-generation"));
}
#[test]
fn changes_preserves_unknown_field_availability_despite_another_known_no() {
    use pcap_evidence_bgp::persisted::evidence::{AsnRole, AsnSelector};
    let scratch = scratch!("bgp-analysis");
    let path = scratch.join("as-set.store");
    let mut writer = JournalWriter::create(
        &path,
        "capture-a".into(),
        [7; 32],
        1_048_576,
        Limits::default(),
    )
    .unwrap();
    for d in [0, 1] {
        append(
            &mut writer,
            &open(d + 1),
            &format!("open-{d}"),
            100 + d as u64,
            d,
            10,
        );
    }
    let mut set = update(1, false);
    set[30] = 1;
    append(&mut writer, &set, "as-set-route", 1, 0, 100);
    writer.seal().unwrap();
    let store = VerifiedStore::load(
        &path,
        1_048_576,
        MrtLimits::default(),
        Limits::default(),
        MrtReplayOptions::default(),
    )
    .unwrap();
    let out = store
        .changes(
            &Query {
                asn: Some(AsnSelector {
                    asn: 65001,
                    role: AsnRole::Origin,
                }),
                next_hop: Some("192.0.2.8".parse().unwrap()),
                ..Query::default()
            },
            &Limits::default(),
        )
        .unwrap();
    assert!(out.contains("unresolved_asn"));
    let document = json::document(&out);
    assert!(not_matched_witness(&document), "{out}");
    assert!(!document.any_member("kind", "announce"), "{out}");
    assert_eq!(
        document.str_at("selector_coverage.source_coverage"),
        "unknown"
    );
}
#[test]
fn profile_file_read_admits_input_work_and_retained_before_reading() {
    let scratch = scratch!("bgp-analysis");
    let path = scratch.join("profile.txt");
    let text = profile("present", "203.0.113.0/24", "origin:65001", "unknown");
    fs::write(&path, &text).unwrap();
    for target in ["input", "work", "retained"] {
        let mut limit = Limits::default();
        let exact = if target == "input" {
            text.len()
        } else {
            text.len() * 6 + 4096
        };
        match target {
            "input" => limit.input_bytes = exact,
            "work" => limit.work = exact,
            _ => limit.retained_bytes = exact,
        };
        assert!(ExpectationProfile::read(&path, &limit).is_ok());
        match target {
            "input" => limit.input_bytes -= 1,
            "work" => limit.work -= 1,
            _ => limit.retained_bytes -= 1,
        };
        assert_eq!(
            refusal(ExpectationProfile::read(&path, &limit)),
            (ErrorCode::LimitExceeded, "bgp_expectation_profile")
        );
    }
}
/// The total length of every array held by a member called `spans`, `packets`,
/// `provenance` or `ranges`, at any depth.
fn aggregate_spans(output: &str) -> usize {
    fn count(value: &Value) -> usize {
        match value {
            Value::Array(items) => items.iter().map(count).sum(),
            Value::Object(members) => members
                .iter()
                .map(|(name, item)| {
                    let carried = match item {
                        Value::Array(items)
                            if ["spans", "packets", "provenance", "ranges"]
                                .contains(&name.as_str()) =>
                        {
                            items.len()
                        }
                        _ => 0,
                    };
                    count(item) + carried
                })
                .sum(),
            _ => 0,
        }
    }
    count(&json::document(output))
}
#[test]
fn both_outputs_admit_aggregate_span_references_at_exact_and_one_below() {
    let (_scratch, store) = fixture(&[(1, false)], false);
    let changes = store
        .changes(&Query::default(), &Limits::default())
        .unwrap();
    let spans = aggregate_spans(&changes);
    assert!(spans > 1);
    let mut limits = Limits {
        spans,
        ..Limits::default()
    };
    assert_eq!(store.changes(&Query::default(), &limits).unwrap(), changes);
    limits.spans -= 1;
    let error = store.changes(&Query::default(), &limits).unwrap_err();
    assert!(
        error.to_string().contains("bgp_analysis_spans"),
        "owning aggregate span guard: {error}"
    );
    // The captured match has journal coordinates but no counted packet span
    // arrays in this projection. Use owning native imported provenance instead.
    let (_import_scratch, imported) = native_import_fixture("mrt", false, false);
    let o = imported
        .observations()
        .iter()
        .find(|o| !o.routes().is_empty())
        .unwrap();
    let context = o.import_context().unwrap();
    let partition = pcap_evidence_bgp::session::observer::SourcePartition::from_import_context(
        context,
        &Limits::default(),
    )
    .unwrap();
    let text = format!(
        "schema=pcap-evidence.bgp.expectation-profile.v1\nprovenance=finite-native-source\ntime_basis=source_occurrence_order\ncoverage=unknown\nexpectation=native-present|present|{}|{}|{}|{}|{}|{}|{}|absent|1|1|203.0.113.0/24|absent|origin:65001|unknown|unknown|unknown|unknown\n",
        context.source_id, partition.partition_id, context.session, context.generation,
        context.direction.map_or_else(|| "absent".into(), |d| d.to_string()),
        context.peer.as_deref().unwrap_or("absent"), context.checkpoint_id,
    );
    let p = ExpectationProfile::parse(text.as_bytes(), &Limits::default()).unwrap();
    let expected = imported.expectations(&p, &Limits::default()).unwrap();
    assert_eq!(expectation_status(&expected), "supported", "{expected}");
    let spans = aggregate_spans(&expected);
    assert!(spans > 1);
    let mut limits = Limits {
        spans,
        ..Limits::default()
    };
    assert_eq!(imported.expectations(&p, &limits).unwrap(), expected);
    limits.spans -= 1;
    let error = imported.expectations(&p, &limits).unwrap_err();
    assert!(
        error.to_string().contains("bgp_analysis_spans"),
        "owning aggregate span guard: {error}"
    );
}

#[test]
fn selected_a_unselected_b_selected_a_uses_b_as_exact_predecessor() {
    use pcap_evidence_bgp::persisted::evidence::{AsnRole, AsnSelector};
    let scratch = scratch!("bgp-analysis");
    let path = scratch.join("filtered-predecessor.store");
    let mut writer = JournalWriter::create(
        &path,
        "capture-a".into(),
        [7; 32],
        1_048_576,
        Limits::default(),
    )
    .unwrap();
    for d in [0, 1] {
        append(
            &mut writer,
            &open(d + 1),
            &format!("open-{d}"),
            100 + d as u64,
            d,
            10,
        );
    }
    append(&mut writer, &update(1, false), "selected-a1", 1, 0, 100);
    let mut middle = update(1, false);
    middle[32..34].copy_from_slice(&65002u16.to_be_bytes());
    append(&mut writer, &middle, "unselected-b", 2, 0, 101);
    append(&mut writer, &update(1, false), "selected-a2", 3, 0, 102);
    writer.seal().unwrap();
    let store = VerifiedStore::load(
        &path,
        1_048_576,
        MrtLimits::default(),
        Limits::default(),
        MrtReplayOptions::default(),
    )
    .unwrap();
    let output = store
        .changes(
            &Query {
                asn: Some(AsnSelector {
                    asn: 65001,
                    role: AsnRole::Origin,
                }),
                ..Query::default()
            },
            &Limits::default(),
        )
        .unwrap();
    assert!(!output.contains("unchanged_repeated_announcement"));
    let document = json::document(&output);
    let e: Vec<&Value> = document
        .array_at("events")
        .iter()
        .filter(|x| x.at("kind") == "announce")
        .collect();
    assert_eq!(e.len(), 2, "{output}");
    let last = e[1];
    assert_eq!(last.at("reference.record_id"), "selected-a2");
    assert_eq!(
        last.at("before_reference.observation.record_id"),
        "unselected-b"
    );
    assert_eq!(last.at("before_reference.route_index"), &json::dec(0));
    assert_eq!(last.at("difference"), "complete_attribute_identity_changed");
}
#[test]
fn missing_reported_time_and_attribute_no_preserve_availability_without_fabricating_mismatches() {
    use pcap_evidence_bgp::{
        model::source::ClockPolicy,
        persisted::query::{PrefixRelation, PrefixSelector, ReportedTimeWindow},
    };
    let scratch = scratch!("bgp-analysis");
    let path = scratch.join("no-time.store");
    let mut writer = JournalWriter::create(
        &path,
        "capture-a".into(),
        [7; 32],
        1_048_576,
        Limits::default(),
    )
    .unwrap();
    for d in [0, 1] {
        append(
            &mut writer,
            &open(d + 1),
            &format!("open-{d}"),
            100 + d as u64,
            d,
            10,
        );
    }
    append_optional_time(&mut writer, &update(1, false), "no-time-route", 1, 0, None);
    writer.seal().unwrap();
    let store = VerifiedStore::load(
        &path,
        1_048_576,
        MrtLimits::default(),
        Limits::default(),
        MrtReplayOptions::default(),
    )
    .unwrap();
    let window = ReportedTimeWindow {
        source: "capture-a".into(),
        clock_policy: ClockPolicy::SourceLabel,
        clock_id: format!("capture:{}", sha256::hex(&[7; 32])),
        start_ns: 0,
        end_ns: 1000,
    };
    let mut query = Query {
        next_hop: Some("192.0.2.8".parse().unwrap()),
        time_window: Some(window.clone()),
        prefix_selector: Some(
            PrefixSelector::parse("203.0.113.0/24", PrefixRelation::Exact).unwrap(),
        ),
        ..Query::default()
    };
    let output = store.changes(&query, &Limits::default()).unwrap();
    assert!(output.contains("missing_reported_clock_or_time"));
    let document = json::document(&output);
    assert!(not_matched_witness(&document), "{output}");
    assert!(!document.any_member("kind", "announce"), "{output}");
    assert!(!output.contains("unsupported_prefix"));
    query.time_window.as_mut().unwrap().source = "other-source".into();
    let output = store.changes(&query, &Limits::default()).unwrap();
    assert!(!output.contains("missing_reported_clock_or_time"));
    let (_known_scratch, known) = fixture(&[(1, false)], false);
    query.time_window = Some(window);
    query.time_window.as_mut().unwrap().clock_id = "other-clock".into();
    let output = known.changes(&query, &Limits::default()).unwrap();
    assert!(!output.contains("missing_reported_clock_or_time"));
    assert!(!json::document(&output).any_member("kind", "announce"));
    query.time_window.as_mut().unwrap().clock_id = format!("capture:{}", sha256::hex(&[7; 32]));
    query.next_hop = Some("192.0.2.9".parse().unwrap());
    let output = known.changes(&query, &Limits::default()).unwrap();
    assert!(has_event(&json::document(&output), "announce"), "{output}");
    assert!(!output.contains("missing_reported_clock_or_time"));
    assert!(!output.contains("unsupported_prefix"));
}

// Sealed native captured effect regressions: no new carrier API is required
// to compile these against the pre-repair source. The direct typed producer
// trace proves fixture reachability; analysis expectations come from the
// continuity contract and the explicit source occurrence sequence.
struct CapturedEffectRecord {
    session: u64,
    record: String,
    frame: u64,
    direction: u8,
    bytes: Vec<u8>,
}
fn effect_record(
    session: u64,
    record: &str,
    frame: u64,
    direction: u8,
    bytes: Vec<u8>,
) -> CapturedEffectRecord {
    CapturedEffectRecord {
        session,
        record: record.into(),
        frame,
        direction,
        bytes,
    }
}
fn effect_open() -> Vec<u8> {
    open(1)
}
fn effect_opens(session: u64, frame: u64) -> Vec<CapturedEffectRecord> {
    vec![
        effect_record(
            session,
            &format!("session-{session}-open-0"),
            frame,
            0,
            effect_open(),
        ),
        effect_record(
            session,
            &format!("session-{session}-open-1"),
            frame + 1,
            1,
            effect_open(),
        ),
    ]
}
fn mp_opaque_effect_update() -> Vec<u8> {
    // Complete legacy attribute encodings plus unsupported MP family25/1,
    // with MP NLRI retained as opaque. No ordinary NLRI occurs in this record.
    let attributes = [
        attribute(0x40, bgp::ORIGIN, &[0]),
        attribute(
            0x40,
            bgp::AS_PATH,
            &as_path_segment(bgp::AS_SEQUENCE, false, &[65001]),
        ),
        attribute(0x40, bgp::NEXT_HOP, &[192, 0, 2, 9]),
        attribute(
            0x80,
            bgp::MP_REACH_NLRI,
            &[0, 25, 1, 4, 192, 0, 2, 9, 0, 24, 203, 0, 113],
        ),
    ]
    .concat();
    bgp::update(&[], &attributes, &[])
}
struct NativeGapProof {
    record: String,
    reason: String,
    session: String,
    generation: u64,
}
fn sealed_captured_effect_fixture(
    records: Vec<CapturedEffectRecord>,
) -> (Scratch, VerifiedStore, Vec<NativeGapProof>, usize) {
    use pcap_evidence_bgp::{
        pipeline::captured::CapturedSessionPipeline, rib::adj_rib_in::RibEventKind,
    };
    let scratch = scratch!("bgp-analysis");
    let path = scratch.join("native-effects.store");
    let mut writer = JournalWriter::create(
        &path,
        "capture-a".into(),
        [7; 32],
        1_048_576,
        Limits::default(),
    )
    .unwrap();
    let mut pipelines = std::collections::BTreeMap::new();
    let mut gaps = Vec::new();
    let mut inert_replays = 0;
    for r in records {
        let evidence = EvidenceBytes::from_packet(
            &r.bytes,
            PacketId {
                capture: [7; 32],
                frame: r.frame,
                record_offset: r.frame * 100,
            },
            0,
        );
        let metadata = PcapMetadata {
            source_id: "capture-a".into(),
            record_id: r.record.clone(),
            observed_at_ns: Some(r.frame as i64),
            session: Some(r.session),
            direction: Some(r.direction),
            peer: Some("192.0.2.1".into()),
            local: Some("192.0.2.100".into()),
        };
        let pipeline = pipelines.entry(r.session).or_insert_with(|| {
            CapturedSessionPipeline::new([7; 32], "capture-a".into(), r.session, Limits::default())
                .unwrap()
        });
        let before = pipeline.rib().events().len();
        let gap_before = pipeline.rib().gaps().len();
        let receipt = pipeline.apply_message(&evidence, metadata.clone()).unwrap();
        if receipt.replayed {
            inert_replays += 1;
            assert_eq!(
                pipeline.rib().events().len(),
                before,
                "immutable old source replay must be natively inert"
            );
        }
        for event in &pipeline.rib().events()[before..] {
            if let RibEventKind::Gap { reason } = &event.kind {
                gaps.push(NativeGapProof {
                    record: event.record_id.clone(),
                    reason: reason.clone(),
                    session: event.scope.session.clone(),
                    generation: event.scope.generation,
                });
            }
        }
        // An applied identity collision may quarantine without appending a
        // new immutable native event. Its actual gap index is still evidence.
        for (scope, record) in &pipeline.rib().gaps()[gap_before..] {
            if !gaps.iter().any(|g| g.record == *record) {
                gaps.push(NativeGapProof {
                    record: record.clone(),
                    reason: "native_quarantine_without_new_event".into(),
                    session: scope.session.clone(),
                    generation: scope.generation,
                });
            }
        }
        writer.message(r.session, &evidence, &metadata).unwrap();
    }
    writer.seal().unwrap();
    let store = VerifiedStore::load(
        &path,
        1_048_576,
        MrtLimits::default(),
        Limits::default(),
        MrtReplayOptions::default(),
    )
    .unwrap();
    (scratch, store, gaps, inert_replays)
}
fn decoded_gap_absence(store: &VerifiedStore) -> String {
    let p = ExpectationProfile::parse(
        profile(
            "absent",
            "203.0.113.0/24",
            "origin:65002",
            "caller_declared_complete",
        )
        .as_bytes(),
        &Limits::default(),
    )
    .unwrap();
    store.expectations(&p, &Limits::default()).unwrap()
}
#[test]
fn captured_decoded_gap_mp_opaque_breaks_sealed_source_predecessor() {
    let mut records = effect_opens(1, 100);
    records.push(effect_record(1, "before-mp-gap", 1, 0, update(1, false)));
    records.push(effect_record(
        1,
        "mp-native-gap",
        2,
        0,
        mp_opaque_effect_update(),
    ));
    records.push(effect_record(1, "after-mp-gap", 3, 0, update(1, false)));
    let (_scratch, store, gaps, _) = sealed_captured_effect_fixture(records);
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].reason, "decoded_update_opaque_route_evidence");
    assert_eq!(gaps[0].session, "1");
    assert_eq!(gaps[0].generation, 0);
    assert!(store
        .observations()
        .iter()
        .find(|o| o.source().record_id == "mp-native-gap")
        .unwrap()
        .routes()
        .is_empty());
    let output = store
        .changes(&Query::default(), &Limits::default())
        .unwrap();
    assert!(
        !output.contains("unchanged_repeated_announcement"),
        "same sealed source cannot compare across actual native Gap: {output}"
    );
    assert!(
        output.contains("decoded_update_opaque_route_evidence"),
        "actual native barrier witness retained: {output}"
    );
}
#[test]
fn captured_decoded_gap_ordinary_before_first_route_blocks_conditional_absence() {
    // Unilateral ADD-PATH send advertisement leaves ordinary IPv4 layout
    // unresolved; the producer retains this UPDATE as route-free opaque NLRI.
    let unilateral = Open::new(65001, [192, 0, 2, 1])
        .capabilities(&bgp::capability(bgp::CAPABILITY_ADD_PATH, &[0, 1, 1, 2]))
        .message();
    let records = vec![
        effect_record(1, "unilateral-addpath-open", 100, 0, unilateral),
        effect_record(1, "ordinary-native-gap", 1, 0, update(1, false)),
    ];
    let (_scratch, store, gaps, _) = sealed_captured_effect_fixture(records);
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].record, "ordinary-native-gap");
    assert_eq!(gaps[0].reason, "decoded_update_opaque_route_evidence");
    assert!(store.observations().iter().all(|o| o.routes().is_empty()));
    let output = decoded_gap_absence(&store);
    assert!(
        expectation_status(&output) == "unresolved",
        "opaque ordinary source Gap is not caller-conditional absence proof: {output}"
    );
    assert!(output.contains("ordinary-native-gap"));
}
#[test]
fn captured_decoded_gap_mp_before_first_route_blocks_conditional_absence() {
    let mut records = effect_opens(1, 100);
    records.push(effect_record(
        1,
        "early-mp-gap",
        1,
        0,
        mp_opaque_effect_update(),
    ));
    records.push(effect_record(1, "first-after-gap", 2, 0, update(1, false)));
    let (_scratch, store, gaps, _) = sealed_captured_effect_fixture(records);
    assert_eq!(gaps.len(), 1);
    let output = decoded_gap_absence(&store);
    assert!(
        expectation_status(&output) == "unresolved",
        "before-first-route native Gap remains uncertainty: {output}"
    );
    assert!(output.contains("early-mp-gap"));
}
#[test]
fn captured_decoded_gap_contradictory_open_is_actual_bilateral_uncertainty() {
    let mut records = effect_opens(1, 100);
    records.push(effect_record(
        1,
        "before-open-conflict",
        1,
        0,
        update(1, false),
    ));
    let mut changed = effect_open();
    changed[23] = 91;
    records.push(effect_record(1, "contradictory-open", 2, 0, changed));
    let (_scratch, store, gaps, _) = sealed_captured_effect_fixture(records);
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].reason, "captured_open_content_contradiction");
    let output = decoded_gap_absence(&store);
    assert!(
        expectation_status(&output) == "unresolved",
        "actual contradictory OPEN native Gap remains uncertainty: {output}"
    );
    assert!(output.contains("contradictory-open"));
}
#[test]
fn captured_decoded_gap_identity_conflict_preserves_native_quarantine_uncertainty() {
    let mut records = effect_opens(1, 100);
    records.push(effect_record(
        1,
        "same-source-identity",
        1,
        0,
        update(1, false),
    ));
    records.push(effect_record(
        1,
        "same-source-identity",
        2,
        0,
        update(9, false),
    ));
    let (_scratch, store, gaps, _) = sealed_captured_effect_fixture(records);
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].record, "same-source-identity");
    let output = decoded_gap_absence(&store);
    assert!(
        expectation_status(&output) == "unresolved",
        "native identity conflict is uncertainty: {output}"
    );
}
#[test]
fn captured_decoded_gap_does_not_clear_unrelated_captured_session() {
    let mut records = effect_opens(1, 100);
    records.extend(effect_opens(2, 200));
    records.push(effect_record(1, "session1-before", 1, 0, update(1, false)));
    records.push(effect_record(2, "session2-before", 2, 0, update(1, false)));
    records.push(effect_record(
        1,
        "session1-mp-gap",
        3,
        0,
        mp_opaque_effect_update(),
    ));
    records.push(effect_record(1, "session1-after", 4, 0, update(1, false)));
    records.push(effect_record(2, "session2-after", 5, 0, update(1, false)));
    let (_scratch, store, gaps, _) = sealed_captured_effect_fixture(records);
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].session, "1");
    let output = store
        .changes(&Query::default(), &Limits::default())
        .unwrap();
    assert_eq!(
        output.matches("unchanged_repeated_announcement").count(),
        1,
        "only unrelated session remains continuous: {output}"
    );
}
#[test]
fn captured_decoded_gap_immutable_replay_does_not_reapply_old_barrier() {
    let mut records = effect_opens(1, 100);
    records.push(effect_record(
        1,
        "before-replayed-gap",
        1,
        0,
        update(1, false),
    ));
    records.push(effect_record(
        1,
        "immutable-gap",
        2,
        0,
        mp_opaque_effect_update(),
    ));
    records.push(effect_record(1, "after-first-gap", 3, 0, update(1, false)));
    records.push(effect_record(
        1,
        "immutable-gap",
        2,
        0,
        mp_opaque_effect_update(),
    ));
    records.push(effect_record(
        1,
        "after-inert-replay",
        4,
        0,
        update(1, false),
    ));
    let (_scratch, store, gaps, replays) = sealed_captured_effect_fixture(records);
    assert_eq!(gaps.len(), 1);
    assert_eq!(replays, 1);
    let output = store
        .changes(&Query::default(), &Limits::default())
        .unwrap();
    assert_eq!(
        output.matches("unchanged_repeated_announcement").count(),
        1,
        "only post-gap immutable replay repeat remains comparable: {output}"
    );
    let document = json::document(&output);
    // Keyed by record ID; a later event replaces an earlier one with the same ID.
    let mut e = std::collections::BTreeMap::new();
    for x in document
        .array_at("events")
        .iter()
        .filter(|x| x.at("kind") == "announce")
    {
        e.insert(x.at("reference.record_id").to_string(), x);
    }
    let event = |id: &str| e[&Value::String(id.into()).to_string()];
    assert!(event("after-first-gap").at("before_reference").is_null());
    assert_eq!(
        event("after-inert-replay").at("before_reference.observation.record_id"),
        "after-first-gap"
    );
}
#[test]
fn captured_decoded_gap_valid_empty_non_eor_and_eor_controls_preserve_continuity() {
    for (label, control, eor) in [
        (
            "empty-non-eor",
            bgp::update(&[], &attribute(0x40, bgp::ORIGIN, &[0]), &[]),
            false,
        ),
        ("explicit-eor", end_of_rib(), true),
    ] {
        let mut records = effect_opens(1, 100);
        records.push(effect_record(
            1,
            "before-valid-control",
            1,
            0,
            update(1, false),
        ));
        records.push(effect_record(1, label, 2, 0, control));
        records.push(effect_record(
            1,
            "after-valid-control",
            3,
            0,
            update(1, false),
        ));
        let (_scratch, store, gaps, _) = sealed_captured_effect_fixture(records);
        assert!(gaps.is_empty());
        let o = store
            .observations()
            .iter()
            .find(|o| o.source().record_id == label)
            .unwrap();
        assert!(o.routes().is_empty());
        assert_eq!(!o.end_of_rib_families().unwrap().unwrap().is_empty(), eor);
        let output = store
            .changes(&Query::default(), &Limits::default())
            .unwrap();
        assert_eq!(
            output.matches("unchanged_repeated_announcement").count(),
            1,
            "valid control preserves comparable source: {output}"
        );
        let expected = decoded_gap_absence(&store);
        assert!(expected.contains("conditional_on_caller_declared_complete_coverage"));
        assert_eq!(expectation_status(&expected), "supported", "{expected}");
        assert_eq!(
            json::document(&expected).str_at("verified_source_coverage"),
            "unknown"
        );
    }
}

#[test]
fn captured_decoded_gap_native_session_generation_includes_opposite_direction() {
    let mut records = effect_opens(1, 100);
    records.push(effect_record(
        1,
        "opposite-before-gap",
        1,
        1,
        update(1, false),
    ));
    records.push(effect_record(
        1,
        "reporting-direction-gap",
        2,
        0,
        mp_opaque_effect_update(),
    ));
    records.push(effect_record(
        1,
        "opposite-after-gap",
        3,
        1,
        update(1, false),
    ));
    let (_scratch, store, gaps, _) = sealed_captured_effect_fixture(records);
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].reason, "decoded_update_opaque_route_evidence");
    let query = Query {
        direction: Some(1),
        ..Query::default()
    };
    let output = store.changes(&query, &Limits::default()).unwrap();
    assert!(
        !output.contains("unchanged_repeated_announcement"),
        "{output}"
    );
    assert!(
        output.contains("decoded_update_opaque_route_evidence"),
        "native whole-generation boundary must remain selected: {output}"
    );
    let text = profile(
        "absent",
        "203.0.113.0/24",
        "origin:65002",
        "caller_declared_complete",
    )
    .replace("|0|192.0.2.1|", "|1|192.0.2.1|");
    let expectation = ExpectationProfile::parse(text.as_bytes(), &Limits::default()).unwrap();
    let output = store
        .expectations(&expectation, &Limits::default())
        .unwrap();
    assert_eq!(expectation_status(&output), "unresolved", "{output}");
}

#[test]
fn captured_decoded_gap_protocol_reset_vetoes_predecessor_generation_absence() {
    let mut records = effect_opens(1, 100);
    records.push(effect_record(
        1,
        "before-native-reset",
        1,
        0,
        update(1, false),
    ));
    records.push(effect_record(
        1,
        "protocol-notification-reset",
        2,
        1,
        message(3, &[6, 0]),
    ));
    let (_scratch, store, gaps, _) = sealed_captured_effect_fixture(records);
    assert!(gaps.is_empty(), "a Reset must retain its exact kind");
    let boundary = store
        .captured_source_events()
        .iter()
        .find_map(|event| event.continuity.as_ref())
        .expect("the actual protocol reset effect must survive sealed replay");
    assert!(boundary.decision.is_reset());
    assert_eq!(boundary.decision.generations(), (0, 1));
    assert!(boundary.decision.newly_applied);
    let output = decoded_gap_absence(&store);
    assert_eq!(expectation_status(&output), "unresolved", "{output}");
    assert!(output.contains("decoded_reset"), "{output}");
    let output = store
        .changes(&Query::default(), &Limits::default())
        .unwrap();
    assert!(output.contains("decoded_reset"), "{output}");
}

#[test]
fn captured_decoded_gap_boundary_outputs_admit_exact_and_one_below_spans() {
    let mut records = effect_opens(1, 100);
    records.push(effect_record(
        1,
        "bounded-native-gap",
        1,
        0,
        mp_opaque_effect_update(),
    ));
    records.push(effect_record(
        1,
        "bounded-native-gap-2",
        2,
        0,
        mp_opaque_effect_update(),
    ));
    records.push(effect_record(
        1,
        "bounded-after-gap",
        3,
        0,
        update(1, false),
    ));
    let (_scratch, store, gaps, _) = sealed_captured_effect_fixture(records);
    assert_eq!(gaps.len(), 2);
    let text = profile(
        "absent",
        "203.0.113.0/24",
        "origin:65002",
        "caller_declared_complete",
    );
    let profile = ExpectationProfile::parse(text.as_bytes(), &Limits::default()).unwrap();
    for expectation_mode in [false, true] {
        let output = if expectation_mode {
            store.expectations(&profile, &Limits::default()).unwrap()
        } else {
            store
                .changes(&Query::default(), &Limits::default())
                .unwrap()
        };
        let spans = aggregate_spans(&output);
        assert!(
            spans > 1,
            "native captured boundary packet spans must be projected"
        );
        let mut limits = Limits {
            spans,
            ..Limits::default()
        };
        let exact = if expectation_mode {
            store.expectations(&profile, &limits).unwrap()
        } else {
            store.changes(&Query::default(), &limits).unwrap()
        };
        assert_eq!(exact, output);
        limits.spans -= 1;
        let error = if expectation_mode {
            store.expectations(&profile, &limits).unwrap_err()
        } else {
            store.changes(&Query::default(), &limits).unwrap_err()
        };
        assert!(
            error.to_string().contains("bgp_analysis_spans"),
            "owning aggregate span guard: {error}"
        );
    }
}
