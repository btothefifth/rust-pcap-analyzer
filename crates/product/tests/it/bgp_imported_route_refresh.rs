//! Tiny independent RFC 7313 wire fixtures through sealed imported replay.
//! These establish offline parsing/layout evidence, never endpoint processing.
use pcap_evidence_bgp::{
    import::bmp::container::{BmpLimits, BmpSource},
    import::mrt::container::{MrtLimits, MrtSource},
    rib::adj_rib_in::{
        AdjRibIn, NativeVersionOccurrence, RibEventKind, RouteStatus, VersionDisposition,
    },
    store::bmp_blob as bgp_bmp_store,
    store::mrt_blob as bgp_mrt_store,
};
use pcap_evidence_core::depth::Limits;
use pcap_evidence_core::json::LegacyNumber;
use pcap_evidence_core::{json::Json, sha256};
use pcap_evidence_testkit::bgp::{self, as_path_segment, attribute, bmp, mrt as mrt_record, Open};
use pcap_evidence_testkit::scratch;

struct Scratch(pcap_evidence_testkit::scratch::Scratch);
impl Scratch {
    fn new() -> Self {
        Self(scratch!("pcap-imported-refresh"))
    }
}

fn member<'a>(json: &'a Json, key: &str) -> &'a Json {
    let Json::Object(fields) = json else {
        panic!("object expected: {json:?}")
    };
    &fields
        .iter()
        .find(|(name, _)| *name == key)
        .unwrap_or_else(|| panic!("missing {key}: {json:?}"))
        .1
}
fn bgp(kind: u8, body: &[u8]) -> Vec<u8> {
    bgp::message(kind, body)
}
fn open(local: bool, capabilities: &[u8]) -> Vec<u8> {
    open_held(local, capabilities, 90)
}
/// The peer's (AS 65001, ID 192.0.2.1) or the local (AS 65002, ID 192.0.2.2) OPEN with
/// `hold_time`; `capabilities` go in one Capabilities parameter, none when empty.
fn open_held(local: bool, capabilities: &[u8], hold_time: u16) -> Vec<u8> {
    let (asn, id) = if local { (65002, 2) } else { (65001, 1) };
    let mut open = Open::new(asn, [192, 0, 2, id]);
    open.hold_time = hold_time;
    if !capabilities.is_empty() {
        open = open.capabilities(capabilities);
    }
    open.message()
}
/// The BGP4MP header: peer AS 65001 at 192.0.2.1, local AS 65002 at 192.0.2.2, interface 7.
fn bgp4mp() -> mrt_record::Bgp4mp {
    mrt_record::Bgp4mp::ipv4(65001, 65002, [192, 0, 2, 1], [192, 0, 2, 2]).interface(7)
}
fn mrt(subtype: u16, payload: &[u8]) -> Vec<u8> {
    mrt_record::record(10, mrt_record::BGP4MP, subtype, &bgp4mp().message(payload))
}
fn state(old: u16, new: u16) -> Vec<u8> {
    let body = bgp4mp().state_change(old, new);
    mrt_record::record(10, mrt_record::BGP4MP, mrt_record::STATE_CHANGE, &body)
}
fn message(local: bool, bytes: &[u8]) -> Vec<u8> {
    mrt(if local { 6 } else { 1 }, bytes)
}
fn established(peer_caps: &[u8], local_caps: &[u8]) -> Vec<u8> {
    [
        state(3, 4),
        message(false, &open(false, peer_caps)),
        message(true, &open(true, local_caps)),
        state(4, 5),
        state(5, 6),
    ]
    .concat()
}
fn refresh(subtype: u8) -> Vec<u8> {
    bgp(5, &[0, 1, subtype, 1])
}
fn replay(input: &[u8]) -> bgp_mrt_store::MrtReplayArchive {
    let fresh = replay_source(input);
    assert!(fresh.bgp4mp_candidates.is_empty());
    fresh
}
fn replay_source(input: &[u8]) -> bgp_mrt_store::MrtReplayArchive {
    let scratch = Scratch::new();
    let path = scratch.0.join("source.mrt");
    let created = bgp_mrt_store::create(
        &path,
        input,
        MrtSource {
            source_id: "refresh-fixture".into(),
            checkpoint_id: "one".into(),
        },
        1 << 20,
        MrtLimits::default(),
        Limits::default(),
    )
    .unwrap();
    let fresh =
        bgp_mrt_store::replay(&path, 1 << 20, MrtLimits::default(), Limits::default()).unwrap();
    assert_eq!(created.bgp4mp_events, fresh.bgp4mp_events);
    assert_eq!(created.bgp4mp_rib.events(), fresh.bgp4mp_rib.events());
    assert_eq!(created.bgp4mp_rib.entries(), fresh.bgp4mp_rib.entries());
    assert_eq!(created.bgp4mp_rib.gaps(), fresh.bgp4mp_rib.gaps());
    assert_eq!(created.bgp4mp_rib.eors(), fresh.bgp4mp_rib.eors());
    fresh
}
fn last(archive: &bgp_mrt_store::MrtReplayArchive) -> &Json {
    archive.bgp4mp_events.last().unwrap().json()
}
fn assert_event(archive: &bgp_mrt_store::MrtReplayArchive, expected: &str, wire: &[u8]) {
    let event = last(archive);
    assert_eq!(
        member(event, "parse_status"),
        &Json::from(expected),
        "{event:?}"
    );
    assert_eq!(member(event, "source_authenticated"), &Json::from(false));
    assert_eq!(member(event, "endpoint_state_claimed"), &Json::from(false));
    let range = member(event, "message_range");
    assert_eq!(
        member(range, "sha256"),
        &Json::from(sha256::hex(&sha256::digest(wire)))
    );
    if wire.len() == 23 && expected == "decoded_route_refresh" && matches!(wire[21], 1 | 2) {
        let detail = member(event, "detail");
        assert_eq!(
            member(detail, "receiver_capability70_advertised"),
            &Json::from(true)
        );
        assert_eq!(
            member(detail, "sender_layout_basis"),
            &Json::from("observed_peer_capability70_for_sender_layout")
        );
        assert_eq!(
            member(detail, "negotiation_established"),
            &Json::from(false)
        );
        assert_eq!(
            member(detail, "endpoint_processing_claimed"),
            &Json::from(false)
        );
    }
}

#[test]
fn ordinary_refresh_without_enhanced_capability_remains_decoded() {
    for local in [false, true] {
        let wire = refresh(0);
        let mut input = established(&[], &[]);
        input.extend(message(local, &wire));
        assert_event(&replay(&input), "decoded_route_refresh", &wire);
    }
}
#[test]
fn reserved_and_unassigned_refresh_subtypes_are_ignored() {
    for subtype in [3, 255] {
        let wire = refresh(subtype);
        let mut input = established(&[70, 0], &[70, 0]);
        input.extend(message(false, &wire));
        assert_event(
            &replay(&input),
            "ignored_unknown_route_refresh_subtype",
            &wire,
        );
    }
}
#[test]
fn enhanced_refresh_without_receiver_capability_is_quarantined() {
    for subtype in [1, 2] {
        for local in [false, true] {
            let wire = refresh(subtype);
            let mut input = established(&[], &[]);
            input.extend(message(local, &wire));
            assert_event(
                &replay(&input),
                "quarantined_route_refresh_capability_context",
                &wire,
            );
        }
        // Reported Established alone supplies no opposite OPEN advertisement.
        let wire = refresh(subtype);
        let input = [state(5, 6), message(false, &wire)].concat();
        let archive = replay(&input);
        assert_event(
            &archive,
            "quarantined_route_refresh_capability_context",
            &wire,
        );
        assert_eq!(
            member(member(last(&archive), "detail"), "sender_layout_basis"),
            &Json::from("missing_receiver_open")
        );
    }
}
#[test]
fn enhanced_refresh_unilateral_receiver_advertisement_is_directional() {
    // RFC 7313 section 4: sender must have received the receiver's cap 70.
    for subtype in [1, 2] {
        for advertising_local in [false, true] {
            let mut input = if advertising_local {
                established(&[], &[70, 0])
            } else {
                established(&[70, 0], &[])
            };
            let wire = refresh(subtype);
            input.extend(message(!advertising_local, &wire));
            let permitted = replay(&input);
            assert_event(&permitted, "decoded_route_refresh", &wire);
            assert_eq!(
                member(
                    member(last(&permitted), "detail"),
                    "receiver_open_direction"
                ),
                &Json::from(u8::from(advertising_local))
            );
            input.extend(message(advertising_local, &wire));
            assert_event(
                &replay(&input),
                "quarantined_route_refresh_capability_context",
                &wire,
            );
        }
    }
}
#[test]
fn enhanced_refresh_bilateral_advertisements_preserve_both_marker_types() {
    for subtype in [1, 2] {
        for local in [false, true] {
            let wire = refresh(subtype);
            let mut input = established(&[70, 0], &[70, 0]);
            input.extend(message(local, &wire));
            assert_event(&replay(&input), "decoded_route_refresh", &wire);
        }
    }
}
#[test]
fn identical_receiver_open_occurrences_preserve_directional_refresh_authority() {
    for advertising_local in [false, true] {
        for subtype in [1, 2] {
            let receiver = open(advertising_local, &[70, 0]);
            let mut input = [
                state(3, 4),
                message(
                    false,
                    &open(false, if advertising_local { &[] } else { &[70, 0] }),
                ),
                message(
                    true,
                    &open(true, if advertising_local { &[70, 0] } else { &[] }),
                ),
                message(advertising_local, &receiver),
                state(4, 5),
                state(5, 6),
            ]
            .concat();
            let wire = refresh(subtype);
            input.extend(message(!advertising_local, &wire));
            let archive = replay(&input);
            assert_event(&archive, "decoded_route_refresh", &wire);
            assert_eq!(
                member(member(last(&archive), "detail"), "receiver_open_direction"),
                &Json::from(u8::from(advertising_local))
            );
            let first = archive.bgp4mp_events[if advertising_local { 2 } else { 1 }].json();
            let repeated = archive.bgp4mp_events[3].json();
            for event in [first, repeated] {
                assert_eq!(member(event, "parse_status"), &Json::from("decoded_open"));
                assert_eq!(
                    member(event, "direction"),
                    &Json::from(u8::from(advertising_local))
                );
                assert_eq!(
                    member(member(event, "message_range"), "sha256"),
                    &Json::from(sha256::hex(&sha256::digest(&receiver)))
                );
            }
            assert_ne!(
                member(first, "record_index"),
                member(repeated, "record_index")
            );
            assert_ne!(
                member(member(first, "message_range"), "start"),
                member(member(repeated, "message_range"), "start")
            );
            // Repeated receiver evidence cannot authorize the opposite sender.
            input.extend(message(advertising_local, &wire));
            assert_event(
                &replay(&input),
                "quarantined_route_refresh_capability_context",
                &wire,
            );
        }
    }
}

#[test]
fn different_receiver_open_bytes_cannot_supply_refresh_capability_authority() {
    for advertising_local in [false, true] {
        for subtype in [1, 2] {
            let receiver = open(advertising_local, &[70, 0]);
            // Hold time differs; both OPENs still carry the same valid cap 70.
            let changed = open_held(advertising_local, &[70, 0], 91);
            assert_ne!(sha256::digest(&receiver), sha256::digest(&changed));
            let mut input = [
                state(3, 4),
                message(
                    false,
                    &open(false, if advertising_local { &[] } else { &[70, 0] }),
                ),
                message(
                    true,
                    &open(true, if advertising_local { &[70, 0] } else { &[] }),
                ),
                message(advertising_local, &changed),
                state(4, 5),
                state(5, 6),
            ]
            .concat();
            let wire = refresh(subtype);
            input.extend(message(!advertising_local, &wire));
            let archive = replay(&input);
            assert_event(
                &archive,
                "quarantined_route_refresh_capability_context",
                &wire,
            );
            assert_eq!(
                member(member(last(&archive), "detail"), "sender_layout_basis"),
                &Json::from("ambiguous_receiver_open")
            );
            let first = archive.bgp4mp_events[if advertising_local { 2 } else { 1 }].json();
            let alternative = archive.bgp4mp_events[3].json();
            assert_eq!(member(first, "parse_status"), &Json::from("decoded_open"));
            assert_eq!(
                member(alternative, "parse_status"),
                &Json::from("decoded_open")
            );
            assert_eq!(
                member(member(first, "message_range"), "sha256"),
                &Json::from(sha256::hex(&sha256::digest(&receiver)))
            );
            assert_eq!(
                member(member(alternative, "message_range"), "sha256"),
                &Json::from(sha256::hex(&sha256::digest(&changed)))
            );
        }
    }
}

#[test]
fn malformed_receiver_open_cannot_supply_refresh_capability_authority() {
    for advertising_local in [false, true] {
        for subtype in [1, 2] {
            let mut input = if advertising_local {
                established(&[], &[70, 1, 0])
            } else {
                established(&[70, 1, 0], &[])
            };
            let wire = refresh(subtype);
            input.extend(message(!advertising_local, &wire));
            assert_event(
                &replay(&input),
                "quarantined_route_refresh_capability_context",
                &wire,
            );
        }
    }
}
#[test]
fn reset_clears_enhanced_refresh_capability_before_the_next_generation() {
    let mut input = established(&[70, 0], &[70, 0]);
    let wire = refresh(1);
    input.extend(message(false, &wire));
    assert_event(&replay(&input), "decoded_route_refresh", &wire);
    input.extend(state(6, 1));
    input.extend(state(1, 2));
    input.extend(state(2, 4));
    input.extend(message(false, &open(false, &[])));
    input.extend(message(true, &open(true, &[])));
    input.extend(state(4, 5));
    input.extend(state(5, 6));
    input.extend(message(false, &wire));
    let archive = replay(&input);
    assert_event(
        &archive,
        "quarantined_route_refresh_capability_context",
        &wire,
    );
    assert_eq!(
        member(last(&archive), "generation"),
        &LegacyNumber::number(1u64)
    );
}
#[test]
fn enhanced_refresh_wrong_length_remains_rejected_with_exact_wire_identity() {
    for subtype in [1, 2] {
        for body in [vec![0, 1, subtype], vec![0, 1, subtype, 1, 0]] {
            let wire = bgp(5, &body);
            let mut input = established(&[70, 0], &[70, 0]);
            input.extend(message(false, &wire));
            assert_event(&replay(&input), "rejected", &wire);
        }
    }
}

#[test]
fn tracked_route_refresh_dispositions_preserve_history_and_qualify_continuity() {
    // Independently encoded 2-octet AS_SEQUENCE [65001], ORIGIN IGP,
    // NEXT_HOP 192.0.2.9, and ordinary 198.51.100.0/24 announcement.
    // No LOCAL_PREF or peer-relationship-dependent optional attribute.
    let attributes = [
        attribute(0x40, bgp::ORIGIN, &[0]),
        attribute(
            0x40,
            bgp::AS_PATH,
            &as_path_segment(bgp::AS_SEQUENCE, false, &[65001]),
        ),
        attribute(0x40, bgp::NEXT_HOP, &[192, 0, 2, 9]),
    ]
    .concat();
    let update = bgp::update(&[], &attributes, &bgp::prefix(24, &[198, 51, 100]));
    for (local_caps, subtype, expected_status, expect_gap) in [
        (&[70, 0][..], 1, "decoded_route_refresh", false),
        (&[70, 0][..], 2, "decoded_route_refresh", false),
        (&[][..], 3, "ignored_unknown_route_refresh_subtype", false),
        (&[][..], 255, "ignored_unknown_route_refresh_subtype", false),
        (
            &[][..],
            1,
            "quarantined_route_refresh_capability_context",
            true,
        ),
        (
            &[][..],
            2,
            "quarantined_route_refresh_capability_context",
            true,
        ),
    ] {
        let mut input = established(&[], local_caps);
        input.extend(message(false, &update));
        let wire = refresh(subtype);
        input.extend(message(false, &wire));
        let after = replay_source(&input);
        // Use the real admitted UPDATE event from the same sealed batch to
        // establish its pre-refresh native state. Sealing a shorter prefix
        // would create a different import batch/partition identity.
        assert_eq!(after.bgp4mp_candidates.len(), 1);
        assert_eq!(after.state.observations().len(), 1);
        assert_eq!(
            after.bgp4mp_candidates[0].message_sha256,
            sha256::hex(&sha256::digest(&update))
        );
        assert_eq!(
            member(after.bgp4mp_events[5].json(), "parse_status"),
            &Json::from("decoded_update_candidate")
        );
        assert!(matches!(
            after.bgp4mp_rib.events()[0].kind,
            RibEventKind::Update(_)
        ));
        let observation = &after.state.observations()[0];
        let event = &after.bgp4mp_rib.events()[0];
        let RibEventKind::Update(actions) = &event.kind else {
            unreachable!("checked UPDATE fixture")
        };
        assert_eq!(observation.routes().len(), 1);
        assert_eq!(actions.len(), observation.routes().len());
        assert_eq!(event.record_id, observation.source().record_id);
        let mut before = AdjRibIn::new(Limits::default()).unwrap();
        before
            .apply_with_origin(event.clone(), observation.sha256())
            .unwrap();
        assert_eq!(before.entries().len(), 1);
        assert!(before.gaps().is_empty());
        assert!(before.eors().is_empty());
        assert_eq!(before.events().len(), 1);
        let original = before.entries().values().next().unwrap();
        assert_eq!(original.status, RouteStatus::Active);
        assert_eq!(original.key.scope.generation, 0);
        assert_eq!(original.key.scope.direction, Some(0));
        assert_eq!(original.key.family.afi, 1);
        assert_eq!(original.key.family.safi, 1);
        assert_eq!(original.key.prefix.afi, 1);
        assert_eq!(original.key.prefix.safi, 1);
        assert_eq!(original.key.prefix.length, 24);
        assert_eq!(original.key.prefix.address, "198.51.100.0");
        assert_eq!(original.versions.len(), 1);
        assert_eq!(
            original.versions[0].occurrences,
            vec![NativeVersionOccurrence {
                event_index: 0,
                observation_sha256: observation.sha256(),
                route_index: 0,
            }]
        );
        assert_eq!(observation.routes()[0].prefix(), &original.key.prefix);
        assert_eq!(
            original.versions[0].disposition,
            VersionDisposition::Current
        );

        assert_event(&after, expected_status, &wire);
        assert_eq!(after.bgp4mp_rib.entries().len(), 1);
        assert!(after.bgp4mp_rib.eors().is_empty());
        assert!(after.bgp4mp_rib.rejections().is_empty());
        let retained = after.bgp4mp_rib.entries().values().next().unwrap();
        assert_eq!(retained.key, original.key);
        assert_eq!(retained.versions, original.versions);
        assert_eq!(retained.last_witness, original.last_witness);
        // The existing version remains Current: a gap does not invent a
        // withdrawal, reset, refreshed version, or stale-route cleanup.
        assert_eq!(
            retained.status,
            if expect_gap {
                RouteStatus::Unresolved
            } else {
                RouteStatus::Active
            }
        );
        assert_eq!(after.bgp4mp_rib.events().len(), 1 + usize::from(expect_gap));
        assert_eq!(&after.bgp4mp_rib.events()[..1], before.events());
        assert_eq!(after.bgp4mp_rib.gaps().len(), usize::from(expect_gap));
        if expect_gap {
            let event = &after.bgp4mp_rib.events()[1];
            assert_eq!(
                event.kind,
                RibEventKind::Gap {
                    reason: "source_message_quarantined_route_refresh_capability_context".into()
                }
            );
            let (scope, witness) = &after.bgp4mp_rib.gaps()[0];
            assert_eq!(scope, &event.scope);
            assert_eq!(witness, &event.record_id);
            assert_eq!(scope.source, original.key.scope.source);
            assert_eq!(scope.session, original.key.scope.session);
            assert_eq!(scope.generation, original.key.scope.generation);
            assert_eq!(scope.peer, original.key.scope.peer);
            assert_eq!(scope.direction, None);
        } else {
            assert_eq!(after.bgp4mp_rib.entries(), before.entries());
        }
    }
}
#[test]
fn reported_bmp_opens_cannot_qualify_route_refresh_as_route_monitoring() {
    let peer = bmp::PeerHeader::ipv4([192, 0, 2, 1], 65001, [192, 0, 2, 1]).time(10, 0);
    let mut input = bmp::PeerUp {
        local_address: bmp::mapped([192, 0, 2, 2]),
        local_port: 179,
        remote_port: 40000,
        sent_open: open(true, &[70, 0]),
        received_open: open(false, &[70, 0]),
        information: Vec::new(),
    }
    .message(&peer);
    for subtype in [0, 1, 2, 3, 255] {
        input.extend(bmp::route_monitoring(&peer, &refresh(subtype)));
    }
    let scratch = Scratch::new();
    let path = scratch.0.join("source.bmp");
    let archive = bgp_bmp_store::create(
        &path,
        &input,
        BmpSource {
            source_id: "refresh-bmp".into(),
            checkpoint_id: "one".into(),
        },
        1 << 20,
        BmpLimits::default(),
        Limits::default(),
    )
    .unwrap();
    let fresh =
        bgp_bmp_store::replay(&path, 1 << 20, BmpLimits::default(), Limits::default()).unwrap();
    assert_eq!(archive.bmp_events, fresh.bmp_events);
    assert_eq!(
        member(fresh.bmp_events[0].json(), "status"),
        &Json::from("reported_peer_up")
    );
    for event in fresh.bmp_events[1..].iter().map(|e| e.json()) {
        assert_eq!(member(event, "status"), &Json::from("opaque_quarantine"));
    }
    assert!(fresh.state.observations().is_empty());
}
