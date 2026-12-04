use pcap_evidence_bgp::import::mrt::container::{
    AsnWidthSource, Bgp4mpPayload, MrtBatch, MrtBody, MrtLimits, MrtSource,
};
use pcap_evidence_bgp::{
    rib::legacy::candidate_state::{CandidateState, Observation},
    session::layout::SessionState,
    wire::PcapMetadata,
};
use pcap_evidence_core::depth::Limits;
use pcap_evidence_core::{
    json::Json,
    provenance::{EvidenceBytes, PacketId},
    sha256,
};
use pcap_evidence_testkit::bgp::{
    self, as_path_segment, attribute, mrt, prefix, Open, AS_PATH, AS_SEQUENCE, AS_TRANS,
    ATOMIC_AGGREGATE, COMMUNITIES, FLAG_OPTIONAL, FLAG_PARTIAL, FLAG_TRANSITIVE, LARGE_COMMUNITY,
    NEXT_HOP, ORIGIN,
};

fn record(seconds: u32, kind: u16, subtype: u16, body: &[u8]) -> Vec<u8> {
    mrt::record(seconds, kind, subtype, body)
}

fn source() -> MrtSource {
    MrtSource {
        source_id: "collector-a".into(),
        checkpoint_id: "dump-7".into(),
    }
}
fn parse(bytes: &[u8]) -> MrtBatch {
    MrtBatch::parse(bytes, source(), &MrtLimits::default()).unwrap()
}
/// A PEER_INDEX_TABLE record at second 11 from collector 192.0.2.1 with view `view` and
/// one four-octet IPv4 peer per `(bgp_id, address, asn)`.
fn peer_table(view: &[u8], peers: &[([u8; 4], [u8; 4], u32)]) -> Vec<u8> {
    let entries: Vec<Vec<u8>> = peers
        .iter()
        .map(|(bgp_id, address, asn)| mrt::peer_entry(mrt::PEER_AS4, *bgp_id, address, *asn))
        .collect();
    record(
        11,
        mrt::TABLE_DUMP_V2,
        mrt::PEER_INDEX_TABLE,
        &mrt::peer_index_table([192, 0, 2, 1], view, &entries),
    )
}
const PEER_0: ([u8; 4], [u8; 4], u32) = ([192, 0, 2, 2], [203, 0, 113, 9], 65_551);
const PEER_1: ([u8; 4], [u8; 4], u32) = ([192, 0, 2, 3], [203, 0, 113, 10], 65_552);
fn table() -> Vec<u8> {
    peer_table(b"v", &[PEER_0])
}
fn table_two() -> Vec<u8> {
    peer_table(b"v", &[PEER_0, PEER_1])
}
/// ORIGIN IGP, AS_SEQUENCE `[asn]` in four octets, NEXT_HOP `next_hop`.
fn attrs_with(asn: u32, next_hop: [u8; 4]) -> Vec<u8> {
    [
        attribute(FLAG_TRANSITIVE, ORIGIN, &[0]),
        attribute(
            FLAG_TRANSITIVE,
            AS_PATH,
            &as_path_segment(AS_SEQUENCE, true, &[asn]),
        ),
        attribute(FLAG_TRANSITIVE, NEXT_HOP, &next_hop),
    ]
    .concat()
}
fn attrs() -> Vec<u8> {
    attrs_with(65_551, [192, 0, 2, 9])
}
fn rib_v4() -> Vec<u8> {
    rib_v4_with_attributes(&attrs())
}
fn rib_v4_with_attributes(a: &[u8]) -> Vec<u8> {
    rib_v4_record(12, 0, a)
}
/// A RIB_IPV4_UNICAST record: sequence 7, 10.0.0.0/8, one entry from `peer_index`
/// originated at 10 with attributes `a` as given.
fn rib_v4_record(seconds: u32, peer_index: u16, a: &[u8]) -> Vec<u8> {
    record(
        seconds,
        mrt::TABLE_DUMP_V2,
        mrt::RIB_IPV4_UNICAST,
        &mrt::rib(7, &prefix(8, &[10]), &[mrt::rib_entry(peer_index, 10, a)]),
    )
}
fn rib_two() -> Vec<u8> {
    let a = attrs();
    record(
        12,
        mrt::TABLE_DUMP_V2,
        mrt::RIB_IPV4_UNICAST,
        &mrt::rib(
            7,
            &prefix(16, &[10, 1]),
            &[mrt::rib_entry(0, 10, &a), mrt::rib_entry(1, 10, &a)],
        ),
    )
}
const DOCUMENTATION_V6: [u8; 4] = [0x20, 0x01, 0x0d, 0xb8];
fn rib_v6_generic() -> Vec<u8> {
    record(
        13,
        mrt::TABLE_DUMP_V2,
        mrt::RIB_GENERIC,
        &mrt::rib_generic(
            8,
            2,
            1,
            &prefix(32, &DOCUMENTATION_V6),
            &[mrt::rib_entry(0, 10, &[])],
        ),
    )
}

// RFC 8050 sections 4.1/4.2 and 5.2, encoded independently of the parser.
// Specific ADD-PATH RIBs carry Path Identifier in each RIB entry. Generic
// ADD-PATH carries it in NLRI and preserves the ordinary RIB entry layout.
fn opaque_addpath_rib(subtype: u16) -> Vec<u8> {
    const PATH_ID: u32 = 0x1020_3040;
    let attributes = attrs();
    let body = match subtype {
        mrt::RIB_GENERIC_ADDPATH => mrt::rib_generic(
            901,
            2,
            1,
            &[
                PATH_ID.to_be_bytes().to_vec(),
                prefix(32, &DOCUMENTATION_V6),
            ]
            .concat(),
            &[mrt::rib_entry(0, 9, &attributes)],
        ),
        _ => {
            let nlri = match subtype {
                8 | 9 => prefix(24, &[198, 51, 100]),
                10 | 11 => prefix(32, &DOCUMENTATION_V6),
                _ => panic!("ADD-PATH RIB subtype {subtype}"),
            };
            mrt::rib(
                901,
                &nlri,
                &[mrt::rib_entry_addpath(0, 9, PATH_ID, &attributes)],
            )
        }
    };
    record(17, mrt::TABLE_DUMP_V2, subtype, &body)
}

fn ordinary_v6_rib() -> Vec<u8> {
    record(
        16,
        mrt::TABLE_DUMP_V2,
        mrt::RIB_IPV6_UNICAST,
        &mrt::rib(
            902,
            &prefix(32, &DOCUMENTATION_V6),
            &[mrt::rib_entry(0, 8, &[])],
        ),
    )
}

#[test]
fn table_dump_v2_addpath_ribs_preserve_peer_table_across_mixed_families() {
    for subtype in 8..=12 {
        let table = table();
        let addpath = opaque_addpath_rib(subtype);
        let bytes = [
            table.clone(),
            rib_v4(),
            addpath.clone(),
            ordinary_v6_rib(),
            rib_v4(),
            rib_v6_generic(),
        ]
        .concat();
        let batch =
            MrtBatch::parse(&bytes, source(), &MrtLimits::default()).unwrap_or_else(|error| {
                panic!("opaque ADD-PATH subtype {subtype} must preserve the peer table: {error:?}")
            });
        assert_eq!(batch.records.len(), 6);
        assert!(
            matches!(&batch.records[2].body, MrtBody::Opaque { reason: "unsupported_type_or_subtype", bytes } if bytes == &addpath[12..])
        );
        assert_eq!(
            batch.records[2].sha256,
            sha256::hex(&sha256::digest(&addpath))
        );
        assert!(
            batch.normalize_rib_entry(2, 0, &Limits::default()).is_err(),
            "opaque ADD-PATH bytes cannot become an ordinary RIB candidate"
        );
        for (index, afi) in [(1, 1), (3, 2), (4, 1), (5, 2)] {
            let MrtBody::Rib(rib) = &batch.records[index].body else {
                panic!("supported RIB after subtype {subtype}")
            };
            assert_eq!((rib.afi, rib.safi), (afi, 1));
            assert_eq!(rib.peer_table_offset, 0);
            assert_eq!(rib.peer_table_sha256, sha256::hex(&sha256::digest(&table)));
            assert_eq!(rib.entries[0].peer_index, 0);
        }
        let normalized = batch
            .normalize_rib_entry(4, 0, &Limits::default())
            .unwrap()
            .unwrap();
        assert_eq!(
            get(&normalized, "peer"),
            &Json::from(format!("{}:0:203.0.113.9:65551", batch.records[0].sha256))
        );
        assert_eq!(get(&normalized, "direction"), &Json::Null);
        assert_eq!(batch.sha256, sha256::hex(&sha256::digest(&bytes)));
    }
}

#[test]
fn table_dump_v2_known_opaque_rib_series_does_not_drop_peer_identity() {
    let unsupported_family = record(18, 13, 6, &[0, 0, 0, 1, 0, 25, 70, 0xaa]);
    let mut records = vec![table(), record(12, 13, 3, &[0xaa])];
    records.extend((8..=12).map(opaque_addpath_rib));
    records.extend([record(18, 13, 5, &[0xbb]), unsupported_family, rib_v4()]);
    let batch = parse(&records.concat());
    let MrtBody::Rib(rib) = &batch.records.last().unwrap().body else {
        panic!("final supported RIB")
    };
    assert_eq!(rib.peer_table_offset, 0);
    assert_eq!(rib.peer_table_sha256, batch.records[0].sha256);
    assert!(matches!(
        &batch.records[8].body,
        MrtBody::Opaque {
            reason: "unsupported_afi_safi",
            ..
        }
    ));
    // Opaque malformed payloads have no semantic validation claim. Their
    // declared known RIB subtype still does not replace the peer table.
    let batch = parse(&[table(), record(13, 13, 8, &[0xff]), rib_v4()].concat());
    assert!(matches!(batch.records[1].body, MrtBody::Opaque { .. }));
    assert!(matches!(batch.records[2].body, MrtBody::Rib(_)));
}

#[test]
fn table_dump_v2_series_boundaries_cannot_launder_a_prior_peer_table() {
    let boundaries = [
        record(12, 999, 1, &[1]),
        record(12, 12, 1, &[2]),
        record(12, 13, 0, &[3]),
        record(12, 13, 7, &[4]),
        record(12, 13, 13, &[5]),
        record(12, 13, u16::MAX, &[6]),
        bgp4mp(4, false, false),
        record(12, 16, 4, &[0, 1, 2]),
    ];
    for boundary in boundaries {
        let prefix = [
            table(),
            opaque_addpath_rib(8),
            boundary.clone(),
            opaque_addpath_rib(12),
        ]
        .concat();
        let error = MrtBatch::parse(
            &[prefix.clone(), rib_v4()].concat(),
            source(),
            &MrtLimits::default(),
        )
        .unwrap_err();
        assert_eq!(
            error.field,
            "mrt_peer_table",
            "boundary {:?}",
            &boundary[4..8]
        );
        let fresh_table = table();
        let fresh_offset = prefix.len() as u64;
        let batch = parse(&[prefix, fresh_table.clone(), rib_v4()].concat());
        let MrtBody::Rib(rib) = &batch.records.last().unwrap().body else {
            panic!("fresh RIB")
        };
        assert_eq!(rib.peer_table_offset, fresh_offset);
        assert_eq!(
            rib.peer_table_sha256,
            sha256::hex(&sha256::digest(&fresh_table))
        );
    }
    assert!(
        MrtBatch::parse(
            &[opaque_addpath_rib(8), rib_v4()].concat(),
            source(),
            &MrtLimits::default()
        )
        .is_err(),
        "a new batch cannot borrow a table from an earlier parse"
    );
}

#[test]
fn table_dump_v2_peer_table_replacement_and_malformed_records_are_atomic() {
    let old_table = table_two();
    let addpath = opaque_addpath_rib(10);
    let fresh_table = peer_table(b"v", &[([192, 0, 2, 2], [203, 0, 113, 42], 65_599)]);
    let prefix = [old_table, addpath, fresh_table.clone()].concat();
    let batch = parse(&[prefix.clone(), rib_v4()].concat());
    let MrtBody::Rib(rib) = &batch.records[3].body else {
        panic!("replacement RIB")
    };
    assert_eq!(
        rib.peer_table_offset,
        (prefix.len() - fresh_table.len()) as u64
    );
    assert_eq!(
        rib.peer_table_sha256,
        sha256::hex(&sha256::digest(&fresh_table))
    );
    let normalized = batch
        .normalize_rib_entry(3, 0, &Limits::default())
        .unwrap()
        .unwrap();
    assert_eq!(
        get(&normalized, "peer"),
        &Json::from(format!("{}:0:203.0.113.42:65599", rib.peer_table_sha256))
    );
    let invalid_index = rib_v4_record(12, 1, &attrs());
    let error = MrtBatch::parse(
        &[prefix, invalid_index].concat(),
        source(),
        &MrtLimits::default(),
    )
    .unwrap_err();
    assert_eq!(
        error.field, "mrt_peer_index",
        "old two-peer table must not survive its one-peer replacement"
    );
    // The view name is not UTF-8.
    let malformed_table = peer_table(&[0xff], &[PEER_0]);
    for bad_record in [malformed_table, record(12, 13, 2, &[0])] {
        assert!(MrtBatch::parse(
            &[table(), opaque_addpath_rib(8), bad_record, rib_v4()].concat(),
            source(),
            &MrtLimits::default()
        )
        .is_err());
    }
}
fn bgp_message() -> Vec<u8> {
    bgp::keepalive()
}
/// The BGP4MP common fields for `subtype`: peer 203.0.113.9 (AS 64512 or 65551), local
/// 192.0.2.1 (AS 64513 or 65552), interface 2; two-octet AS numbers for the subtypes
/// that have them.
fn bgp4mp_container(subtype: u16) -> mrt::Bgp4mp {
    if matches!(subtype, 0 | 1 | 6 | 8 | 10) {
        mrt::Bgp4mp::ipv4(64_512, 64_513, [203, 0, 113, 9], [192, 0, 2, 1]).interface(2)
    } else {
        mrt::Bgp4mp::ipv4(65_551, 65_552, [203, 0, 113, 9], [192, 0, 2, 1])
            .as4()
            .interface(2)
    }
}
fn bgp4mp(subtype: u16, et: bool, state: bool) -> Vec<u8> {
    bgp4mp_record(
        &bgp4mp_container(subtype),
        subtype,
        et.then_some(345_678),
        state,
    )
}
/// A BGP4MP record at second 21 (BGP4MP_ET when `microseconds` is set) holding a
/// STATE_CHANGE from 1 to 6 or a KEEPALIVE.
fn bgp4mp_record(
    container: &mrt::Bgp4mp,
    subtype: u16,
    microseconds: Option<u32>,
    state: bool,
) -> Vec<u8> {
    let body = if state {
        container.state_change(1, 6)
    } else {
        container.message(&bgp_message())
    };
    match microseconds {
        Some(microseconds) => mrt::record_et(21, microseconds, mrt::BGP4MP_ET, subtype, &body),
        None => record(21, mrt::BGP4MP, subtype, &body),
    }
}
fn bgp4mp_v6_state() -> Vec<u8> {
    let address = |last: u8| {
        let mut address = [0; 16];
        address[..4].copy_from_slice(&DOCUMENTATION_V6);
        address[15] = last;
        address
    };
    let body = mrt::Bgp4mp::ipv6(65_551, 65_552, address(1), address(2))
        .as4()
        .interface(2)
        .state_change(1, 6);
    record(22, mrt::BGP4MP, mrt::STATE_CHANGE_AS4, &body)
}
fn get<'a>(v: &'a Json, key: &str) -> &'a Json {
    let Json::Object(fields) = v else {
        panic!("object")
    };
    &fields.iter().find(|(k, _)| *k == key).unwrap().1
}

fn get_mut<'a>(v: &'a mut Json, key: &str) -> &'a mut Json {
    let Json::Object(fields) = v else {
        panic!("object")
    };
    &mut fields.iter_mut().find(|(k, _)| *k == key).unwrap().1
}

fn attr(flags: u8, code: u8, value: &[u8]) -> Vec<u8> {
    assert_eq!(
        flags & bgp::FLAG_EXTENDED_LENGTH,
        0,
        "one-byte attribute length"
    );
    attribute(flags, code, value)
}

/// An OPEN from AS_TRANS with the four-octet AS capability for 65551 + `direction`.
fn capture_open(direction: u8) -> Vec<u8> {
    Open::new(AS_TRANS, [192, 0, 2, 1 + direction])
        .capabilities(&bgp::four_octet_as_capability(
            65_551 + u32::from(direction),
        ))
        .message()
}

/// An UPDATE announcing 10.0.0.0/8, matching the MRT fixture, with `attributes`.
fn capture_update_message(attributes: &[u8]) -> Vec<u8> {
    bgp::update(&[], attributes, &prefix(8, &[10]))
}

fn capture_update(attributes: &[u8]) -> Json {
    // The UPDATE uses four-octet AS_PATH syntax. Establish that interpretation
    // from independently constructed bilateral OPEN evidence first.
    let mut state = SessionState::default();
    for direction in [0u8, 1] {
        let open = capture_open(direction);
        pcap_evidence_bgp::session::decode::decode_pcap(
            &EvidenceBytes::from_packet(
                &open,
                PacketId {
                    capture: sha256::digest(b"semantic-identity-capture-fixture"),
                    frame: 35 + u64::from(direction),
                    record_offset: 64 + 32 * u64::from(direction),
                },
                54,
            ),
            PcapMetadata {
                source_id: "packet-capture-fixture".into(),
                record_id: format!("capture-open-{direction}"),
                observed_at_ns: Some(9_876_543_208 + i64::from(direction)),
                session: Some(44),
                direction: Some(direction),
                peer: Some("192.0.2.9:179".into()),
                local: Some("192.0.2.1:179".into()),
            },
            &mut state,
            &Limits::default(),
        )
        .unwrap();
    }
    let message = capture_update_message(attributes);
    let packet_id = PacketId {
        capture: sha256::digest(b"semantic-identity-capture-fixture"),
        frame: 37,
        record_offset: 128,
    };
    pcap_evidence_bgp::session::decode::decode_pcap(
        &EvidenceBytes::from_packet(&message, packet_id, 54),
        PcapMetadata {
            source_id: "packet-capture-fixture".into(),
            record_id: "capture-update-37".into(),
            observed_at_ns: Some(9_876_543_210),
            session: Some(44),
            direction: Some(0),
            peer: Some("192.0.2.9:179".into()),
            local: Some("192.0.2.1:179".into()),
        },
        &mut state,
        &Limits::default(),
    )
    .unwrap()
}

fn identity(route_envelope: &Json) -> &Json {
    let Json::Array(routes) = get(route_envelope, "routes") else {
        panic!("routes")
    };
    get(routes.first().expect("one route"), "semantic_identity")
}

#[test]
fn peer_rib_and_generic_preserve_identity_and_normalize_only_safe_subset() {
    let t = table();
    let r = rib_v4();
    let g = rib_v6_generic();
    let bytes = [t.clone(), r.clone(), g.clone()].concat();
    let b = parse(&bytes);
    assert_eq!(b.schema, "pcap-evidence.bgp.mrt-adapter.v1");
    assert_eq!(b.byte_length, bytes.len() as u64);
    assert_eq!(
        b.records.iter().map(|r| r.offset).collect::<Vec<_>>(),
        vec![0, t.len() as u64, (t.len() + r.len()) as u64]
    );
    assert_eq!(b.records[1].length, (r.len() - 12) as u32);
    assert_eq!(b.records[1].time.seconds, 12);
    let MrtBody::PeerIndex(p) = &b.records[0].body else {
        panic!("peer table")
    };
    assert_eq!(p.view_name, b"v");
    assert_eq!(p.peers[0].asn, 65551);
    assert_eq!(p.peers[0].asn_width, 4);
    assert_eq!(p.peers[0].asn_width_source, AsnWidthSource::PeerIndexType);
    let MrtBody::Rib(v4) = &b.records[1].body else {
        panic!("v4")
    };
    assert_eq!(v4.peer_table_offset, 0);
    assert_eq!(v4.peer_table_sha256, b.records[0].sha256);
    assert_eq!(v4.sequence, 7);
    assert_eq!(v4.entries[0].attributes, attrs());
    assert_eq!(v4.entries[0].as_path_asn_width, 4);
    assert_eq!(
        v4.entries[0].as_path_asn_width_source,
        AsnWidthSource::TableDumpV2Rib
    );
    let j = b
        .normalize_rib_entry(1, 0, &Limits::default())
        .unwrap()
        .unwrap();
    assert_eq!(get(&j, "source_kind"), &Json::String("imported".into()));
    assert_eq!(get(&j, "direction"), &Json::Null);
    assert_eq!(
        get(&j, "observed_at_ns"),
        &Json::String("10000000000".into())
    );
    assert!(format!("{j:?}").contains(&b.records[0].sha256));
    let MrtBody::Rib(v6) = &b.records[2].body else {
        panic!("generic v6")
    };
    assert_eq!((v6.afi, v6.safi, v6.prefix.length), (2, 1, 32));
    assert_eq!(v6.prefix.address[..4], [0x20, 0x01, 0x0d, 0xb8]);
    let j = b
        .normalize_rib_entry(2, 0, &Limits::default())
        .unwrap()
        .unwrap();
    assert_eq!(get(&j, "source_kind"), &Json::String("imported".into()));
}

#[test]
fn capture_and_mrt_share_semantic_identity_without_merging_evidence_partitions() {
    let large_a = [1u32, 65_000, 7];
    let large_b = [2u32, 65_000, 9];
    let encode_large = |tuples: &[[u32; 3]]| {
        let mut out = Vec::new();
        for tuple in tuples {
            for field in tuple {
                out.extend(field.to_be_bytes());
            }
        }
        out
    };
    let mut mrt_attributes = attrs();
    mrt_attributes.extend(attr(0xc0, 32, &encode_large(&[large_a, large_b])));
    let mut capture_attributes = attr(0xc0, 32, &encode_large(&[large_b, large_a, large_a]));
    capture_attributes.extend(attr(0x40, 3, &[192, 0, 2, 9]));
    let as_path = as_path_segment(AS_SEQUENCE, true, &[65_551]);
    capture_attributes.extend(attr(0x40, 2, &as_path));
    capture_attributes.extend(attr(0x40, 1, &[0]));

    let mrt = parse(&[table(), rib_v4_with_attributes(&mrt_attributes)].concat());
    let imported = mrt
        .normalize_rib_entry(1, 0, &Limits::default())
        .unwrap()
        .unwrap();
    let captured = capture_update(&capture_attributes);
    let imported_identity = identity(&imported);
    let captured_identity = identity(&captured);
    assert_eq!(
        get(imported_identity, "completeness"),
        &Json::from("complete"),
        "MRT identity: {imported_identity:?}"
    );
    assert_eq!(
        get(captured_identity, "completeness"),
        &Json::from("complete")
    );
    assert_eq!(
        get(imported_identity, "fingerprint_sha256"),
        get(captured_identity, "fingerprint_sha256"),
        "source, timestamps, offsets, attribute order, and repeated set values are excluded"
    );
    assert_ne!(
        get(&imported, "source_id"),
        get(&captured, "source_id"),
        "matching semantics never rewrite the source evidence"
    );

    let imported_observation = Observation::from_normalized(&imported, None, &Limits::default())
        .expect("MRT identity validates through the evidence consumer");
    let Json::Array(imported_routes) = get(&imported, "routes") else {
        panic!("routes")
    };
    let imported_attributes = get(
        get(imported_routes.first().expect("one route"), "attributes"),
        "large_communities",
    );
    let Json::Array(imported_large_communities) = imported_attributes else {
        panic!("normalized imported Large Communities projection")
    };
    assert_eq!(imported_large_communities.len(), 2);

    let mut forged = imported.clone();
    let Json::Array(routes) = get_mut(&mut forged, "routes") else {
        panic!("routes")
    };
    let attributes = get_mut(routes.first_mut().expect("one route"), "attributes");
    *get_mut(attributes, "large_communities") = Json::Array(Vec::new());
    assert!(
        Observation::from_normalized(&forged, None, &Limits::default()).is_err(),
        "a self-consistent identity digest cannot override the independent MRT projection"
    );

    let captured_observation = Observation::from_normalized(&captured, None, &Limits::default())
        .expect("capture identity validates through the evidence consumer");
    assert_ne!(
        imported_observation.source().source_id,
        captured_observation.source().source_id
    );
    assert_eq!(
        get(
            imported_observation.routes()[0].semantic_identity(),
            "fingerprint_sha256"
        ),
        get(
            captured_observation.routes()[0].semantic_identity(),
            "fingerprint_sha256"
        )
    );
    let mut state = CandidateState::new(Limits::default()).unwrap();
    state
        .apply_batch(vec![imported_observation, captured_observation])
        .expect("equal semantics are accepted as separate source observations");
    assert_eq!(state.observations().len(), 2);
    assert_ne!(
        state.observations()[0].source().source_id,
        state.observations()[1].source().source_id,
        "source-bound observations remain distinct"
    );
}

#[test]
fn mrt_identity_obeys_flag_duplicate_and_nonempty_set_rules() {
    let baseline = parse(&[table(), rib_v4()].concat());
    let baseline_route = baseline
        .normalize_rib_entry(1, 0, &Limits::default())
        .unwrap()
        .unwrap();

    let mut reserved_attributes = attrs();
    reserved_attributes[0] |= 0x0f;
    let reserved = parse(&[table(), rib_v4_with_attributes(&reserved_attributes)].concat());
    let reserved_route = reserved
        .normalize_rib_entry(1, 0, &Limits::default())
        .unwrap()
        .unwrap();
    assert_eq!(
        get(identity(&baseline_route), "fingerprint_sha256"),
        get(identity(&reserved_route), "fingerprint_sha256"),
        "reserved low flag bits are ignored semantically"
    );

    let mut duplicate_attributes = attrs();
    duplicate_attributes.extend(attribute(FLAG_TRANSITIVE, ORIGIN, &[2]));
    let duplicate = parse(&[table(), rib_v4_with_attributes(&duplicate_attributes)].concat());
    let duplicate_route = duplicate
        .normalize_rib_entry(1, 0, &Limits::default())
        .unwrap()
        .unwrap();
    assert_eq!(
        get(identity(&baseline_route), "fingerprint_sha256"),
        get(identity(&duplicate_route), "fingerprint_sha256"),
        "later duplicate ordinary attribute is discarded"
    );

    let mut partial_attributes = attrs();
    partial_attributes.extend(attribute(
        FLAG_OPTIONAL | FLAG_TRANSITIVE | FLAG_PARTIAL,
        LARGE_COMMUNITY,
        &[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3],
    ));
    let partial = parse(&[table(), rib_v4_with_attributes(&partial_attributes)].concat());
    let partial_route = partial
        .normalize_rib_entry(1, 0, &Limits::default())
        .unwrap()
        .unwrap();
    assert_eq!(
        get(identity(&partial_route), "completeness"),
        &Json::from("incomplete")
    );
    assert_eq!(
        get(identity(&partial_route), "fingerprint_sha256"),
        &Json::Null
    );

    // Empty COMMUNITIES and CLUSTER_LIST (10).
    for empty_set_attribute in [
        attribute(FLAG_OPTIONAL | FLAG_TRANSITIVE, COMMUNITIES, &[]),
        attribute(FLAG_OPTIONAL, 10, &[]),
    ] {
        let mut attributes = attrs();
        attributes.extend(empty_set_attribute);
        let parsed = parse(&[table(), rib_v4_with_attributes(&attributes)].concat());
        assert!(parsed
            .normalize_rib_entry(1, 0, &Limits::default())
            .unwrap()
            .is_none());
    }

    let encode_large = |tuple: [u32; 3]| {
        tuple
            .into_iter()
            .flat_map(u32::to_be_bytes)
            .collect::<Vec<_>>()
    };
    let mut changed_attributes = attrs();
    changed_attributes.extend(attr(0xc0, 32, &encode_large([1, 65_000, 7])));
    let changed = parse(&[table(), rib_v4_with_attributes(&changed_attributes)].concat());
    let changed_route = changed
        .normalize_rib_entry(1, 0, &Limits::default())
        .unwrap()
        .unwrap();
    assert_ne!(
        get(identity(&baseline_route), "fingerprint_sha256"),
        get(identity(&changed_route), "fingerprint_sha256"),
        "a changed Large Community tuple changes semantic identity"
    );

    let mut truncated_attributes = attrs();
    truncated_attributes.extend(attr(0xc0, 32, &[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0]));
    let truncated = parse(&[table(), rib_v4_with_attributes(&truncated_attributes)].concat());
    assert!(truncated
        .normalize_rib_entry(1, 0, &Limits::default())
        .unwrap()
        .is_none());
}

#[test]
fn complete_rib_malformed_as_path_values_preserve_raw_records_without_conversion() {
    // Each outer attribute length is exact. The AS_PATH value alone is short:
    // missing count, absent ASN, partial ASN, or short second segment.
    for value in [
        vec![2],
        vec![2, 1],
        vec![2, 1, 0, 1, 0],
        vec![2, 1, 0, 1, 0, 15, 1],
        vec![2, 0],
    ] {
        let mut attributes = attr(0x40, 1, &[0]);
        attributes.extend(attr(0x40, 2, &value));
        attributes.extend(attr(0x40, 3, &[192, 0, 2, 9]));
        let record = rib_v4_with_attributes(&attributes);
        let bytes = [table(), record.clone(), rib_v4()].concat();
        let batch = parse(&bytes);
        let MrtBody::Rib(rib) = &batch.records[1].body else {
            panic!("typed RIB")
        };
        assert_eq!(rib.entries[0].attributes, attributes);
        assert_eq!(
            batch.records[1].sha256,
            sha256::hex(&sha256::digest(&record))
        );
        assert_eq!(batch.sha256, sha256::hex(&sha256::digest(&bytes)));
        assert!(batch
            .normalize_rib_entry(1, 0, &Limits::default())
            .unwrap()
            .is_none());
        assert!(batch
            .normalize_rib_entry(2, 0, &Limits::default())
            .unwrap()
            .is_some());
    }
    // A genuinely short outer attribute cannot be disguised as value evidence.
    let bad_framing = [0x40, 1, 1, 0, 0x40, 2, 6, 2, 1];
    assert!(MrtBatch::parse(
        &[table(), rib_v4_with_attributes(&bad_framing)].concat(),
        source(),
        &MrtLimits::default(),
    )
    .is_err());
}
#[test]
fn identical_route_bytes_from_distinct_collectors_keep_distinct_partitions() {
    let bytes = [table(), rib_v4()].concat();
    let a = parse(&bytes);
    let mut source_b = source();
    source_b.source_id = "collector-b".into();
    let b = MrtBatch::parse(&bytes, source_b, &MrtLimits::default()).unwrap();
    assert_eq!(a.sha256, b.sha256); // hashes identify bytes, not collectors
    let x = a
        .normalize_rib_entry(1, 0, &Limits::default())
        .unwrap()
        .unwrap();
    let y = b
        .normalize_rib_entry(1, 0, &Limits::default())
        .unwrap()
        .unwrap();
    assert_ne!(get(&x, "source_id"), get(&y, "source_id"));
    assert_ne!(get(&x, "import_context"), get(&y, "import_context"));
    assert!(!a.source_authenticated && !b.source_authenticated);
}
#[test]
fn rfc_padding_bits_are_ignored_semantically_but_record_bytes_remain_identified() {
    // A /9 whose second octet has the eight host bits set or clear, and no entries.
    let rib_of = |address: [u8; 2]| {
        record(
            12,
            mrt::TABLE_DUMP_V2,
            mrt::RIB_IPV4_UNICAST,
            &mrt::rib(9, &prefix(9, &address), &[]),
        )
    };
    let padded = rib_of([10, 0xff]);
    let canonical = rib_of([10, 0x80]);
    let a = parse(&[table(), padded].concat());
    let b = parse(&[table(), canonical].concat());
    let MrtBody::Rib(ar) = &a.records[1].body else {
        panic!("rib")
    };
    let MrtBody::Rib(br) = &b.records[1].body else {
        panic!("rib")
    };
    assert_eq!(ar.prefix, br.prefix);
    assert_eq!(ar.prefix.address, [10, 128, 0, 0]);
    assert_ne!(a.records[1].sha256, b.records[1].sha256);
}
#[test]
fn unknown_types_families_and_attribute_semantics_remain_source_bound() {
    let unknown = record(1, 999, 7, &[1, 2, 3]);
    let b = parse(&unknown);
    assert!(
        matches!(&b.records[0].body,MrtBody::Opaque {reason:"unsupported_type_or_subtype",bytes} if bytes==&[1,2,3])
    );
    let b = parse(&record(1, 13, 12, &[0, 0, 0, 1]));
    assert!(matches!(
        &b.records[0].body,
        MrtBody::Opaque {
            reason: "unsupported_type_or_subtype",
            ..
        }
    ));
    let b = parse(&record(1, 16, 2, &[7, 8]));
    assert!(matches!(
        &b.records[0].body,
        MrtBody::Opaque {
            reason: "unsupported_bgp4mp_subtype_or_afi",
            ..
        }
    ));
    let generic = vec![0, 0, 0, 9, 0, 25, 99, 0xaa, 0xbb];
    let data = [table(), record(2, 13, 6, &generic)].concat();
    let b = parse(&data);
    assert!(
        matches!(&b.records[1].body,MrtBody::Opaque {reason:"unsupported_afi_safi",bytes} if bytes==&generic)
    );
    let b = parse(&record(2, 13, 6, &generic));
    assert!(matches!(
        &b.records[0].body,
        MrtBody::Opaque {
            reason: "unsupported_afi_safi",
            ..
        }
    ));
    let unknown_afi = bgp4mp_record(
        &mrt::Bgp4mp {
            afi: 25,
            ..bgp4mp_container(4)
        },
        4,
        None,
        false,
    );
    let b = parse(&unknown_afi);
    assert!(matches!(
        &b.records[0].body,
        MrtBody::Opaque {
            reason: "unsupported_bgp4mp_subtype_or_afi",
            ..
        }
    ));
    let r = rib_v4_record(2, 0, &attribute(FLAG_OPTIONAL, 99, &[]));
    let b = parse(&[table(), r].concat());
    assert!(b
        .normalize_rib_entry(1, 0, &Limits::default())
        .unwrap()
        .is_none());
    assert!(matches!(b.records[1].body, MrtBody::Rib(_)));
    let mut atomic_attributes = attrs();
    atomic_attributes.extend(attribute(FLAG_TRANSITIVE, ATOMIC_AGGREGATE, &[]));
    let b = parse(&[table(), rib_v4_record(2, 0, &atomic_attributes)].concat());
    let normalized = b
        .normalize_rib_entry(1, 0, &Limits::default())
        .unwrap()
        .expect("valid zero-length ATOMIC_AGGREGATE is part of semantic v2");
    assert_eq!(
        get(identity(&normalized), "completeness"),
        &Json::from("complete")
    );
    let Json::Array(routes) = get(&normalized, "routes") else {
        panic!("routes")
    };
    assert_eq!(
        get(get(&routes[0], "attributes"), "atomic_aggregate"),
        &Json::Bool(true)
    );
    atomic_attributes.extend(attribute(FLAG_OPTIONAL, 99, &[]));
    let neighbor = parse(&[table(), rib_v4_with_attributes(&atomic_attributes)].concat());
    assert!(neighbor
        .normalize_rib_entry(1, 0, &Limits::default())
        .unwrap()
        .is_none());
}
#[test]
fn bgp4mp_state_message_et_and_addpath_keep_explicit_outer_context() {
    let data = [
        bgp4mp(0, false, true),
        bgp4mp(4, false, false),
        bgp4mp(7, true, false),
        bgp4mp(9, false, false),
    ]
    .concat();
    let b = parse(&data);
    assert_eq!(b.records[2].time.microseconds, Some(345_678));
    let MrtBody::Bgp4mp(s) = &b.records[0].body else {
        panic!("state")
    };
    assert_eq!(s.asn_width, 2);
    assert_eq!(s.payload, Bgp4mpPayload::State { old: 1, new: 6 });
    let MrtBody::Bgp4mp(m) = &b.records[1].body else {
        panic!("message")
    };
    assert_eq!(m.asn_width, 4);
    assert_eq!(m.asn_width_source, AsnWidthSource::Bgp4mpSubtype);
    assert_eq!(m.peer_asn, 65551);
    assert_eq!(m.payload, Bgp4mpPayload::Message(bgp_message()));
    let MrtBody::Bgp4mp(et) = &b.records[2].body else {
        panic!("et")
    };
    assert!(et.locally_generated);
    assert!(!et.add_path);
    let MrtBody::Bgp4mp(ap) = &b.records[3].body else {
        panic!("addpath")
    };
    assert!(ap.add_path);
    let v6 = parse(&bgp4mp_v6_state());
    let MrtBody::Bgp4mp(v6) = &v6.records[0].body else {
        panic!("v6 state")
    };
    assert_eq!(v6.address_afi, 2);
    assert_eq!(v6.peer_address.to_string(), "2001:db8::1");
    assert_eq!(v6.local_address.to_string(), "2001:db8::2");
}
#[test]
fn every_partial_record_boundary_and_invalid_index_fail_atomically() {
    assert!(MrtBatch::parse(&[], source(), &MrtLimits::default()).is_err());
    for full in [
        table(),
        bgp4mp(0, false, true),
        bgp4mp(4, true, false),
        record(4, 999, 1, &[1, 2]),
    ] {
        for cut in 1..full.len() {
            assert!(
                MrtBatch::parse(&full[..cut], source(), &MrtLimits::default()).is_err(),
                "cut {cut}"
            );
        }
    }
    let t = table();
    let r = rib_v4();
    for cut in 1..r.len() {
        assert!(
            MrtBatch::parse(
                &[t.clone(), r[..cut].to_vec()].concat(),
                source(),
                &MrtLimits::default()
            )
            .is_err(),
            "rib cut {cut}"
        );
    }
    // The only entry names peer index 1 of a one-peer table.
    let invalid = rib_v4_record(12, 1, &attrs());
    assert!(MrtBatch::parse(&[t, invalid].concat(), source(), &MrtLimits::default()).is_err());
}
#[test]
fn peer_table_view_is_utf8_and_context_does_not_cross_unrelated_records() {
    let invalid_view = peer_table(&[0xff], &[PEER_0]);
    assert!(MrtBatch::parse(&invalid_view, source(), &MrtLimits::default()).is_err());

    let unrelated = record(12, 999, 1, &[1, 2, 3]);
    assert!(MrtBatch::parse(
        &[table(), unrelated, rib_v4()].concat(),
        source(),
        &MrtLimits::default()
    )
    .is_err());
}
#[test]
fn contradictory_lengths_et_and_malformed_attributes_are_rejected() {
    let mut b = bgp4mp(4, false, false);
    let end = b.len();
    b[end - 2] = 0; // BGP length no longer agrees
    let malformed = MrtBatch::parse(&b, source(), &MrtLimits::default())
        .expect("complete MRT container retains malformed embedded frame");
    assert!(matches!(malformed.records[0].body, MrtBody::Bgp4mp(_)));
    let et = |microseconds| bgp4mp_record(&bgp4mp_container(7), 7, Some(microseconds), false);
    let b = et(1_000_000);
    let parsed = MrtBatch::parse(&b, source(), &MrtLimits::default())
        .expect("BGP4MP_ET microsecond offsets are full-width u32 values");
    assert_eq!(parsed.records[0].time.microseconds, Some(1_000_000));
    let b = et(u32::MAX);
    let parsed = MrtBatch::parse(&b, source(), &MrtLimits::default())
        .expect("maximum BGP4MP_ET microsecond offset is preserved");
    assert_eq!(parsed.records[0].time.microseconds, Some(u32::MAX));
    let mut r = rib_v4();
    r[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(MrtBatch::parse(&[table(), r].concat(), source(), &MrtLimits::default()).is_err());
    // ORIGIN declares four value bytes and has none.
    let r = rib_v4_record(2, 0, &[0x40, 1, 4]);
    assert!(MrtBatch::parse(&[table(), r].concat(), source(), &MrtLimits::default()).is_err());
}
#[test]
fn exact_and_one_below_budgets_cover_all_amplification_axes() {
    let bytes = [table_two(), rib_two()].concat();
    let b = parse(&bytes);
    let l = MrtLimits {
        input_bytes: bytes.len(),
        records: 2,
        peers: 2,
        rib_entries: 2,
        prefix_bytes: 2,
        path_attributes: 6,
        retained_bytes: b.retained_bytes,
        work: b.work_charge,
        output_bytes: b.output_charge,
    };
    assert!(MrtBatch::parse(&bytes, source(), &l).is_ok());
    for axis in 0..9 {
        let mut x = l.clone();
        match axis {
            0 => x.input_bytes -= 1,
            1 => x.records -= 1,
            2 => x.peers -= 1,
            3 => x.rib_entries -= 1,
            4 => x.prefix_bytes -= 1,
            5 => x.path_attributes -= 1,
            6 => x.retained_bytes -= 1,
            7 => x.work -= 1,
            _ => x.output_bytes -= 1,
        }
        assert!(
            MrtBatch::parse(&bytes, source(), &x).is_err(),
            "axis {axis}"
        );
    }
}
#[test]
fn contextual_conversion_preflights_its_own_attribute_limit() {
    let b = parse(&[table(), rib_v4()].concat());
    let l = Limits {
        input_bytes: attrs().len() - 1,
        ..Limits::default()
    };
    assert!(b.normalize_rib_entry(1, 0, &l).is_err());
    let l = Limits {
        elements: 1,
        ..Limits::default()
    };
    assert!(b.normalize_rib_entry(1, 0, &l).is_err());
}

#[test]
fn malformed_known_rib_values_preserve_raw_evidence_and_valid_neighbor() {
    // AS number 0 in the AS_PATH, or a multicast NEXT_HOP.
    for (asn, next_hop) in [(0, [192, 0, 2, 9]), (65_551, [224, 0, 0, 1])] {
        let invalid = attrs_with(asn, next_hop);
        let bytes = [table(), rib_v4_with_attributes(&invalid), rib_v4()].concat();
        let batch = parse(&bytes);
        assert!(batch
            .normalize_rib_entry(1, 0, &Limits::default())
            .unwrap()
            .is_none());
        assert!(batch
            .normalize_rib_entry(2, 0, &Limits::default())
            .unwrap()
            .is_some());
        let MrtBody::Rib(rib) = &batch.records[1].body else {
            panic!("RIB")
        };
        assert_eq!(rib.entries[0].attributes, invalid);
    }
}
