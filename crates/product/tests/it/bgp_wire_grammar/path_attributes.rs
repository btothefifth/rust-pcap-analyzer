//! Path attribute occurrences, flags and RFC 7606 dispositions.
use super::*;
use pcap_evidence_core::json::LegacyNumber;

#[test]
fn invalid_ipv4_next_hop_is_retained_and_treated_as_withdraw() {
    for address in [[0, 0, 0, 0], [224, 0, 0, 1], [255, 255, 255, 255]] {
        let mut attrs = attribute(0x40, 1, &[0]);
        attrs.extend(attribute(0x40, 2, &[2, 1, 0xfd, 0xe8]));
        attrs.extend(attribute(0x40, 3, &address));
        let raw = update(&attrs, &[24, 203, 0, 113]);
        let value = decode(&raw, Some(0), 3, &mut two_octet_context());
        let occurrence = &ranges(&value)[2];
        assert_eq!(get(occurrence, "start"), &LegacyNumber::number(34usize));
        assert_eq!(get(occurrence, "end"), &LegacyNumber::number(41usize));
        assert_eq!(
            get(occurrence, "sha256"),
            &Json::from(sha256::hex(&sha256::digest(&address)))
        );
        assert_eq!(get(occurrence, "decoded"), &Json::Null);
        assert_eq!(
            get(occurrence, "disposition"),
            &Json::from("treat_as_withdraw")
        );
        assert_eq!(
            get(get(&value, "message_detail"), "update_disposition"),
            &Json::from("treat_as_withdraw")
        );
        let routes = array(get(&value, "routes"));
        assert_eq!(routes.len(), 1);
        assert_eq!(get(&routes[0], "action"), &Json::from("withdraw"));
        Observation::from_normalized(&value, None, &Limits::default()).unwrap();
    }
    // Host/subnet/receiver relationship cannot be inferred from these bytes.
    for address in [[192, 0, 2, 9], [10, 0, 0, 1], [203, 0, 113, 255]] {
        let mut attrs = attribute(0x40, 1, &[0]);
        attrs.extend(attribute(0x40, 2, &[2, 1, 0xfd, 0xe8]));
        attrs.extend(attribute(0x40, 3, &address));
        let value = decode(
            &update(&attrs, &[24, 203, 0, 113]),
            Some(0),
            3,
            &mut two_octet_context(),
        );
        assert_eq!(
            get(&ranges(&value)[2], "disposition"),
            &Json::from("accept_evidence_only")
        );
        assert_eq!(
            get(&array(get(&value, "routes"))[0], "action"),
            &Json::from("announce")
        );
    }
}

#[test]
fn split_asn_value_retains_packet_provenance_and_exact_output_budget() {
    let mut attrs = attribute(0x40, 1, &[0]);
    attrs.extend(attribute(0x40, 2, &[2, 1, 0, 1, 0x11, 0x70]));
    attrs.extend(attribute(0x40, 3, &[192, 0, 2, 9]));
    let raw = update(&attrs, &[24, 203, 0, 113]);
    let mut open_state = SessionState::default();
    let a = opened(23456, &[capability(65, &70000u32.to_be_bytes())]);
    decode(&a, Some(0), 1, &mut open_state);
    decode(&a, Some(1), 2, &mut open_state);
    let mut split = evidence(&raw[..34], 3);
    split
        .append(&EvidenceBytes::from_packet(&raw[34..], packet(4), 70), 4096)
        .unwrap();
    let mut state = open_state.clone();
    let value = pcap_evidence_bgp::session::decode::decode_pcap(
        &split,
        metadata(Some(0), 3),
        &mut state,
        &Limits::default(),
    )
    .unwrap();
    assert_eq!(
        get(&ranges(&value)[1], "value_start"),
        &LegacyNumber::number(30usize)
    );
    assert_eq!(
        get(&ranges(&value)[1], "sha256"),
        &Json::from(sha256::hex(&sha256::digest(&raw[30..36])))
    );
    assert_eq!(array(get(get(&value, "evidence"), "spans")).len(), 2);
    let mut limits = Limits {
        output_bytes: value.encode().len(),
        ..Limits::default()
    };
    let same = pcap_evidence_bgp::session::decode::decode_pcap(
        &split,
        metadata(Some(0), 3),
        &mut open_state.clone(),
        &limits,
    )
    .unwrap();
    assert_eq!(same, value);
    limits.output_bytes -= 1;
    let before = open_state.clone();
    let err = pcap_evidence_bgp::session::decode::decode_pcap(
        &split,
        metadata(Some(0), 3),
        &mut open_state,
        &limits,
    )
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::LimitExceeded);
    assert_eq!(open_state, before);
}

#[test]
fn duplicate_origin_and_wrong_flags_remain_individual_occurrences() {
    let origin = attribute(0x40, 1, &[0]);
    let mut attrs = origin.clone();
    attrs.extend(origin);
    attrs.extend(attribute(0x80, 1, &[0]));
    attrs.extend(attribute(0x40, 2, &[2, 1, 0xfd, 0xe8]));
    attrs.extend(attribute(0x40, 3, &[192, 0, 2, 1]));
    let raw = update(&attrs, &[24, 203, 0, 113]);
    let value = decode(&raw, Some(0), 1, &mut two_octet_context());
    let items = ranges(&value);
    assert_eq!(items.len(), 5);
    assert_eq!(get(&items[0], "start"), &LegacyNumber::number(23usize));
    assert_eq!(
        get(&items[1], "repetition"),
        &Json::from("duplicate_identical")
    );
    assert_eq!(get(&items[2], "repetition"), &Json::from("conflicting"));
    assert_eq!(
        get(get(&items[1], "validation"), "multiplicity_valid"),
        &Json::Bool(false)
    );
    assert_eq!(
        get(&items[1], "disposition"),
        &Json::from("discard_later_occurrence")
    );
    assert_eq!(
        get(get(&items[2], "validation"), "flags_valid"),
        &Json::Bool(false)
    );
    assert_eq!(
        get(&items[2], "disposition"),
        &Json::from("discard_later_occurrence")
    );
    let route = &array(get(&value, "routes"))[0];
    assert_eq!(get(get(route, "attributes"), "origin"), &Json::from(0u8));
    assert_eq!(get(route, "action"), &Json::from("announce"));
    assert_eq!(
        get(get(route, "semantic_identity"), "completeness"),
        &Json::from("complete")
    );

    let mut baseline_attributes = attribute(0x40, 1, &[0]);
    baseline_attributes.extend(attribute(0x40, 2, &[2, 1, 0xfd, 0xe8]));
    baseline_attributes.extend(attribute(0x40, 3, &[192, 0, 2, 1]));
    let baseline = decode(
        &update(&baseline_attributes, &[24, 203, 0, 113]),
        Some(0),
        1,
        &mut two_octet_context(),
    );
    let baseline_route = &array(get(&baseline, "routes"))[0];
    assert_eq!(
        get(get(route, "semantic_identity"), "fingerprint_sha256"),
        get(
            get(baseline_route, "semantic_identity"),
            "fingerprint_sha256"
        )
    );
}

#[test]
fn malformed_origin_value_and_unknown_attribute_have_distinct_dispositions() {
    let mut attrs = attribute(0x40, 1, &[9]);
    attrs.extend(attribute(0x80, 220, &[0xde, 0xad]));
    let raw = update(&attrs, &[24, 203, 0, 113]);
    let value = decode(&raw, Some(0), 1, &mut SessionState::default());
    let items = ranges(&value);
    assert_eq!(items.len(), 2);
    assert_eq!(
        get(get(&items[0], "validation"), "length_valid"),
        &Json::Bool(false)
    );
    assert_eq!(
        get(&items[0], "disposition"),
        &Json::from("treat_as_withdraw")
    );
    assert_eq!(get(&items[0], "decoded"), &Json::Null);
    assert_eq!(
        get(get(&items[1], "validation"), "known"),
        &Json::Bool(false)
    );
    assert_eq!(
        get(&items[1], "sha256"),
        &Json::from(sha256::hex(&sha256::digest(&[0xde, 0xad])))
    );
    assert_eq!(get(&value, "negotiation_established"), &Json::Bool(false));
}

#[test]
fn reserved_attribute_flag_bits_are_reported_but_ignored_on_receipt() {
    let mut attrs = attribute(0x41, 1, &[0]);
    attrs.extend(attribute(0x40, 2, &[2, 1, 0xfd, 0xe8]));
    attrs.extend(attribute(0x40, 3, &[192, 0, 2, 9]));
    let value = decode(
        &update(&attrs, &[24, 203, 0, 113]),
        Some(0),
        1,
        &mut SessionState::default(),
    );
    let origin = &ranges(&value)[0];
    assert_eq!(
        get(get(origin, "validation"), "reserved_bits_nonzero"),
        &Json::Bool(true)
    );
    assert_eq!(
        get(get(origin, "validation"), "flags_valid"),
        &Json::Bool(true)
    );
    assert_eq!(
        get(origin, "disposition"),
        &Json::from("accept_evidence_only")
    );
}

#[test]
fn declared_extension_attributes_keep_typed_values_and_malformed_dispositions() {
    let mut attrs = attribute(0x40, 1, &[0]);
    attrs.extend(attribute(0x40, 2, &[2, 1, 0xfd, 0xe8]));
    attrs.extend(attribute(0x40, 3, &[192, 0, 2, 1]));
    attrs.extend(attribute(0xc0, 16, &[0, 2, 0, 0, 0, 0, 0, 1]));
    attrs.extend(attribute(0x80, 26, &[1, 0, 11, 0, 0, 0, 0, 0, 0, 0, 9]));
    attrs.extend(attribute(0xc0, 32, &[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3]));
    attrs.extend(attribute(0xc0, 35, &[0, 1, 0, 100]));
    let value = decode(
        &update(&attrs, &[24, 203, 0, 113]),
        Some(0),
        1,
        &mut SessionState::default(),
    );
    let occurrences = ranges(&value);
    let community = &array(get(&occurrences[3], "decoded"))[0];
    assert_eq!(get(community, "type"), &Json::from(0u8));
    assert_eq!(get(community, "subtype"), &Json::from(2u8));
    assert_eq!(
        get(&array(get(&occurrences[4], "decoded"))[0], "metric"),
        &LegacyNumber::number(9u64)
    );
    assert_eq!(
        array(get(&occurrences[5], "decoded"))[0],
        Json::array([Json::from(1u32), Json::from(2u32), Json::from(3u32)])
    );
    assert_eq!(get(&occurrences[6], "decoded"), &Json::from(65636u32));

    let mut malformed = attrs[..attrs.len() - 7].to_vec();
    malformed.extend(attribute(0xc0, 35, &[0, 1, 0]));
    let result = decode(
        &update(&malformed, &[24, 203, 0, 113]),
        Some(0),
        2,
        &mut SessionState::default(),
    );
    assert_eq!(
        get(&ranges(&result)[6], "disposition"),
        &Json::from("treat_as_withdraw")
    );
    assert_eq!(
        get(get(&result, "message_detail"), "update_disposition"),
        &Json::from("treat_as_withdraw")
    );
    assert_eq!(
        get(&array(get(&result, "routes"))[0], "action"),
        &Json::from("withdraw")
    );
}

#[test]
fn rfc7606_dispositions_control_emitted_route_actions() {
    for (code, payload) in [(8, Vec::new()), (16, Vec::new()), (32, Vec::new())] {
        let mut attrs = attribute(0x40, 1, &[0]);
        attrs.extend(attribute(0x40, 2, &[2, 1, 0xfd, 0xe8]));
        attrs.extend(attribute(0x40, 3, &[192, 0, 2, 1]));
        attrs.extend(attribute(0xc0, code, &payload));
        let value = decode(
            &update(&attrs, &[24, 203, 0, 113]),
            Some(0),
            u64::from(code),
            &mut SessionState::default(),
        );
        assert_eq!(
            get(get(&value, "message_detail"), "update_disposition"),
            &Json::from("treat_as_withdraw")
        );
        assert_eq!(
            get(&array(get(&value, "routes"))[0], "action"),
            &Json::from("withdraw")
        );
    }

    let malformed_origin = attribute(0x40, 1, &[9]);
    let mut reset_state = SessionState::default();
    let route_free = decode(
        &update(&malformed_origin, &[]),
        Some(0),
        100,
        &mut reset_state,
    );
    assert_eq!(
        get(get(&route_free, "message_detail"), "update_disposition"),
        &Json::from("session_reset")
    );
    assert!(array(get(&route_free, "routes")).is_empty());
    assert_eq!(reset_state.generation(), 1);

    let mut attrs = attribute(0x40, 1, &[0]);
    attrs.extend(attribute(0x40, 2, &[2, 1, 0xfd, 0xe8]));
    attrs.extend(attribute(0x40, 3, &[192, 0, 2, 1]));
    attrs.extend(attribute(0xc0, 17, &[]));
    let as4 = decode(
        &update(&attrs, &[24, 203, 0, 113]),
        Some(0),
        101,
        &mut SessionState::default(),
    );
    assert_eq!(
        get(&ranges(&as4)[3], "disposition"),
        &Json::from("attribute_discard")
    );
    assert_eq!(
        get(&array(get(&as4, "routes"))[0], "action"),
        &Json::from("announce")
    );

    let mut attrs = attribute(0x40, 1, &[0]);
    attrs.extend(attribute(0x40, 2, &[2, 1, 0xfd, 0xe8]));
    attrs.extend(attribute(0x40, 3, &[192, 0, 2, 1]));
    attrs.extend(attribute(0x80, 10, &[]));
    let value = decode(
        &update(&attrs, &[24, 203, 0, 113]),
        Some(0),
        210,
        &mut SessionState::default(),
    );
    assert_eq!(
        get(&ranges(&value)[3], "disposition"),
        &Json::from("peer_relationship_unresolved")
    );
    assert_eq!(
        get(&ranges(&value)[3], "peer_relationship"),
        &Json::from("unknown")
    );
    assert_eq!(
        get(get(&value, "message_detail"), "known_update_disposition"),
        &Json::from("accept_evidence_only")
    );
    assert_eq!(
        get(get(&value, "message_detail"), "update_disposition"),
        &Json::from("peer_relationship_unresolved")
    );
    assert!(array(get(&value, "routes")).is_empty());
    assert_eq!(
        get(
            &array(get(get(&value, "message_detail"), "opaque_nlri"))[0],
            "kind"
        ),
        &Json::from("peer_relationship_unresolved_route")
    );

    let code = 26;
    let mut attrs = attribute(0x40, 1, &[0]);
    attrs.extend(attribute(0x40, 2, &[2, 1, 0xfd, 0xe8]));
    attrs.extend(attribute(0x40, 3, &[192, 0, 2, 1]));
    attrs.extend(attribute(0x80, code, &[]));
    let value = decode(
        &update(&attrs, &[24, 203, 0, 113]),
        Some(0),
        200 + u64::from(code),
        &mut SessionState::default(),
    );
    assert_eq!(
        get(&ranges(&value)[3], "disposition"),
        &Json::from("attribute_discard"),
        "AIGP"
    );
    assert_eq!(
        get(&array(get(&value, "routes"))[0], "action"),
        &Json::from("announce"),
        "AIGP"
    );
}
