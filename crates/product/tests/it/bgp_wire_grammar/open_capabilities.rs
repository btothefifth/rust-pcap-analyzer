//! OPEN parameters, capabilities and the bilateral layout they establish.
use super::*;

#[test]
fn declared_capability_occurrences_keep_exact_ranges_and_unknown_hash() {
    let pairs: &[(u8, &[u8])] = &[
        (1, &[0, 2, 0, 1]),
        (2, &[]),
        (70, &[]),
        (65, &[0, 1, 0x11, 0x70]),
        (64, &[0x8f, 0xff, 0, 2, 1, 0x80]),
        (71, &[0, 2, 1, 0x80, 0, 0, 60]),
        (69, &[0, 2, 1, 3]),
        (6, &[]),
        (9, &[4]),
        (200, &[0xde, 0xad]),
    ];
    let caps: Vec<_> = pairs
        .iter()
        .map(|(code, bytes)| capability(*code, bytes))
        .collect();
    let raw = opened(23456, &caps);
    let value = decode(&raw, Some(0), 1, &mut SessionState::default());
    let occurrences = array(get(get(&value, "message_detail"), "capability_occurrences"));
    assert_eq!(occurrences.len(), pairs.len());
    let mut start = 31;
    for ((code, payload), item) in pairs.iter().zip(occurrences) {
        assert_eq!(get(item, "code"), &Json::from(*code));
        assert_eq!(get(item, "start"), &Json::from(start));
        assert_eq!(get(item, "end"), &Json::from(start + 2 + payload.len()));
        assert_eq!(
            get(item, "sha256"),
            &Json::from(sha256::hex(&sha256::digest(payload)))
        );
        start += 2 + payload.len();
    }
    assert_eq!(start, raw.len());
    assert_eq!(get(&value, "negotiation_established"), &Json::Bool(false));
    assert_eq!(get(&occurrences[9], "decoded"), &Json::Null);
    for (index, kind) in [
        (0, "multiprotocol"),
        (1, "route_refresh"),
        (2, "enhanced_route_refresh"),
        (4, "graceful_restart"),
        (5, "long_lived_graceful_restart"),
        (6, "add_path"),
        (7, "extended_messages"),
        (8, "role"),
    ] {
        assert_eq!(
            get(get(&occurrences[index], "decoded"), "kind"),
            &Json::from(kind)
        );
        assert_eq!(get(&occurrences[index], "valid"), &Json::Bool(true));
    }
    assert_eq!(get(&occurrences[3], "decoded"), &Json::from(70000u32));
    assert_eq!(
        get(get(&occurrences[0], "decoded"), "afi"),
        &Json::from(2u16)
    );
    let add_family = &array(get(get(&occurrences[6], "decoded"), "families"))[0];
    assert_eq!(get(add_family, "send"), &Json::Bool(true));
    assert_eq!(get(add_family, "receive"), &Json::Bool(true));
    assert_eq!(
        get(get(&occurrences[8], "decoded"), "role"),
        &Json::from(4u8)
    );
}

#[test]
fn invalid_capability_value_is_retained_without_selecting_layout() {
    let raw = opened(64512, &[capability(69, &[0, 1, 1])]);
    let value = decode(&raw, Some(0), 1, &mut SessionState::default());
    let occurrence = &array(get(get(&value, "message_detail"), "capability_occurrences"))[0];
    assert_eq!(get(occurrence, "valid"), &Json::Bool(false));
    assert_eq!(
        get(occurrence, "invalid_reason"),
        &Json::from("invalid_length")
    );
    assert_eq!(get(occurrence, "decoded"), &Json::Null);
    assert_eq!(
        get(occurrence, "sha256"),
        &Json::from(sha256::hex(&sha256::digest(&[0, 1, 1])))
    );
    assert_eq!(get(&value, "negotiation_established"), &Json::Bool(false));
}

#[test]
fn duplicate_and_conflicting_add_path_advertisements_are_distinct_evidence() {
    let cap = capability(69, &[0, 2, 1, 2]);
    for second in [cap.clone(), capability(69, &[0, 2, 1, 1])] {
        let raw = opened(64512, &[cap.clone(), second]);
        let value = decode(&raw, Some(0), 1, &mut SessionState::default());
        let occurrences = array(get(get(&value, "message_detail"), "capability_occurrences"));
        assert_eq!(occurrences.len(), 2);
        assert_eq!(get(&occurrences[0], "start"), &Json::from(31usize));
        assert_eq!(get(&occurrences[1], "end"), &Json::from(43usize));
        assert_ne!(get(&occurrences[1], "repetition"), &Json::from("first"));
        assert_eq!(get(&value, "negotiation_established"), &Json::Bool(false));
    }
}

#[test]
fn malformed_capability_extent_and_every_open_truncation_are_atomic() {
    let raw = opened(64512, &[capability(69, &[0, 2, 1, 2])]);
    let mut state = SessionState::default();
    for len in 0..raw.len() {
        let before = state.clone();
        assert!(pcap_evidence_bgp::session::decode::decode_pcap(
            &evidence(&raw[..len], 1),
            metadata(Some(0), 1),
            &mut state,
            &Limits::default()
        )
        .is_err());
        assert_eq!(state, before);
    }
    let mut malformed = raw;
    malformed[32] = 5;
    let before = state.clone();
    assert!(pcap_evidence_bgp::session::decode::decode_pcap(
        &evidence(&malformed, 1),
        metadata(Some(0), 1),
        &mut state,
        &Limits::default()
    )
    .is_err());
    assert_eq!(state, before);
}

#[test]
fn zero_bgp_identifier_is_rejected_before_open_state_mutation() {
    let mut raw = opened(64512, &[]);
    raw[24..28].fill(0);
    let mut state = SessionState::default();
    let before = state.clone();
    let error = pcap_evidence_bgp::session::decode::decode_pcap(
        &evidence(&raw, 1),
        metadata(Some(0), 1),
        &mut state,
        &Limits::default(),
    )
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::ProtocolFraming);
    assert_eq!(state, before);
}

#[test]
fn unsigned_nonzero_bgp_identifiers_preserve_display_and_raw_open_evidence() {
    // RFC 6286 changed the address-class oracle: these are integer IDs.
    for (identifier, display) in [
        ([0, 0, 0, 1], "0.0.0.1"),
        ([192, 0, 2, 1], "192.0.2.1"),
        ([224, 0, 0, 1], "224.0.0.1"),
        ([255, 255, 255, 255], "255.255.255.255"),
    ] {
        let mut raw = opened(64512, &[]);
        raw.truncate(29);
        raw[16..18].copy_from_slice(&29u16.to_be_bytes());
        raw[28] = 0;
        raw[24..28].copy_from_slice(&identifier);
        let mut state = SessionState::default();
        let value = decode(&raw, Some(0), 1, &mut state);
        assert_eq!(
            get(get(&value, "message_detail"), "identifier"),
            &Json::from(display)
        );
        assert_eq!(get(&value, "negotiation_established"), &Json::Bool(false));
        assert_ne!(state, SessionState::default());
        // The decoder must continue to accept exactly the same original bytes.
        let repeated = decode(&raw, Some(0), 1, &mut state.clone());
        assert_eq!(get(&value, "evidence"), get(&repeated, "evidence"));
    }
}

#[test]
fn add_path_requires_bilateral_directional_capability_evidence() {
    let sender = capability(69, &[0, 1, 1, 2]);
    let receiver = capability(69, &[0, 1, 1, 1]);
    let mut attrs = attribute(0x40, 1, &[0]);
    attrs.extend(attribute(0x40, 2, &[2, 1, 0xfd, 0xe8]));
    attrs.extend(attribute(0x40, 3, &[192, 0, 2, 9]));
    let raw = update(&attrs, &[1, 2, 3, 4, 24, 203, 0, 113]);
    let mut paired = SessionState::default();
    decode(&opened(64512, &[sender.clone()]), Some(0), 1, &mut paired);
    decode(&opened(64513, &[receiver]), Some(1), 2, &mut paired);
    let value = decode(&raw, Some(0), 3, &mut paired);
    assert_eq!(
        get(&array(get(&value, "routes"))[0], "path_id"),
        &Json::from(0x01020304u32)
    );
    assert_eq!(get(&value, "negotiation_established"), &Json::Bool(false));
    let mut one_sided = SessionState::default();
    decode(&opened(64512, &[sender]), Some(0), 1, &mut one_sided);
    let ambiguous = decode(&raw, Some(0), 3, &mut one_sided);
    assert!(array(get(&ambiguous, "routes")).is_empty());
    assert_ne!(
        get(get(&ambiguous, "message_detail"), "opaque_nlri"),
        &Json::Null
    );
}

#[test]
fn unknown_capability_keeps_its_hash_without_erasing_known_bilateral_layout() {
    let mut state = SessionState::default();
    decode(
        &opened(
            23456,
            &[
                capability(65, &70000u32.to_be_bytes()),
                capability(200, &[0xde, 0xad]),
            ],
        ),
        Some(0),
        1,
        &mut state,
    );
    decode(
        &opened(23456, &[capability(65, &70001u32.to_be_bytes())]),
        Some(1),
        2,
        &mut state,
    );
    let mut attrs = attribute(0x40, 1, &[0]);
    attrs.extend(attribute(0x40, 2, &[2, 1, 0, 1, 0x11, 0x70]));
    attrs.extend(attribute(0x40, 3, &[192, 0, 2, 9]));
    let value = decode(&update(&attrs, &[24, 203, 0, 113]), Some(0), 3, &mut state);
    assert_eq!(
        get(get(&value, "producer_context"), "asn_width"),
        &Json::from(4usize)
    );
    let path = array(get(
        get(&array(get(&value, "routes"))[0], "attributes"),
        "as_path",
    ));
    assert_eq!(array(get(&path[0], "values")), &[Json::from(70000u32)]);
    assert_eq!(get(&value, "negotiation_established"), &Json::Bool(false));
}

#[test]
fn enhanced_route_refresh_markers_require_complete_receiver_layout_context() {
    let refresh = message(5, &[0, 1, 1, 1]);
    let mut state = SessionState::default();
    decode(
        &opened(65000, &[capability(70, &[])]),
        Some(0),
        1,
        &mut state,
    );
    let unilateral = decode(&refresh, Some(0), 2, &mut state);
    assert_eq!(
        get(get(&unilateral, "message_detail"), "subtype_kind"),
        &Json::from("begin_of_route_refresh")
    );
    assert_eq!(
        get(
            get(&unilateral, "message_detail"),
            "enhanced_layout_context"
        ),
        &Json::Bool(false)
    );
    decode(
        &opened(65001, &[capability(70, &[])]),
        Some(1),
        3,
        &mut state,
    );
    let bilateral = decode(&refresh, Some(0), 4, &mut state);
    assert_eq!(
        get(get(&bilateral, "message_detail"), "enhanced_layout_context"),
        &Json::Bool(true)
    );
    assert_eq!(
        get(&bilateral, "negotiation_established"),
        &Json::Bool(false)
    );
}

#[test]
fn enhanced_route_refresh_unilateral_complete_open_context_is_receiver_directional() {
    for advertising_side in 0..=1u8 {
        let mut state = SessionState::default();
        for side in 0..=1u8 {
            let caps = if side == advertising_side {
                vec![capability(70, &[])]
            } else {
                Vec::new()
            };
            decode(
                &opened(65000 + u16::from(side), &caps),
                Some(side),
                u64::from(side) + 1,
                &mut state,
            );
        }
        for subtype in [1, 2] {
            let refresh = message(5, &[0, 1, subtype, 1]);
            for sender in 0..=1u8 {
                let value = decode(
                    &refresh,
                    Some(sender),
                    10 + u64::from(subtype) * 2 + u64::from(sender),
                    &mut state,
                );
                assert_eq!(
                    get(get(&value, "message_detail"), "enhanced_layout_context"),
                    &Json::Bool(sender != advertising_side)
                );
                assert_eq!(get(&value, "negotiation_established"), &Json::Bool(false));
            }
        }
    }
}

#[test]
#[cfg(all(feature = "standard", feature = "binary"))]
fn typed_open_capability_reaches_real_pcap_depth_output() {
    let original = include_bytes!("../../fixtures/bgp.pcap");
    let mut offset = 24usize;
    for _ in 0..3 {
        let length =
            u32::from_le_bytes(original[offset + 8..offset + 12].try_into().unwrap()) as usize;
        offset += 16 + length;
    }
    let mut pcap = original[..offset].to_vec();
    let original_packet_len =
        u32::from_le_bytes(original[offset + 8..offset + 12].try_into().unwrap()) as usize;
    assert!(original_packet_len >= 54);
    let mut packet = original[offset + 16..offset + 16 + 54].to_vec();
    let open = opened(23456, &[capability(65, &70000u32.to_be_bytes())]);
    packet.extend_from_slice(&open);
    let ip_length = u16::try_from(40 + open.len()).unwrap();
    packet[16..18].copy_from_slice(&ip_length.to_be_bytes());
    packet[24..26].fill(0);
    let checksum_sum: u32 = packet[14..34]
        .chunks_exact(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], pair[1]])))
        .sum();
    let checksum = !((checksum_sum & 0xffff) + (checksum_sum >> 16)) as u16;
    packet[24..26].copy_from_slice(&checksum.to_be_bytes());
    packet[50..52].fill(0); // The offline decoder does not authenticate TCP checksums.
    let mut record_header = original[offset..offset + 16].to_vec();
    let packet_length = u32::try_from(packet.len()).unwrap();
    record_header[8..12].copy_from_slice(&packet_length.to_le_bytes());
    record_header[12..16].copy_from_slice(&packet_length.to_le_bytes());
    pcap.extend(record_header);
    pcap.extend(packet);

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("bgp-phase1-pcap-{}-{nonce}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let input = root.join("input.pcap");
    let output = root.join("output");
    fs::write(&input, pcap).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_pcap-depth"))
        .args([
            "analyze",
            input.to_str().unwrap(),
            "--workspace",
            output.to_str().unwrap(),
            "--format",
            "ndjson",
        ])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let events = fs::read_to_string(output.join("events.ndjson")).unwrap();
    assert!(events.contains("\"depth_bgp\""));
    assert!(events.contains("\"four_octet_asn\":70000"));
    assert!(events.contains("\"negotiation_established\":false"));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn repeated_open_bytes_retain_source_witnesses_and_bilateral_grammar() {
    let caps = [
        capability(65, &70000u32.to_be_bytes()),
        capability(1, &[0, 2, 0, 1]),
    ];
    let a = opened(23456, &caps);
    let b = opened(
        23456,
        &[capability(65, &70001u32.to_be_bytes()), caps[1].clone()],
    );
    let mut state = SessionState::default();
    decode(&a, Some(0), 1, &mut state);
    decode(&b, Some(1), 2, &mut state);
    let first_repeat = decode(&a, Some(0), 3, &mut state);
    let second_repeat = decode(&b, Some(1), 4, &mut state);
    for value in [&first_repeat, &second_repeat] {
        assert!(!array(get(value, "issues")).contains(&Json::from(
            "repeated_open_requires_explicit_generation_boundary"
        )));
        assert_eq!(
            get(get(value, "producer_context"), "asn_width"),
            &Json::from(4usize)
        );
    }
    let sides = array(get(get(&second_repeat, "producer_context"), "open_sides"));
    assert_eq!(sides.len(), 2);
    for side in sides {
        let witnesses = array(get(side, "observations"));
        assert_eq!(witnesses.len(), 2);
        assert_ne!(get(&witnesses[0], "source"), get(&witnesses[1], "source"));
        assert_ne!(
            get(&witnesses[0], "evidence"),
            get(&witnesses[1], "evidence")
        );
        assert_eq!(get(&witnesses[0], "open"), get(&witnesses[1], "open"));
        assert_eq!(get(side, "advertised_asn_width"), &Json::from(4usize));
    }
    // The exact same source occurrence remains idempotent; the two new witnesses remain.
    let replay = decode(&a, Some(0), 3, &mut state);
    assert_eq!(
        get(get(&replay, "producer_context"), "open_sides"),
        &Json::Array(sides.to_vec())
    );

    let mut attrs = attribute(0x40, 1, &[0]);
    attrs.extend(attribute(0x40, 2, &[2, 1, 0, 1, 0x11, 0x70]));
    attrs.extend(attribute(0x40, 3, &[192, 0, 2, 9]));
    let value = decode(&update(&attrs, &[24, 203, 0, 113]), Some(0), 5, &mut state);
    let routes = array(get(&value, "routes"));
    assert_eq!(routes.len(), 1);
    let path = array(get(get(&routes[0], "attributes"), "as_path"));
    assert_eq!(array(get(&path[0], "values")), &[Json::from(70000u32)]);
    Observation::from_normalized(&value, None, &Limits::default()).unwrap();

    // Byte-distinct valid OPENs remain alternatives even when capabilities are unchanged.
    let mut changed_asn = a.clone();
    changed_asn[33..37].copy_from_slice(&70002u32.to_be_bytes());
    let mut changed_hold_time = a.clone();
    changed_hold_time[23] = 91;
    let mut changed_identifier = a.clone();
    changed_identifier[27] = 9;
    let reordered_capabilities = opened(23456, &[caps[1].clone(), caps[0].clone()]);
    for changed in [
        changed_asn,
        changed_hold_time,
        changed_identifier,
        reordered_capabilities,
    ] {
        let mut conflicting_state = state.clone();
        let conflict = decode(&changed, Some(0), 6, &mut conflicting_state);
        assert_eq!(
            get(get(&conflict, "message_detail"), "ambiguous"),
            &Json::Bool(false)
        );
        assert!(array(get(&conflict, "issues")).contains(&Json::from(
            "repeated_open_requires_explicit_generation_boundary"
        )));
        assert_eq!(
            get(get(&conflict, "producer_context"), "asn_width"),
            &Json::Null
        );
        let later = decode(
            &update(&attrs, &[24, 203, 0, 113]),
            Some(0),
            7,
            &mut conflicting_state,
        );
        let retained_routes = array(get(&later, "routes"));
        assert_eq!(retained_routes.len(), 1);
        assert!(array(get(get(&retained_routes[0], "attributes"), "as_path")).is_empty());
        assert_eq!(
            get(&ranges(&later)[1], "interpretation"),
            &Json::from("unresolved_capability_context")
        );
        let observation = Observation::from_normalized(&later, None, &Limits::default()).unwrap();
        assert_eq!(observation.routes().len(), 1);
        assert!(observation.routes()[0].ambiguous_attributes());
    }
}
