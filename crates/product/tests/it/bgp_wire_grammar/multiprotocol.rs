//! MP_REACH/MP_UNREACH grammar under the negotiated families.
use super::*;

#[test]
fn mp_reach_reserved_octet_is_observed_and_ignored_on_receipt() {
    let mut mp = vec![0, 2, 1, 16];
    mp.extend([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    mp.extend([7, 32, 0x20, 1, 0x0d, 0xb8]);
    let mut attrs = attribute(0x40, 1, &[0]);
    attrs.extend(attribute(0x40, 2, &[2, 1, 0xfd, 0xe8]));
    attrs.extend(attribute(0x80, 14, &mp));
    let mp_capability = capability(1, &[0, 2, 0, 1]);
    let mut state = SessionState::default();
    decode(
        &opened(64512, &[mp_capability.clone()]),
        Some(0),
        1,
        &mut state,
    );
    decode(&opened(64513, &[mp_capability]), Some(1), 2, &mut state);
    let value = decode(&update(&attrs, &[]), Some(0), 3, &mut state);
    assert_eq!(array(get(&value, "routes")).len(), 1);
    assert_eq!(
        get(&ranges(&value)[2], "disposition"),
        &Json::from("accept_evidence_only")
    );
    assert!(array(get(&value, "issues")).contains(&Json::from("mp_reach_reserved_nonzero_ignored")));
}

#[test]
fn mp_nlri_without_bilateral_family_capability_stays_opaque() {
    let mut mp = vec![0, 2, 1, 16];
    mp.extend([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    mp.extend([0, 32, 0x20, 1, 0x0d, 0xb8]);
    let mut attrs = attribute(0x40, 1, &[0]);
    attrs.extend(attribute(0x40, 2, &[2, 1, 0xfd, 0xe8]));
    attrs.extend(attribute(0x80, 14, &mp));
    let value = decode(
        &update(&attrs, &[]),
        Some(0),
        1,
        &mut SessionState::default(),
    );
    assert!(array(get(&value, "routes")).is_empty());
    assert_eq!(
        get(&ranges(&value)[2], "interpretation"),
        &Json::from("opaque_family_capability_or_add_path_layout")
    );
    assert!(array(get(&value, "issues")).contains(&Json::from("mp_reach_capability_unresolved")));
}

#[test]
fn declared_multiprotocol_next_hop_address_classes_keep_capability_bound_dispositions() {
    let global = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let link_local = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let mp_value = |afi: u16, hop: &[u8]| {
        let mut value = afi.to_be_bytes().to_vec();
        value.extend([1, hop.len() as u8]);
        value.extend(hop);
        value.push(0); // Reserved octet.
        if afi == 1 {
            value.extend([24, 203, 0, 113]);
        } else {
            value.extend([32, 0x20, 1, 0x0d, 0xb8]);
        }
        value
    };
    let observe = |afi: u16, hop: &[u8], capability_known: bool| {
        let mp = mp_value(afi, hop);
        let mut attrs = attribute(0x40, 1, &[0]);
        attrs.extend(attribute(0x40, 2, &[2, 1, 0xfd, 0xe8]));
        attrs.extend(attribute(0x80, 14, &mp));
        let mut state = SessionState::default();
        let caps = if capability_known {
            vec![capability(1, &[0, afi as u8, 0, 1])]
        } else {
            vec![]
        };
        decode(&opened(65000, &caps), Some(0), 1, &mut state);
        decode(&opened(65001, &caps), Some(1), 2, &mut state);
        (decode(&update(&attrs, &[]), Some(0), 3, &mut state), mp)
    };
    let mut unspecified = [0; 16];
    let mut multicast = unspecified;
    multicast[0] = 0xff;
    unspecified[15] = 1; // Loopback has link-local scope, not the first global field.
    let mut invalid = vec![
        (1, vec![0; 4]),
        (1, vec![224, 0, 0, 1]),
        (1, vec![255; 4]),
        (2, vec![0; 16]),
        (2, unspecified.to_vec()),
        (2, multicast.to_vec()),
        (2, link_local.to_vec()),
    ];
    invalid.push((2, [global.as_slice(), global.as_slice()].concat()));
    invalid.push((2, [global.as_slice(), multicast.as_slice()].concat()));
    for (afi, hop) in invalid {
        let (value, mp) = observe(afi, &hop, true);
        assert_eq!(
            get(&ranges(&value)[2], "sha256"),
            &Json::from(sha256::hex(&sha256::digest(&mp)))
        );
        assert_eq!(get(&ranges(&value)[2], "decoded"), &Json::Null);
        assert_eq!(
            get(&ranges(&value)[2], "disposition"),
            &Json::from("session_reset")
        );
        assert_eq!(
            get(get(&value, "message_detail"), "update_disposition"),
            &Json::from("session_reset")
        );
        assert!(array(get(&value, "routes")).is_empty());
        let (opaque, _) = observe(afi, &hop, false);
        assert_eq!(
            get(&ranges(&opaque)[2], "interpretation"),
            &Json::from("opaque_family_capability_or_add_path_layout")
        );
    }
    // Unsupported capability 77 changes the next-hop layout hypothesis;
    // retain opacity without interpreting the draft's values or negotiation.
    for hop in [
        global.to_vec(),
        link_local.to_vec(),
        [vec![0; 16], link_local.to_vec()].concat(),
    ] {
        let mp = mp_value(2, &hop);
        let mut attrs = attribute(0x40, 1, &[0]);
        attrs.extend(attribute(0x40, 2, &[2, 1, 0xfd, 0xe8]));
        attrs.extend(attribute(0x80, 14, &mp));
        for advertised_sides in [1, 2] {
            let mp_cap = capability(1, &[0, 2, 0, 1]);
            let extra = capability(77, &[]);
            let mut state = SessionState::default();
            decode(
                &opened(65000, &[mp_cap.clone(), extra.clone()]),
                Some(0),
                1,
                &mut state,
            );
            let receiver_caps = if advertised_sides == 2 {
                vec![mp_cap, extra]
            } else {
                vec![mp_cap]
            };
            decode(&opened(65001, &receiver_caps), Some(1), 2, &mut state);
            let value = decode(&update(&attrs, &[]), Some(0), 3, &mut state);
            assert_eq!(
                get(&ranges(&value)[2], "interpretation"),
                &Json::from("opaque_family_capability_or_add_path_layout")
            );
            assert_ne!(
                get(&ranges(&value)[2], "disposition"),
                &Json::from("session_reset")
            );
            assert!(array(get(&value, "routes")).is_empty());
            assert!(array(get(&value, "issues"))
                .contains(&Json::from("mp_reach_next_hop_layout_unresolved")));
            // Reach the real native consumer: prior Active becomes unresolved
            // at the opaque-layout cut, without inventing a protocol reset.
            let mut pipeline = CapturedSessionPipeline::new(
                sha256::digest(b"phase1-capture"),
                "phase1-capture".into(),
                17,
                Limits::default(),
            )
            .unwrap();
            let sender_open = opened(65000, &[capability(1, &[0, 2, 0, 1]), capability(77, &[])]);
            for (raw, direction, frame) in
                [(&sender_open, 0, 1), (&opened(65001, &receiver_caps), 1, 2)]
            {
                pipeline
                    .apply_message(&evidence(raw, frame), metadata(Some(direction), frame))
                    .unwrap();
            }
            let mut base = attribute(0x40, 1, &[0]);
            base.extend(attribute(0x40, 2, &[2, 1, 0xfd, 0xe8]));
            base.extend(attribute(0x40, 3, &[192, 0, 2, 9]));
            pipeline
                .apply_message(
                    &evidence(&update(&base, &[24, 203, 0, 113]), 3),
                    metadata(Some(0), 3),
                )
                .unwrap();
            assert!(pipeline
                .rib()
                .entries()
                .values()
                .all(|entry| entry.status == RouteStatus::Active));
            let receipt = pipeline
                .apply_message(&evidence(&update(&attrs, &[]), 4), metadata(Some(0), 4))
                .unwrap();
            assert!(!receipt.protocol_reset);
            assert_eq!(pipeline.rib().entries().len(), 1);
            assert!(pipeline
                .rib()
                .entries()
                .values()
                .all(|entry| entry.status == RouteStatus::Unresolved));
        }
    }
    let ula = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let site_local = [0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    for (afi, hop) in [
        (1, vec![192, 0, 2, 1]),
        (2, global.to_vec()),
        (2, ula.to_vec()),
        (2, site_local.to_vec()),
        (2, [global.as_slice(), link_local.as_slice()].concat()),
    ] {
        let (value, _) = observe(afi, &hop, true);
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
fn unsupported_multiprotocol_family_never_enters_declared_next_hop_grammar() {
    let mut mp = vec![0, 25, 70, 16];
    mp.extend([0xff; 16]);
    mp.push(0);
    let attrs = attribute(0x80, 14, &mp);
    let mut state = SessionState::default();
    let caps = [capability(1, &[0, 25, 0, 70])];
    decode(&opened(65000, &caps), Some(0), 1, &mut state);
    decode(&opened(65001, &caps), Some(1), 2, &mut state);
    let value = decode(&update(&attrs, &[]), Some(0), 3, &mut state);
    assert_eq!(
        get(&ranges(&value)[0], "interpretation"),
        &Json::from("opaque_family_capability_or_add_path_layout")
    );
    assert_ne!(
        get(&ranges(&value)[0], "disposition"),
        &Json::from("session_reset")
    );
    assert!(array(get(&value, "routes")).is_empty());
}
