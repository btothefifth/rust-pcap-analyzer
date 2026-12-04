//! Stateless message framing and the receiver's extended-message authority.
use super::*;

#[test]
#[cfg(all(feature = "standard", feature = "binary"))]
fn stateless_framer_preserves_coalesced_add_path_and_extended_message_boundaries() {
    let first = update(&attribute(0x40, 1, &[0]), &[1, 2, 3, 4, 24, 203, 0, 113]);
    let second = message(4, &[]);
    let mut coalesced = first.clone();
    coalesced.extend(&second);
    let framed = Protocol::Bgp.decode(&coalesced).unwrap();
    assert_eq!(framed.consumed, first.len());
    assert_eq!(
        Protocol::Bgp
            .decode(&coalesced[framed.consumed..])
            .unwrap()
            .consumed,
        second.len()
    );

    let large = update(&attribute(0xd0, 200, &vec![0; 4070]), &[]);
    assert_eq!(large.len(), 4097);
    assert_eq!(Protocol::Bgp.decode(&large).unwrap().consumed, large.len());
    let mut state = SessionState::default();
    let before = state.clone();
    assert!(pcap_evidence_bgp::session::decode::decode_pcap(
        &evidence(&large, 1),
        metadata(Some(0), 1),
        &mut state,
        &Limits::default()
    )
    .is_err());
    assert_eq!(state, before);
    decode(
        &opened(65000, &[capability(6, &[])]),
        Some(0),
        2,
        &mut state,
    );
    decode(
        &opened(65001, &[capability(6, &[])]),
        Some(1),
        3,
        &mut state,
    );
    let result = decode(&large, Some(0), 4, &mut state);
    assert_eq!(get(&result, "negotiation_established"), &Json::Bool(false));
    assert_eq!(
        get(
            get(get(&result, "producer_context"), "capability_layout"),
            "extended_messages"
        ),
        &Json::Bool(true)
    );
}

#[test]
fn extended_message_authority_is_the_receivers_advertisement() {
    let large = update(&attribute(0xd0, 200, &vec![0; 4070]), &[]);

    let mut receiver_advertised = SessionState::default();
    decode(&opened(65000, &[]), Some(0), 1, &mut receiver_advertised);
    decode(
        &opened(65001, &[capability(6, &[])]),
        Some(1),
        2,
        &mut receiver_advertised,
    );
    let accepted = decode(&large, Some(0), 3, &mut receiver_advertised);
    assert_eq!(get(&accepted, "message_type"), &Json::from(2u8));

    let mut sender_only = SessionState::default();
    decode(
        &opened(65000, &[capability(6, &[])]),
        Some(0),
        1,
        &mut sender_only,
    );
    decode(&opened(65001, &[]), Some(1), 2, &mut sender_only);
    let before = sender_only.clone();
    assert!(pcap_evidence_bgp::session::decode::decode_pcap(
        &evidence(&large, 3),
        metadata(Some(0), 3),
        &mut sender_only,
        &Limits::default(),
    )
    .is_err());
    assert_eq!(sender_only, before);
}

#[test]
#[cfg(all(feature = "standard", feature = "binary"))]
fn stateless_framer_admits_complete_body_errors_without_consuming_successor() {
    // RFC 7606 section 4: ORIGIN claims one byte beyond the three-byte block.
    let malformed_update = update(&[0x40, 1, 1], &[24, 203, 0, 113]);
    let withdrawal = message(2, &[0, 4, 24, 203, 0, 113, 0, 0]);
    let mut invalid_open = opened(64512, &[]);
    invalid_open[19] = 3;
    let cases = [
        malformed_update.clone(),
        update(&[0x40], &[24, 203, 0, 113]),
        update(&[0x40, 1], &[24, 203, 0, 113]),
        update(&[0x50, 1, 0], &[24, 203, 0, 113]),
        invalid_open,
        message(1, &[]),
        message(3, &[6]),
        message(4, &[0]),
        message(5, &[0, 1, 0]),
        message(5, &[0, 1, 0, 1, 0]),
    ];
    for first in cases {
        let mut coalesced = first.clone();
        coalesced.extend(&withdrawal);
        let framed = Protocol::Bgp.decode(&coalesced).unwrap();
        assert_eq!(framed.consumed, first.len());
        assert!(framed.fields.iter().all(|field| field.end <= first.len()));
        let second = Protocol::Bgp.decode(&coalesced[framed.consumed..]).unwrap();
        assert_eq!(second.consumed, withdrawal.len());
        for cut in 0..first.len() {
            assert!(Protocol::Bgp.decode(&first[..cut]).is_err(), "cut={cut}");
        }
    }
    let value = decode(&malformed_update, Some(0), 3, &mut two_octet_context());
    assert_eq!(
        get(get(&value, "message_detail"), "update_disposition"),
        &Json::from("treat_as_withdraw")
    );
    assert_eq!(
        get(&array(get(&value, "routes"))[0], "action"),
        &Json::from("withdraw")
    );
    for (at, value) in [(0, 0), (16, 0), (18, 0)] {
        let mut invalid_header = withdrawal.clone();
        invalid_header[at] = value;
        if at == 16 {
            invalid_header[17] = 18;
        }
        assert!(Protocol::Bgp.decode(&invalid_header).is_err());
    }
}
