//! AS4_PATH and AS4_AGGREGATOR reconstruction against the two-octet path.
use super::*;
use pcap_evidence_core::json::LegacyNumber;

#[test]
fn old_new_as4_suffix_and_aggregator_are_reconstructed_from_raw_occurrences() {
    let as4 = [2, 2, 0, 1, 0x11, 0x70, 0, 0, 0xfc, 0];
    let value = decode(
        &as4_transition_update(&as4, 23456),
        Some(1),
        3,
        &mut old_new_state(),
    );
    let reconstruction = get(get(&value, "message_detail"), "as4_reconstruction");
    assert_eq!(
        get(reconstruction, "status"),
        &Json::from("old_new_reconstructed")
    );
    let path = array(get(reconstruction, "effective_as_path"));
    assert_eq!(array(get(&path[0], "values")), &[Json::from(65000u32)]);
    assert_eq!(
        array(get(&path[1], "values")),
        &[Json::from(70000u32), Json::from(64512u32)]
    );
    assert_eq!(
        get(reconstruction, "effective_aggregator"),
        &Json::from("70000:192.0.2.7")
    );
    assert_eq!(ranges(&value).len(), 6);
    assert_eq!(
        get(reconstruction, "base_as_path_start"),
        &LegacyNumber::number(27usize)
    );
    assert_eq!(get(&value, "negotiation_established"), &Json::Bool(false));
    let state_observation = Observation::from_normalized(&value, None, &Limits::default()).unwrap();
    assert_eq!(state_observation.routes().len(), 1);
    let state_route = &state_observation.routes()[0];
    assert_eq!(
        get(state_route.semantic_identity(), "completeness"),
        &Json::from("complete")
    );
    assert!(!state_route.ambiguous_attributes());
}

#[test]
fn longer_as4_path_and_new_new_context_do_not_replace_the_base_path() {
    let longer = [
        2, 4, 0, 1, 0x11, 0x70, 0, 1, 0x38, 0x80, 0, 1, 0x5f, 0x90, 0, 1, 0x86, 0xa0,
    ];
    let value = decode(
        &as4_transition_update(&longer, 23456),
        Some(1),
        3,
        &mut old_new_state(),
    );
    assert_eq!(
        get(
            get(get(&value, "message_detail"), "as4_reconstruction"),
            "status"
        ),
        &Json::from("longer_as4_path_ignored")
    );
    assert_eq!(
        get(&ranges(&value)[3], "disposition"),
        &Json::from("attribute_discard")
    );
    let mut both_new = SessionState::default();
    decode(
        &opened(23456, &[capability(65, &70000u32.to_be_bytes())]),
        Some(0),
        1,
        &mut both_new,
    );
    decode(
        &opened(23456, &[capability(65, &70000u32.to_be_bytes())]),
        Some(1),
        2,
        &mut both_new,
    );
    let mut attrs = attribute(0x40, 1, &[0]);
    attrs.extend(attribute(0x40, 2, &[2, 1, 0, 1, 0x11, 0x70]));
    attrs.extend(attribute(0x40, 3, &[192, 0, 2, 9]));
    attrs.extend(attribute(0xc0, 17, &[2, 1, 0, 1, 0x38, 0x80]));
    let value = decode(
        &update(&attrs, &[24, 203, 0, 113]),
        Some(0),
        3,
        &mut both_new,
    );
    assert_eq!(
        get(
            get(get(&value, "message_detail"), "as4_reconstruction"),
            "status"
        ),
        &Json::from("new_new_discard_as4_attributes")
    );
    assert_eq!(
        get(&ranges(&value)[3], "disposition"),
        &Json::from("attribute_discard")
    );
}

#[test]
fn non_as_trans_aggregator_discard_and_as4_confed_segment_discard_are_distinct() {
    let ordinary = [2, 2, 0, 1, 0x11, 0x70, 0, 0, 0xfc, 0];
    let value = decode(
        &as4_transition_update(&ordinary, 65000),
        Some(1),
        3,
        &mut old_new_state(),
    );
    let reconstructed = get(get(&value, "message_detail"), "as4_reconstruction");
    assert_eq!(
        get(reconstructed, "status"),
        &Json::from("non_as_trans_aggregator_discard_as4")
    );
    assert_eq!(
        get(&ranges(&value)[3], "disposition"),
        &Json::from("attribute_discard")
    );
    assert_eq!(
        get(&ranges(&value)[5], "disposition"),
        &Json::from("attribute_discard")
    );
    assert_eq!(
        get(reconstructed, "effective_aggregator"),
        &Json::from("65000:192.0.2.7")
    );
    let confed_as4 = [3, 1, 0, 1, 0x11, 0x70, 2, 1, 0, 1, 0x38, 0x80];
    let value = decode(
        &as4_transition_update(&confed_as4, 23456),
        Some(1),
        3,
        &mut old_new_state(),
    );
    let reconstructed = get(get(&value, "message_detail"), "as4_reconstruction");
    assert_eq!(
        get(reconstructed, "status"),
        &Json::from("old_new_reconstructed_confederation_discarded")
    );
    let as4_occurrence = get(&ranges(&value)[3], "decoded");
    assert_eq!(array(get(as4_occurrence, "raw_segments")).len(), 2);
    assert_eq!(array(get(as4_occurrence, "usable_segments")).len(), 1);
    assert_eq!(
        get(&array(get(as4_occurrence, "raw_segments"))[0], "kind"),
        &Json::from(3u8)
    );
    let path = array(get(reconstructed, "effective_as_path"));
    assert_eq!(
        array(get(&path[0], "values")),
        &[Json::from(65000u32), Json::from(23456u32)]
    );
    assert_eq!(array(get(&path[1], "values")), &[Json::from(80000u32)]);
}

#[test]
fn confederation_prefix_survives_equal_length_as4_suffix_replacement() {
    let mut attrs = attribute(0x40, 1, &[0]);
    attrs.extend(attribute(
        0x40,
        2,
        &[
            3, 1, 0xfd, 0xe9, // AS_CONFED_SEQUENCE 65001
            2, 1, 0x5b, 0xa0, // AS_SEQUENCE AS_TRANS
        ],
    ));
    attrs.extend(attribute(0x40, 3, &[192, 0, 2, 9]));
    attrs.extend(attribute(0xc0, 17, &[2, 1, 0, 1, 0x11, 0x70]));
    let value = decode(
        &update(&attrs, &[24, 203, 0, 113]),
        Some(1),
        3,
        &mut old_new_state(),
    );
    let reconstruction = get(get(&value, "message_detail"), "as4_reconstruction");
    assert_eq!(
        get(reconstruction, "status"),
        &Json::from("old_new_reconstructed")
    );
    let path = array(get(reconstruction, "effective_as_path"));
    assert_eq!(get(&path[0], "kind"), &Json::from(3u8));
    assert_eq!(array(get(&path[0], "values")), &[Json::from(65001u32)]);
    assert_eq!(array(get(&path[1], "values")), &[Json::from(70000u32)]);
}
