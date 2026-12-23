use pcap_evidence_core::provenance::{EvidenceBytes, PacketId};
use pcap_evidence_core::tcp::{OverlapPolicy, StreamAssembler};
use pcap_evidence_protocols::dnp3::objects as dnp3;
use pcap_evidence_protocols::modbus::fields as modbus;
use pcap_evidence_protocols::modbus::Role;
use pcap_evidence_protocols::report::{self as semantics, Limits, Status, Value};
use pcap_evidence_testkit::json;

fn ev(data: &[u8]) -> EvidenceBytes {
    EvidenceBytes::from_packet(
        data,
        PacketId {
            capture: [7; 32],
            frame: 1,
            record_offset: 24,
        },
        54,
    )
}
fn adu(pdu: &[u8]) -> EvidenceBytes {
    let length = u16::try_from(pdu.len() + 1).unwrap().to_be_bytes();
    let mut data = vec![0, 42, 0, 0, length[0], length[1], 1];
    data.extend_from_slice(pdu);
    ev(&data)
}
fn dn(data: &EvidenceBytes) -> semantics::Report<'_> {
    dnp3::decode(data, dnp3::Context::ResponseValues, Limits::default()).unwrap()
}
fn values<'a>(r: &'a semantics::Report<'_>, name: &str) -> Vec<&'a Value> {
    r.records()
        .iter()
        .flat_map(|r| r.fields())
        .filter(|f| f.name() == name)
        .map(|f| f.value())
        .collect()
}
fn root_message(raw: &EvidenceBytes, role: Role) -> pcap_evidence_protocols::modbus::ModbusMessage {
    let mut s = StreamAssembler::new(Some(0), pcap_evidence_core::Limits::default()).unwrap();
    s.push(1, raw.clone()).unwrap();
    pcap_evidence_protocols::modbus::decode(
        &s.finish(OverlapPolicy::RejectConflict).unwrap(),
        role,
        &pcap_evidence_core::Limits::default(),
    )
    .unwrap()
    .messages
    .remove(0)
}

#[test]
fn dnp_read_classes_have_no_invented_values() {
    let b = ev(&[60, 2, 6, 60, 3, 6, 60, 4, 6]);
    let r = dnp3::decode(&b, dnp3::Context::ReadHeaders, Limits::default()).unwrap();
    assert_eq!(r.status(), Status::DecodedSubset);
    assert_eq!(r.consumed(), 9);
    assert_eq!(r.records().len(), 3);
    assert!(values(&r, "value").is_empty());
}
#[test]
fn dnp_packed_range_does_not_emit_padding_points() {
    let b = ev(&[1, 1, 0, 0, 9, 0x4d, 3]);
    let r = dn(&b);
    assert_eq!(values(&r, "value").len(), 10);
    assert_eq!(values(&r, "value")[0], &Value::Boolean(true));
    assert_eq!(values(&r, "value")[1], &Value::Boolean(false));
    assert_eq!(values(&r, "point_index")[9], &Value::Unsigned(9));
    assert_eq!(r.status(), Status::DecodedSubset);
}
#[test]
fn dnp_flags_retained_and_bit_seven_decoded() {
    let b = ev(&[1, 2, 0, 4, 4, 0x81]);
    let r = dn(&b);
    assert_eq!(values(&r, "flags"), vec![&Value::Unsigned(129)]);
    assert_eq!(values(&r, "value"), vec![&Value::Boolean(true)]);
}
#[test]
fn dnp_count_without_index_does_not_invent_one() {
    let b = ev(&[20, 6, 7, 1, 0x34, 0x12]);
    let r = dn(&b);
    assert!(values(&r, "point_index").is_empty());
    assert_eq!(values(&r, "value"), vec![&Value::Unsigned(0x1234)]);
}
#[test]
fn dnp_duplicate_prefixed_indices_remain_ordered() {
    let b = ev(&[20, 2, 0x17, 2, 5, 1, 10, 0, 5, 1, 20, 0]);
    let r = dn(&b);
    assert_eq!(
        values(&r, "point_index"),
        vec![&Value::Unsigned(5), &Value::Unsigned(5)]
    );
    assert_eq!(
        values(&r, "value"),
        vec![&Value::Unsigned(10), &Value::Unsigned(20)]
    );
}
#[test]
fn dnp_sixteen_bit_qualifiers_are_little_endian() {
    let b = ev(&[20, 6, 0x28, 1, 0, 0x34, 0x12, 0xcd, 0xab]);
    let r = dn(&b);
    assert_eq!(values(&r, "point_index"), vec![&Value::Unsigned(0x1234)]);
    assert_eq!(values(&r, "value"), vec![&Value::Unsigned(0xabcd)]);
}
#[test]
fn dnp_signed_analogs_are_exact() {
    let b = ev(&[30, 1, 0, 1, 2, 1, 0xfe, 0xff, 0xff, 0xff, 1, 0, 0, 0, 0x80]);
    let r = dn(&b);
    assert_eq!(
        values(&r, "value"),
        vec![&Value::Signed(-2), &Value::Signed(-2147483648)]
    );
}
#[test]
fn dnp_float_nan_payload_and_negative_zero_are_bits() {
    let b = ev(&[30, 5, 0, 0, 1, 1, 1, 0, 0xc0, 0x7f, 1, 0, 0, 0, 0x80]);
    let r = dn(&b);
    assert_eq!(
        values(&r, "value"),
        vec![
            &Value::Float32Bits(0x7fc00001),
            &Value::Float32Bits(0x80000000)
        ]
    );
    assert!(r.json().unwrap().encode().contains("7fc00001"));
}
#[test]
fn dnp_relative_time_is_not_promoted_to_absolute() {
    let b = ev(&[2, 3, 0x17, 1, 4, 0x81, 0x34, 0x12]);
    let r = dn(&b);
    assert_eq!(
        values(&r, "time"),
        vec![&Value::RelativeMilliseconds16(0x1234)]
    );
    assert!(r.json().unwrap().encode().contains("unresolved"));
}
#[test]
fn dnp_absolute_time_preserves_48_bit_quantity() {
    let b = ev(&[50, 1, 7, 1, 1, 2, 3, 4, 5, 6]);
    let r = dn(&b);
    assert_eq!(
        values(&r, "time"),
        vec![&Value::Milliseconds48(0x060504030201)]
    );
}
#[test]
fn dnp_time_and_interval_keeps_wire_units_and_complete_values_only() {
    let raw = [50, 4, 0x17, 1, 9, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0xfe, 0xff];
    let b = ev(&raw);
    let report = dn(&b);
    assert_eq!(report.status(), Status::DecodedSubset);
    let fields = report.records()[1].fields();
    for (name, expected, range) in [
        ("time", Value::Milliseconds48(0x060504030201), 5..11),
        ("interval", Value::Unsigned(0xfe090807), 11..15),
        ("interval_units", Value::Unsigned(0xff), 15..16),
    ] {
        let f = fields.iter().find(|f| f.name() == name).unwrap();
        assert_eq!(f.value(), &expected);
        assert_eq!(f.range(), range);
    }
    for end in 4..raw.len() {
        let prefix = ev(&raw[..end]);
        let partial = dn(&prefix);
        assert_eq!(partial.status(), Status::Incomplete, "cut at {end}");
        assert!(values(&partial, "time").is_empty());
    }
    let limited = Limits {
        max_records: 1,
        ..Limits::default()
    };
    let partial = dnp3::decode(&b, dnp3::Context::ResponseValues, limited).unwrap();
    assert_eq!(partial.status(), Status::Limited);
    assert!(values(&partial, "time").is_empty());
    let read = ev(&[50, 4, 6]);
    let read = dnp3::decode(&read, dnp3::Context::ReadHeaders, Limits::default()).unwrap();
    assert_eq!(read.status(), Status::DecodedSubset);
    assert!(values(&read, "time").is_empty());
    let mut write = vec![50, 4, 7, 1];
    write.extend_from_slice(&raw[5..]);
    let write = ev(&write);
    let denied = dnp3::decode(&write, dnp3::Context::TimeWriteValues, Limits::default()).unwrap();
    assert_eq!(denied.status(), Status::Unsupported);
    assert_eq!(dn(&ev(&[50, 5, 7, 1])).status(), Status::Unsupported);
}
#[test]
fn dnp_interval_without_unit_ends_before_the_next_deadband() {
    let raw = [
        50, 2, 7, 1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0xfe, 34, 1, 7, 1, 0xfa, 0xff,
    ];
    let b = ev(&raw);
    let r = dn(&b);
    assert_eq!(r.status(), Status::DecodedSubset);
    assert_eq!(
        values(&r, "time"),
        vec![&Value::Milliseconds48(0x060504030201)]
    );
    assert_eq!(values(&r, "interval"), vec![&Value::Unsigned(0xfe090807)]);
    assert!(values(&r, "interval_units").is_empty());
    assert_eq!(values(&r, "value"), vec![&Value::Unsigned(65530)]);
    for (name, range) in [("time", 4..10), ("interval", 10..14), ("value", 18..20)] {
        let field = r
            .records()
            .iter()
            .flat_map(|r| r.fields())
            .find(|f| f.name() == name)
            .unwrap();
        assert_eq!(field.range(), range);
    }
    for end in 4..14 {
        let prefix = ev(&raw[..end]);
        let partial = dn(&prefix);
        assert_eq!(partial.status(), Status::Incomplete, "cut at {end}");
        assert!(values(&partial, "time").is_empty());
        assert!(values(&partial, "interval").is_empty());
    }
    let read = ev(&[50, 2, 6]);
    let read = dnp3::decode(&read, dnp3::Context::ReadHeaders, Limits::default()).unwrap();
    assert_eq!(read.status(), Status::DecodedSubset);
    let write = dnp3::decode(&b, dnp3::Context::TimeWriteValues, Limits::default()).unwrap();
    assert_eq!(write.status(), Status::Unsupported);
}
#[test]
fn dnp_unknown_width_stops_without_magic_resync() {
    let b = ev(&[20, 6, 7, 1, 10, 0, 99, 99, 7, 1, 1, 2, 0, 0, 0, 0x81]);
    let r = dn(&b);
    assert_eq!(r.status(), Status::Unsupported);
    assert_eq!(r.consumed(), 6);
    assert_eq!(values(&r, "value").len(), 1);
}
#[test]
fn dnp_unknown_qualifier_does_not_publish_a_header() {
    let b = ev(&[1, 2, 0x5b, 0, 0]);
    let r = dn(&b);
    assert_eq!(r.status(), Status::Unsupported);
    assert!(r.records().is_empty());
}
#[test]
fn dnp_inverted_range_rejected() {
    let b = ev(&[1, 2, 0, 8, 7]);
    let r = dn(&b);
    assert_eq!(r.status(), Status::Rejected);
}
#[test]
fn dnp_truncated_object_retains_prior_complete_value() {
    let b = ev(&[20, 2, 7, 2, 1, 10, 0, 1]);
    let r = dn(&b);
    assert_eq!(r.status(), Status::Incomplete);
    assert_eq!(r.consumed(), 7);
    assert_eq!(values(&r, "value").len(), 1);
}
#[test]
fn dnp_all_object_response_is_not_inferred() {
    let b = ev(&[1, 2, 6, 0x81]);
    assert_eq!(dn(&b).status(), Status::Unsupported);
}
#[test]
fn dnp_indexed_reads_and_control_functions_are_explicit() {
    let read = ev(&[2, 1, 0x17, 2, 3, 4]);
    let r = dnp3::decode(&read, dnp3::Context::ReadHeaders, Limits::default()).unwrap();
    assert_eq!(r.status(), Status::DecodedSubset);
    assert_eq!(
        values(&r, "point_index"),
        vec![&Value::Unsigned(3), &Value::Unsigned(4)]
    );

    let crob = ev(&[12, 1, 7, 1, 1, 2, 10, 0, 0, 0, 20, 0, 0, 0, 0]);
    for f in [3, 4, 5, 6] {
        let r = dnp3::decode(&crob, dnp3::Context::from_function(f), Limits::default()).unwrap();
        assert_eq!(r.status(), Status::DecodedSubset, "function {f}");
        assert_eq!(values(&r, "control_code"), vec![&Value::Unsigned(1)]);
        assert_eq!(values(&r, "on_time_ms"), vec![&Value::Unsigned(10)]);
        assert_eq!(values(&r, "off_time_ms"), vec![&Value::Unsigned(20)]);
    }

    let unsupported = ev(&[1, 2, 0, 0, 0, 0x81]);
    for f in [0x20, 0x83] {
        let r = dnp3::decode(
            &unsupported,
            dnp3::Context::from_function(f),
            Limits::default(),
        )
        .unwrap();
        assert_eq!(r.status(), Status::Unsupported);
        assert!(r.records().is_empty());
    }
}
#[test]
fn dnp_packed_nonrange_is_explicitly_unsupported() {
    let b = ev(&[1, 1, 7, 8, 255]);
    assert_eq!(dn(&b).status(), Status::Unsupported);
}
#[test]
fn dnp_record_limit_is_observable() {
    let b = ev(&[1, 1, 0, 0, 9, 0, 0]);
    let l = Limits {
        max_records: 3,
        ..Limits::default()
    };
    let r = dnp3::decode(&b, dnp3::Context::ResponseValues, l).unwrap();
    assert_eq!(r.status(), Status::Limited);
    assert!(r.records().len() <= 3);
}
#[test]
fn dnp_no_cross_fragment_object_stitching() {
    let a = ev(&[20, 2, 7, 1, 1]);
    let b = ev(&[10, 0]);
    assert_eq!(dn(&a).status(), Status::Incomplete);
    assert_eq!(dn(&b).status(), Status::Incomplete);
}
#[test]
fn semantic_witness_spans_cross_packet_boundary_exactly() {
    let mut b = ev(&[20, 6, 7, 1, 0x34]);
    let c = EvidenceBytes::from_packet(
        &[0x12],
        PacketId {
            capture: [7; 32],
            frame: 2,
            record_offset: 300,
        },
        60,
    );
    b.append(&c, 100).unwrap();
    let r = dn(&b);
    let j = json::document(r.json().unwrap().encode());
    assert!(j.any_member("frame", "2"));
    assert!(j.any_member("packet_start", "60"));
    assert!(j.any_member("value", "4660"));
}
#[test]
fn invalid_provenance_is_not_laundered() {
    let b = EvidenceBytes::from_packet(
        &[1, 2],
        PacketId {
            capture: [0; 32],
            frame: 1,
            record_offset: 0,
        },
        usize::MAX,
    );
    assert!(dnp3::decode(&b, dnp3::Context::ReadHeaders, Limits::default()).is_err());
}
#[test]
fn semantic_input_and_json_limits_fail_explicitly() {
    let b = ev(&[20, 6, 7, 1, 0, 0]);
    assert!(dnp3::decode(
        &b,
        dnp3::Context::ResponseValues,
        Limits {
            max_input_bytes: 1,
            ..Limits::default()
        }
    )
    .is_err());
    let r = dnp3::decode(
        &b,
        dnp3::Context::ResponseValues,
        Limits {
            max_json_bytes: 1,
            ..Limits::default()
        },
    )
    .unwrap();
    assert!(r.json().is_err());
}
#[test]
fn modbus_spec_fc15_values_and_zero_based_addresses() {
    // V1.1b3 section 6.11 worked request; independently framed MBAP.
    let b = adu(&[15, 0, 0x13, 0, 10, 2, 0xcd, 1]);
    let r = modbus::decode(&b, Role::Request, Limits::default()).unwrap();
    assert_eq!(r.status(), Status::DecodedSubset);
    assert_eq!(values(&r, "value").len(), 10);
    assert_eq!(values(&r, "address_zero_based")[0], &Value::Unsigned(19));
    assert_eq!(values(&r, "address_zero_based")[9], &Value::Unsigned(28));
}
#[test]
fn modbus_fc16_register_values_are_network_order() {
    let b = adu(&[16, 0, 1, 0, 2, 4, 0, 10, 1, 2]);
    let r = modbus::decode(&b, Role::Request, Limits::default()).unwrap();
    assert_eq!(
        values(&r, "register_u16"),
        vec![&Value::Unsigned(10), &Value::Unsigned(258)]
    );
}
#[test]
fn modbus_response_values_do_not_invent_register_addresses() {
    let b = adu(&[3, 4, 0, 10, 1, 2]);
    let r = modbus::decode(&b, Role::Response, Limits::default()).unwrap();
    assert_eq!(values(&r, "register_u16").len(), 2);
    assert!(values(&r, "address_zero_based").is_empty());
}
#[test]
fn modbus_bit_response_preserves_octets_without_fake_padding_coils() {
    let b = adu(&[1, 2, 0xff, 0xff]);
    let r = modbus::decode(&b, Role::Response, Limits::default()).unwrap();
    assert_eq!(r.status(), Status::DecodedSubset);
    assert_eq!(values(&r, "packed_lsb_first").len(), 2);
    assert!(values(&r, "value").is_empty());
    assert!(!r.issues().is_empty());
}
#[test]
fn modbus_unknown_role_retains_both_valid_echo_interpretations() {
    let b = adu(&[6, 0, 1, 0, 2]);
    let j = modbus::alternatives_json(&b, Role::Unknown, Limits::default()).encode();
    assert!(j.contains("unresolved_role"));
    let j = json::document(j);
    assert!(j.any_member("context", "request"));
    assert!(j.any_member("context", "response"));
}
#[test]
fn modbus_address_range_edges_are_checked() {
    for (q, status) in [
        (1, Status::DecodedSubset),
        (2, Status::Rejected),
        (0, Status::Rejected),
    ] {
        let b = adu(&[3, 0xff, 0xff, 0, q]);
        assert_eq!(
            modbus::decode(&b, Role::Request, Limits::default())
                .unwrap()
                .status(),
            status
        );
    }
}
#[test]
fn modbus_exception_is_not_successful_execution() {
    let b = adu(&[0x83, 2]);
    let r = modbus::decode(&b, Role::Response, Limits::default()).unwrap();
    assert_eq!(r.status(), Status::DecodedSubset);
    assert_eq!(values(&r, "exception_code"), vec![&Value::Unsigned(2)]);
    assert!(
        json::document(r.json().unwrap().encode()).any_member("device_effect_established", &false)
    );
}
/// Diagnostics (8), Unity (0x5a) and a scan of function 0 have no request
/// grammar here, but any function can be refused with the same two bytes.
#[test]
fn modbus_exception_code_is_read_for_every_function() {
    for function in [0, 8, 0x5a] {
        let b = adu(&[function | 0x80, 11]);
        let r = modbus::decode(&b, Role::Response, Limits::default()).unwrap();
        assert_eq!(values(&r, "exception_code"), vec![&Value::Unsigned(11)]);
        for (role, pdu) in [
            (Role::Request, vec![function | 0x80, 11]),
            (Role::Response, vec![function | 0x80, 11, 0]),
            (Role::Response, vec![function, 11]),
        ] {
            let b = adu(&pdu);
            let r = modbus::decode(&b, role, Limits::default()).unwrap();
            assert!(values(&r, "exception_code").is_empty(), "{role:?} {pdu:?}");
        }
    }
}
#[test]
fn modbus_requires_exact_one_mbap_message() {
    let b = ev(&[0, 1, 0, 0, 0, 2, 1, 3, 0]);
    assert_eq!(
        modbus::decode(&b, Role::Request, Limits::default())
            .unwrap()
            .status(),
        Status::Rejected
    );
}
#[test]
fn modbus_read_response_padding_checked_only_with_request_quantity() {
    let request = root_message(&adu(&[1, 0, 0, 0, 9]), Role::Request);
    let good = root_message(&adu(&[1, 2, 0xff, 1]), Role::Response);
    let bad = root_message(&adu(&[1, 2, 0xff, 0x81]), Role::Response);
    assert!(pcap_evidence_protocols::modbus::response_matches(
        &request, &good
    ));
    assert!(!pcap_evidence_protocols::modbus::response_matches(
        &request, &bad
    ));
    assert_eq!(
        modbus::check_pair(&request, &bad, Limits::default()).unwrap(),
        modbus::PairStatus::Inconsistent
    );
}
#[test]
fn modbus_write_padding_recommendation_is_warning_not_framing_failure() {
    let b = adu(&[15, 0, 0, 0, 9, 2, 0xff, 0x81]);
    let r = modbus::decode(&b, Role::Request, Limits::default()).unwrap();
    assert_eq!(r.status(), Status::DecodedSubset);
    assert!(r
        .issues()
        .iter()
        .any(|i| i.code == "write_unused_bits_nonzero_recommendation"));
}
#[test]
fn streaming_padding_tokens_match_root_policy() {
    assert!(modbus::compatibility_matches(
        "modbus-bits-v1:quantity:9",
        "modbus-bits-v1:response:2:1"
    ));
    assert!(!modbus::compatibility_matches(
        "modbus-bits-v1:quantity:9",
        "modbus-bits-v1:response:2:129"
    ));
    assert!(modbus::compatibility_matches("count:4", "count:4"));
    assert!(modbus::compatibility_matches("read:3:10:1", "read:3:10:1"));
    assert!(modbus::compatibility_matches(
        "modbus-bits-v1:quantity:9",
        ""
    ));
    assert!(!modbus::compatibility_matches(
        "modbus-bits-v1:quantity:0",
        "modbus-bits-v1:response:0:0"
    ));
}
#[test]
fn systematic_padding_property_all_quantities() {
    for q in 1u16..=2000 {
        let mut data = vec![0; usize::from(q).div_ceil(8)];
        assert!(modbus::padding_is_zero(q, &data));
        if q % 8 != 0 {
            *data.last_mut().unwrap() = 1 << (q % 8);
            assert!(!modbus::padding_is_zero(q, &data));
        }
    }
}
#[test]
fn deterministic_prefix_and_mutation_properties() {
    let seeds: &[&[u8]] = &[
        &[1, 1, 0, 0, 9, 0x4d, 3],
        &[30, 1, 0, 0, 0, 1, 0xfe, 0xff, 0xff, 0xff],
        &[20, 2, 0x17, 1, 5, 1, 10, 0],
    ];
    for &seed in seeds {
        for len in 0..=seed.len() {
            let b = ev(&seed[..len]);
            let a = dn(&b);
            let c = dn(&b);
            assert!(a.consumed() <= b.len());
            assert_eq!(a.json().unwrap(), c.json().unwrap());
            for rec in a.records() {
                for f in rec.fields() {
                    assert!(f.range().end <= b.len());
                }
            }
        }
        for index in 0..seed.len() {
            for bit in 0..8 {
                let mut bytes = seed.to_vec();
                bytes[index] ^= 1 << bit;
                let b = ev(&bytes);
                let a = dn(&b);
                assert!(a.consumed() <= b.len());
                assert!(a.json().is_ok());
            }
        }
    }
}

#[test]
fn dnp_each_additional_fixed_width_variant_has_a_value_case() {
    let cases: &[(u8, u8, &[u8], &str, Value)] = &[
        (10, 2, &[0x81], "value", Value::Boolean(true)),
        (2, 1, &[0x81], "value", Value::Boolean(true)),
        (
            2,
            2,
            &[0x81, 1, 2, 3, 4, 5, 6],
            "time",
            Value::Milliseconds48(0x060504030201),
        ),
        (
            20,
            1,
            &[1, 0x78, 0x56, 0x34, 0x12],
            "value",
            Value::Unsigned(0x12345678),
        ),
        (
            20,
            5,
            &[0x78, 0x56, 0x34, 0x12],
            "value",
            Value::Unsigned(0x12345678),
        ),
        (30, 2, &[1, 0xfe, 0xff], "value", Value::Signed(-2)),
        (30, 3, &[0xfe, 0xff, 0xff, 0xff], "value", Value::Signed(-2)),
        (30, 4, &[0xfe, 0xff], "value", Value::Signed(-2)),
        (
            30,
            6,
            &[1, 0, 0, 0, 0, 0, 0, 0, 0x80],
            "value",
            Value::Float64Bits(0x8000000000000000),
        ),
        (
            51,
            1,
            &[1, 2, 3, 4, 5, 6],
            "time",
            Value::Milliseconds48(0x060504030201),
        ),
        (
            51,
            2,
            &[1, 2, 3, 4, 5, 6],
            "time",
            Value::Milliseconds48(0x060504030201),
        ),
    ];
    for (g, v, payload, name, value) in cases {
        let mut data = vec![*g, *v, 7, 1];
        data.extend_from_slice(payload);
        let b = ev(&data);
        let r = dn(&b);
        assert_eq!(r.status(), Status::DecodedSubset, "group {g} var {v}");
        assert_eq!(values(&r, name), vec![value]);
        data.pop();
        let b = ev(&data);
        assert_eq!(dn(&b).status(), Status::Incomplete);
    }
}
#[test]
fn dnp_range16_count16_and_output_packed_cases() {
    let b = ev(&[20, 6, 1, 0xff, 0, 0, 1, 1, 0, 2, 0]);
    let r = dn(&b);
    assert_eq!(
        values(&r, "point_index"),
        vec![&Value::Unsigned(255), &Value::Unsigned(256)]
    );
    let b = ev(&[20, 6, 8, 1, 0, 1, 0]);
    assert_eq!(dn(&b).status(), Status::DecodedSubset);
    let b = ev(&[10, 1, 0, 0, 1, 2]);
    let r = dn(&b);
    assert_eq!(
        values(&r, "value"),
        vec![&Value::Boolean(false), &Value::Boolean(true)]
    );
}

#[test]
fn dnp_two_and_four_byte_index_prefixes_are_little_endian() {
    let two = ev(&[20, 6, 0x27, 1, 0x34, 0x12, 0xcd, 0xab]);
    let r = dn(&two);
    assert_eq!(values(&r, "point_index"), vec![&Value::Unsigned(0x1234)]);
    assert_eq!(values(&r, "value"), vec![&Value::Unsigned(0xabcd)]);

    let four = ev(&[20, 6, 0x38, 1, 0, 0x78, 0x56, 0x34, 0x12, 0xcd, 0xab]);
    let r = dn(&four);
    assert_eq!(
        values(&r, "point_index"),
        vec![&Value::Unsigned(0x12345678)]
    );
    assert_eq!(values(&r, "value"), vec![&Value::Unsigned(0xabcd)]);
}

#[test]
fn dnp_four_byte_ranges_preserve_wide_point_indices() {
    let b = ev(&[20, 6, 2, 1, 0, 0, 0, 1, 0, 0, 0, 0x34, 0x12]);
    let r = dn(&b);
    assert_eq!(values(&r, "point_index"), vec![&Value::Unsigned(1)]);
    assert_eq!(values(&r, "value"), vec![&Value::Unsigned(0x1234)]);
}

#[test]
fn dnp_deadband_unsigned_and_variable_octets_keep_wire_identity() {
    let deadband = ev(&[34, 3, 0, 0, 0, 0, 0, 0x80, 0x3f]);
    let r = dn(&deadband);
    assert_eq!(values(&r, "value"), vec![&Value::Float32Bits(0x3f800000)]);

    let octets = ev(&[110, 3, 0x17, 1, 5, 1, 2, 3]);
    let r = dn(&octets);
    assert_eq!(
        values(&r, "value"),
        vec![&Value::OctetsSha256 {
            length: 3,
            digest: pcap_evidence_core::sha256::digest(&[1, 2, 3]),
        }]
    );
    assert_eq!(values(&r, "point_index"), vec![&Value::Unsigned(5)]);
}

#[test]
fn dnp_unsigned_integer_object_is_not_treated_as_a_counter() {
    let b = ev(&[102, 1, 7, 1, 0x7f]);
    let r = dn(&b);
    assert_eq!(values(&r, "value"), vec![&Value::Unsigned(0x7f)]);
}

#[test]
fn modbus_all_existing_functions_and_roles_have_decoded_cases() {
    for f in 1..=4 {
        let b = adu(&[f, 0, 0, 0, 1]);
        assert_eq!(
            modbus::decode(&b, Role::Request, Limits::default())
                .unwrap()
                .status(),
            Status::DecodedSubset
        );
        let response = if f <= 2 {
            vec![f, 1, 1]
        } else {
            vec![f, 2, 0, 1]
        };
        let b = adu(&response);
        assert_eq!(
            modbus::decode(&b, Role::Response, Limits::default())
                .unwrap()
                .status(),
            Status::DecodedSubset
        );
    }
    for f in [5, 6, 15, 16] {
        let pdu = if f == 5 {
            vec![f, 0, 0, 0xff, 0]
        } else {
            vec![f, 0, 0, 0, 1]
        };
        let b = adu(&pdu);
        assert_eq!(
            modbus::decode(&b, Role::Response, Limits::default())
                .unwrap()
                .status(),
            Status::DecodedSubset
        );
    }
}
#[test]
fn modbus_default_budget_covers_maximum_fc15_bit_count() {
    let mut pdu = vec![15, 0, 0, 7, 0xb0, 246];
    pdu.extend_from_slice(&[0; 246]);
    let b = adu(&pdu);
    let r = modbus::decode(&b, Role::Request, Limits::default()).unwrap();
    assert_eq!(r.status(), Status::DecodedSubset);
    assert_eq!(values(&r, "value").len(), 1968);
    assert!(r.json().is_ok());
}
#[test]
fn semantic_source_span_budget_cannot_be_bypassed_with_many_fragments() {
    let mut b = ev(&[20, 6, 7, 1]);
    b.append(
        &EvidenceBytes::from_packet(
            &[1],
            PacketId {
                capture: [7; 32],
                frame: 2,
                record_offset: 200,
            },
            54,
        ),
        100,
    )
    .unwrap();
    b.append(
        &EvidenceBytes::from_packet(
            &[0],
            PacketId {
                capture: [7; 32],
                frame: 3,
                record_offset: 300,
            },
            54,
        ),
        100,
    )
    .unwrap();
    assert!(dnp3::decode(
        &b,
        dnp3::Context::ResponseValues,
        Limits {
            max_source_spans: 1,
            ..Limits::default()
        }
    )
    .is_err());
}

#[test]
fn dnp_group0_hashes_visible_string_and_preserves_exact_envelope() {
    let b = ev(&[0, 245, 7, 1, 1, 3, b'A', b'B', b'C']);
    let r = dn(&b);
    assert_eq!(r.status(), Status::DecodedSubset);
    assert_eq!(r.records().len(), 2);
    assert_eq!(r.records()[1].kind(), "attribute_value");
    assert_eq!(r.records()[1].range(), 4..9);
    assert_eq!(values(&r, "data_type"), vec![&Value::Unsigned(1)]);
    assert_eq!(values(&r, "length"), vec![&Value::Unsigned(3)]);
    assert!(matches!(
        values(&r, "value")[0],
        Value::OctetsSha256 { length: 3, .. }
    ));
}

#[test]
fn dnp_group0_decodes_numeric_attribute_types_without_semantic_names() {
    let b = ev(&[
        0, 209, 7, 1, 2, 2, 0x34, 0x12, // unsigned 0x1234
        0, 210, 7, 1, 3, 1, 0xfe, // signed -2
        0, 203, 7, 1, 4, 4, 1, 0, 0xc0, 0x7f, // float32 NaN bits
        0, 198, 7, 1, 7, 6, 1, 2, 3, 4, 5, 6,
    ]);
    let r = dn(&b);
    assert_eq!(r.status(), Status::DecodedSubset);
    assert_eq!(
        values(&r, "value"),
        vec![
            &Value::Unsigned(0x1234),
            &Value::Signed(-2),
            &Value::Float32Bits(0x7fc00001),
            &Value::Milliseconds48(0x060504030201),
        ]
    );
}

#[test]
fn dnp_group0_range_selector_keeps_each_attribute_source_bound() {
    let b = ev(&[0, 209, 0, 0, 1, 2, 2, 0x34, 0x12, 2, 2, 0x78, 0x56]);
    let r = dn(&b);
    assert_eq!(r.status(), Status::DecodedSubset);
    assert_eq!(
        values(&r, "point_index"),
        vec![&Value::Unsigned(0), &Value::Unsigned(1)]
    );
    assert_eq!(
        values(&r, "value"),
        vec![&Value::Unsigned(0x1234), &Value::Unsigned(0x5678)]
    );
    assert_eq!(r.records()[1].range(), 5..9);
    assert_eq!(r.records()[2].range(), 9..13);
}

#[test]
fn dnp_group0_truncated_value_stops_without_resynchronizing() {
    let b = ev(&[0, 245, 7, 1, 1, 4, b'A', b'B']);
    let r = dn(&b);
    assert_eq!(r.status(), Status::Incomplete);
    assert_eq!(r.consumed(), 4);
    assert_eq!(r.records().len(), 1);
    assert!(values(&r, "value").is_empty());
}

#[test]
fn dnp_group0_invalid_known_width_is_explicitly_unsupported() {
    let b = ev(&[0, 209, 7, 1, 2, 3, 1, 2, 3]);
    let r = dn(&b);
    assert_eq!(r.status(), Status::Unsupported);
    assert!(r
        .issues()
        .iter()
        .any(|i| i.code == "dnp3_attribute_unsigned_width"));
}

#[test]
fn dnp_group0_unknown_data_type_is_hashed_and_flagged_opaque() {
    let b = ev(&[0, 250, 7, 1, 0xee, 2, 0xaa, 0xbb]);
    let r = dn(&b);
    assert_eq!(r.status(), Status::DecodedSubset);
    assert!(r
        .issues()
        .iter()
        .any(|i| i.code == "dnp3_attribute_data_type_opaque"));
    assert!(matches!(
        values(&r, "value")[0],
        Value::OctetsSha256 { length: 2, .. }
    ));
}

#[test]
fn dnp_group0_boolean_attribute_uses_declared_variation_and_signed_wire_type() {
    let b = ev(&[0, 219, 7, 1, 3, 1, 1]);
    let r = dn(&b);
    assert_eq!(r.status(), Status::DecodedSubset);
    assert_eq!(values(&r, "value"), vec![&Value::Boolean(true)]);
}

#[test]
fn dnp_group0_all_attributes_request_is_header_only_evidence() {
    let b = ev(&[0, 254, 0, 0, 0]);
    let r = dnp3::decode(&b, dnp3::Context::ReadHeaders, Limits::default()).unwrap();
    assert_eq!(r.status(), Status::DecodedSubset);
    assert_eq!(r.consumed(), 5);
    assert_eq!(r.records().len(), 1);
    assert!(values(&r, "value").is_empty());
}

#[test]
fn dnp_group0_attribute_list_preserves_entries_and_exact_spans() {
    let b = ev(&[0, 255, 7, 1, 254, 4, 20, 0, 21, 1]);
    let r = dn(&b);
    assert_eq!(r.status(), Status::DecodedSubset);
    assert_eq!(
        r.records()
            .iter()
            .filter(|record| record.kind() == "attribute_list_entry")
            .count(),
        2
    );
    assert_eq!(r.records()[1].range(), 6..8);
    assert_eq!(r.records()[2].range(), 8..10);
    assert_eq!(r.records()[3].range(), 4..10);
    assert_eq!(
        values(&r, "variation"),
        vec![
            &Value::Unsigned(255),
            &Value::Unsigned(20),
            &Value::Unsigned(21)
        ]
    );
    assert_eq!(values(&r, "list_entry_count"), vec![&Value::Unsigned(2)]);
}

#[test]
fn dnp_group0_odd_attribute_list_is_unsupported_without_resynchronizing() {
    let b = ev(&[0, 255, 7, 1, 254, 3, 20, 0, 21]);
    let r = dn(&b);
    assert_eq!(r.status(), Status::Unsupported);
    assert_eq!(r.consumed(), 4);
    assert!(r
        .issues()
        .iter()
        .any(|issue| issue.code == "dnp3_attribute_list_width"));
}

#[test]
fn dnp_group70_file_command_retains_metadata_and_hashes_sensitive_fields() {
    let b = ev(&[
        70, 3, 0x5b, 1, 29, 0, 26, 0, 3, 0, 1, 2, 3, 4, 5, 6, 0x34, 0x12, 0xaa, 0xbb, 0xcc, 0xdd,
        100, 0, 0, 0, 1, 0, 64, 0, 9, 0, b'A', b'B', b'C',
    ]);
    let r = dn(&b);
    assert_eq!(r.status(), Status::DecodedSubset);
    assert_eq!(r.records()[1].kind(), "file_object");
    assert_eq!(r.records()[1].range(), 4..35);
    assert_eq!(values(&r, "file_size"), vec![&Value::Unsigned(100)]);
    assert_eq!(values(&r, "file_name_length"), vec![&Value::Unsigned(3)]);
    assert!(matches!(
        values(&r, "file_name")[0],
        Value::OctetsSha256 { length: 3, .. }
    ));
    assert!(matches!(
        values(&r, "auth_key")[0],
        Value::OctetsSha256 { length: 4, .. }
    ));
    let json = r.json().unwrap().encode();
    assert!(!json.contains("ABC"));
    assert!(!json.contains("aabbccdd"));
}

#[test]
fn dnp_group70_transport_and_status_variants_keep_block_and_hash_content() {
    let transport = ev(&[
        70, 5, 0x5b, 1, 11, 0, 1, 0, 0, 0, 2, 0, 0, 0, b'X', b'Y', b'Z',
    ]);
    let r = dn(&transport);
    assert_eq!(r.status(), Status::DecodedSubset);
    assert_eq!(values(&r, "block_number"), vec![&Value::Unsigned(2)]);
    assert!(matches!(
        values(&r, "content")[0],
        Value::OctetsSha256 { length: 3, .. }
    ));

    let status = ev(&[
        70, 6, 0x5b, 1, 12, 0, 1, 0, 0, 0, 3, 0, 0, 0, 0x17, b'o', b'k', b'!',
    ]);
    let r = dn(&status);
    assert_eq!(r.status(), Status::DecodedSubset);
    assert_eq!(values(&r, "status"), vec![&Value::Unsigned(0x17)]);
    assert!(matches!(
        values(&r, "status_text")[0],
        Value::OctetsSha256 { length: 3, .. }
    ));

    let command_status = ev(&[
        70, 4, 0x5b, 1, 15, 0, 1, 0, 0, 0, 100, 0, 0, 0, 2, 0, 9, 0, 0x17, b'o', b'k',
    ]);
    let r = dn(&command_status);
    assert_eq!(r.status(), Status::DecodedSubset);
    assert!(matches!(
        values(&r, "status_text")[0],
        Value::OctetsSha256 { length: 2, .. }
    ));
}

#[test]
fn dnp_group70_descriptor_and_specification_variants_are_bounded_and_hash_only() {
    let descriptor = ev(&[
        70, 7, 0x5b, 1, 27, 0, 20, 0, 7, 0, 1, 0, 0x44, 0x33, 0x22, 0x11, 1, 2, 3, 4, 5, 6, 0xaa,
        0xbb, 0x34, 0x12, b'f', b'o', b'o', b'.', b'd', b'a', b't',
    ]);
    let r = dn(&descriptor);
    assert_eq!(r.status(), Status::DecodedSubset);
    assert_eq!(values(&r, "file_type"), vec![&Value::Unsigned(1)]);
    assert_eq!(values(&r, "file_size"), vec![&Value::Unsigned(0x1122_3344)]);
    assert_eq!(values(&r, "request_id"), vec![&Value::Unsigned(0x1234)]);
    assert!(matches!(
        values(&r, "file_name")[0],
        Value::OctetsSha256 { length: 7, .. }
    ));
    let json = r.json().unwrap().encode();
    assert!(!json.contains("foo.dat"));

    let specification = ev(&[70, 8, 0x5b, 1, 4, 0, b't', b'e', b's', b't']);
    let r = dn(&specification);
    assert_eq!(r.status(), Status::DecodedSubset);
    assert_eq!(
        values(&r, "file_specification_length"),
        vec![&Value::Unsigned(4)]
    );
    assert!(matches!(
        values(&r, "file_specification")[0],
        Value::OctetsSha256 { length: 4, .. }
    ));
    let json = r.json().unwrap().encode();
    assert!(!json.contains("test"));
}

#[test]
fn dnp_group70_descriptor_offsets_and_lengths_are_not_guessed() {
    let bad_offset = ev(&[
        70, 7, 0x5b, 1, 21, 0, 19, 0, 7, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        b'x',
    ]);
    let r = dn(&bad_offset);
    assert_eq!(r.status(), Status::Rejected);
    assert!(r
        .issues()
        .iter()
        .any(|issue| issue.code == "dnp3_file_name_range"));

    let truncated = ev(&[70, 7, 0x5b, 1, 20, 0, 1, 0, 0]);
    let r = dn(&truncated);
    assert_eq!(r.status(), Status::Incomplete);
    assert_eq!(r.records().len(), 1);
}

#[test]
fn dnp_group70_file_requests_are_bounded_and_opaque_neighbors_stop() {
    let mut request_bytes = vec![70, 3, 0x5b, 1, 29, 0];
    request_bytes.extend_from_slice(&[0; 29]);
    request_bytes[6] = 26;
    request_bytes[8] = 3;
    request_bytes[32..35].copy_from_slice(b"ABC");
    let request = ev(&request_bytes);
    let r = dnp3::decode(&request, dnp3::Context::FileValues, Limits::default()).unwrap();
    assert_eq!(r.status(), Status::DecodedSubset);

    let opaque = ev(&[70, 2, 0x5b, 1, 1, 0, 0]);
    assert_eq!(dn(&opaque).status(), Status::Unsupported);

    let truncated = ev(&[70, 5, 0x5b, 1, 8, 0, 1, 0, 0, 0, 2, 0]);
    let r = dn(&truncated);
    assert_eq!(r.status(), Status::Incomplete);
    assert_eq!(r.records().len(), 1);
}

fn dnp_group70_minimum_payload(variation: u8, file_handle: u32) -> Vec<u8> {
    let mut payload = file_handle.to_le_bytes().to_vec();
    match variation {
        4 => {
            payload.extend_from_slice(&0x1234_5678u32.to_le_bytes());
            payload.extend_from_slice(&0x2345u16.to_le_bytes());
            payload.extend_from_slice(&0x3456u16.to_le_bytes());
            payload.push(0x17);
        }
        5 => payload.extend_from_slice(&0x4567_89abu32.to_le_bytes()),
        6 => {
            payload.extend_from_slice(&0x4567_89abu32.to_le_bytes());
            payload.push(0x17);
        }
        _ => unreachable!(),
    }
    payload
}

fn dnp_group70_command_or_descriptor_payload(variation: u8, file_size: u32) -> Vec<u8> {
    let length = match variation {
        3 => 26,
        7 => 21,
        _ => unreachable!(),
    };
    let mut payload = vec![0; length];
    payload[..2].copy_from_slice(&(length as u16).to_le_bytes());
    match variation {
        3 => {
            payload[16..20].copy_from_slice(&file_size.to_le_bytes());
            payload[24..26].copy_from_slice(&(file_size as u16).to_le_bytes());
        }
        7 => {
            payload[..2].copy_from_slice(&20u16.to_le_bytes());
            payload[2..4].copy_from_slice(&1u16.to_le_bytes());
            payload[6..10].copy_from_slice(&file_size.to_le_bytes());
            payload[18..20].copy_from_slice(&(file_size as u16).to_le_bytes());
            payload[20] = b'F';
        }
        _ => unreachable!(),
    }
    payload
}

fn dnp_group70_minimum_descriptor_payload(file_size: u32) -> Vec<u8> {
    let mut payload = vec![0; 20];
    payload[..2].copy_from_slice(&20u16.to_le_bytes());
    payload[2..4].copy_from_slice(&0u16.to_le_bytes());
    payload[6..10].copy_from_slice(&file_size.to_le_bytes());
    payload[18..20].copy_from_slice(&(file_size as u16).to_le_bytes());
    payload
}

fn dnp_group70_minimum(variation: u8) -> usize {
    match variation {
        3 => 26,
        4 => 13,
        5 => 8,
        6 => 9,
        7 => 20,
        _ => unreachable!(),
    }
}

fn dnp_group70_payload(variation: u8, identity: u32) -> Vec<u8> {
    match variation {
        3 | 7 => dnp_group70_command_or_descriptor_payload(variation, identity),
        4..=6 => dnp_group70_minimum_payload(variation, identity),
        _ => unreachable!(),
    }
}

fn dnp_group70_exact_minimum_payload(variation: u8, identity: u32) -> Vec<u8> {
    match variation {
        7 => dnp_group70_minimum_descriptor_payload(identity),
        _ => dnp_group70_payload(variation, identity),
    }
}

fn dnp_push_counted_object(
    bytes: &mut Vec<u8>,
    group: u8,
    variation: u8,
    count: u8,
    payload: &[u8],
) {
    bytes.extend_from_slice(&[group, variation, 0x07, count]);
    bytes.extend_from_slice(payload);
}

fn dnp_group70_issue_code(variation: u8) -> &'static str {
    match variation {
        3 => "dnp3_file_command",
        4 => "dnp3_file_command_status",
        5 => "dnp3_file_transport",
        6 => "dnp3_file_transport_status",
        7 => "dnp3_file_descriptor",
        _ => unreachable!(),
    }
}

#[test]
fn dnp_group70_variations3_to7_reject_every_short_declared_child_before_sibling_bytes() {
    for variation in 3..=7 {
        let minimum = dnp_group70_minimum(variation);
        let first = dnp_group70_payload(variation, 0x0102_0304);
        let sibling = dnp_group70_payload(variation, 0x0506_0708);
        assert!(first.len() >= minimum, "variation {variation}");
        assert!(sibling.len() >= minimum, "variation {variation}");

        for short_length in 0..minimum {
            // Even the zero-length child is followed by enough valid sibling
            // bytes to satisfy a fixed-width read that ignores the child bound.
            assert!(short_length + 2 + sibling.len() >= minimum);
            let mut bytes = vec![70, variation, 0x5b, 2];
            bytes.extend_from_slice(&(short_length as u16).to_le_bytes());
            bytes.extend_from_slice(&first[..short_length]);
            bytes.extend_from_slice(&(sibling.len() as u16).to_le_bytes());
            bytes.extend_from_slice(&sibling);

            let evidence = ev(&bytes);
            let decoded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                dnp3::decode(&evidence, dnp3::Context::ResponseValues, Limits::default())
            }));
            let r = decoded
                .expect("short declared Group 70 child must not panic")
                .unwrap();
            assert_eq!(
                r.status(),
                Status::Rejected,
                "variation {variation}, declared length {short_length}"
            );
            assert!(
                r.issues()
                    .iter()
                    .any(|issue| issue.code == dnp_group70_issue_code(variation)),
                "variation {variation}, declared length {short_length}"
            );
            assert!(
                r.records()
                    .iter()
                    .all(|record| record.kind() != "file_object"),
                "variation {variation}, declared length {short_length}: no malformed/sibling object may be published"
            );
            for field in [
                "file_handle",
                "file_name_offset",
                "file_name_length",
                "file_size",
                "request_id",
            ] {
                assert!(
                    values(&r, field).is_empty(),
                    "variation {variation}, declared length {short_length}: leaked {field}"
                );
            }
            for record in r.records() {
                let record_range = record.range();
                assert!(record_range.start <= record_range.end && record_range.end <= bytes.len());
                for field in record.fields() {
                    let field_range = field.range();
                    assert!(
                        field_range.start >= record_range.start
                            && field_range.end <= record_range.end,
                        "variation {variation}, declared length {short_length}: field {} escaped record {:?}: {:?}",
                        field.name(),
                        record_range,
                        field_range
                    );
                }
            }
        }
    }
}

#[test]
fn dnp_group70_variations3_to7_decode_exact_minimum_adjacent_children_with_bounded_spans() {
    for variation in 3..=7 {
        let identities = [0x0102_0304, 0x0506_0708];
        let payloads = identities.map(|value| dnp_group70_exact_minimum_payload(variation, value));
        let minimum = dnp_group70_minimum(variation);
        let mut bytes = vec![70, variation, 0x5b, 2];
        for payload in &payloads {
            assert_eq!(payload.len(), minimum, "variation {variation}");
            bytes.extend_from_slice(&(payload.len() as u16).to_le_bytes());
            bytes.extend_from_slice(payload);
        }

        let evidence = ev(&bytes);
        let r = dn(&evidence);
        assert_eq!(
            r.status(),
            Status::DecodedSubset,
            "variation {variation}; issues: {:?}",
            r.issues()
        );
        let file_objects: Vec<_> = r
            .records()
            .iter()
            .filter(|record| record.kind() == "file_object")
            .collect();
        assert_eq!(file_objects.len(), 2, "variation {variation}");

        if matches!(variation, 3 | 7) {
            assert_eq!(
                values(&r, "file_size"),
                vec![
                    &Value::Unsigned(identities[0] as u64),
                    &Value::Unsigned(identities[1] as u64)
                ],
                "variation {variation}"
            );
            assert_eq!(
                values(&r, "request_id"),
                vec![&Value::Unsigned(0x0304), &Value::Unsigned(0x0708)],
                "variation {variation}"
            );
        } else {
            assert_eq!(
                values(&r, "file_handle"),
                vec![
                    &Value::Unsigned(identities[0] as u64),
                    &Value::Unsigned(identities[1] as u64)
                ],
                "variation {variation}"
            );
        }
        if variation == 7 {
            assert_eq!(
                values(&r, "file_name_length"),
                vec![&Value::Unsigned(0), &Value::Unsigned(0)],
                "the exact-minimum descriptor carries an explicit empty name length"
            );
            assert!(
                file_objects
                    .iter()
                    .flat_map(|record| record.fields())
                    .all(|field| field.name() != "file_name"),
                "empty file names have no zero-width source field"
            );
        }

        let mut child_start = 4;
        for (index, record) in file_objects.iter().enumerate() {
            let payload_start = child_start + 2;
            let payload_end = payload_start + minimum;
            let record_range = record.range();
            assert_eq!(
                record_range,
                child_start..payload_end,
                "variation {variation}"
            );
            for field in record.fields() {
                let field_range = field.range();
                assert!(
                    field_range.start >= record_range.start && field_range.end <= record_range.end,
                    "variation {variation} field {} escaped child {}: {:?} not in {:?}",
                    field.name(),
                    index,
                    field_range,
                    record_range
                );
                if field.name() == "length" {
                    assert_eq!(field_range, child_start..payload_start);
                } else {
                    assert!(
                        field_range.start >= payload_start && field_range.end <= payload_end,
                        "variation {variation} payload field {} escaped declared payload: {:?}",
                        field.name(),
                        field_range
                    );
                }
            }
            child_start = payload_end;
        }
    }
}

#[test]
fn dnp_group40_and_41_variation4_decode_float64_and_keep_sibling_alignment() {
    let patterns: [u64; 4] = [
        0x3ff0_0000_0000_0000, // 1.0
        0x8000_0000_0000_0000, // negative zero
        0x7ff0_0000_0000_0000, // positive infinity
        0x7ff8_1234_5678_9abc, // NaN with payload
    ];

    for group in [40, 41] {
        let mut payload = Vec::new();
        for (index, bits) in patterns.into_iter().enumerate() {
            if group == 40 {
                payload.push(0x20 + index as u8);
            }
            payload.extend_from_slice(&bits.to_le_bytes());
            if group == 41 {
                payload.push(0x40 + index as u8);
            }
        }
        let mut bytes = Vec::new();
        dnp_push_counted_object(&mut bytes, group, 4, patterns.len() as u8, &payload);
        dnp_push_counted_object(&mut bytes, 20, 1, 1, &[0x81, 0xef, 0xbe, 0xad, 0xde]);

        let evidence = ev(&bytes);
        let r = dn(&evidence);
        assert_eq!(r.status(), Status::DecodedSubset, "group {group}");
        let decoded_values = values(&r, "value");
        for (index, bits) in patterns.into_iter().enumerate() {
            assert_eq!(
                decoded_values[index],
                &Value::Float64Bits(bits),
                "group {group}, record {index}"
            );
        }
        assert_eq!(decoded_values[4], &Value::Unsigned(0xdead_beef));
        if group == 40 {
            assert_eq!(
                &values(&r, "flags")[..4],
                &[
                    &Value::Unsigned(0x20),
                    &Value::Unsigned(0x21),
                    &Value::Unsigned(0x22),
                    &Value::Unsigned(0x23)
                ]
            );
        } else {
            assert_eq!(
                values(&r, "command_status"),
                vec![
                    &Value::Unsigned(0x40),
                    &Value::Unsigned(0x41),
                    &Value::Unsigned(0x42),
                    &Value::Unsigned(0x43)
                ]
            );
        }
    }
}

#[test]
fn dnp_counter_event_variations5_and6_decode_timestamps_with_exact_boundaries() {
    let timestamps: [u64; 2] = [0x0605_0403_0201, 0x0a0b_0c0d_0e0f];
    for group in [21, 22, 23] {
        for (variation, value_width) in [(5, 4usize), (6, 2usize)] {
            let counter_values: [u64; 2] = if value_width == 4 {
                [0x1234_5678, 0x89ab_cdef]
            } else {
                [0x1234, 0xabcd]
            };
            let mut payload = Vec::new();
            for (index, value) in counter_values.into_iter().enumerate() {
                payload.push(0x80 + index as u8);
                let encoded_value = value.to_le_bytes();
                payload.extend_from_slice(&encoded_value[..value_width]);
                let encoded_time = timestamps[index].to_le_bytes();
                payload.extend_from_slice(&encoded_time[..6]);
            }
            let mut bytes = Vec::new();
            dnp_push_counted_object(&mut bytes, group, variation, 2, &payload);
            dnp_push_counted_object(&mut bytes, 20, 1, 1, &[0x81, 0xef, 0xbe, 0xad, 0xde]);

            let evidence = ev(&bytes);
            let r = dn(&evidence);
            assert_eq!(
                r.status(),
                Status::DecodedSubset,
                "group {group} var {variation}"
            );
            let decoded_values = values(&r, "value");
            assert_eq!(decoded_values[0], &Value::Unsigned(counter_values[0]));
            assert_eq!(decoded_values[1], &Value::Unsigned(counter_values[1]));
            assert_eq!(decoded_values[2], &Value::Unsigned(0xdead_beef));
            assert_eq!(
                values(&r, "time"),
                vec![
                    &Value::Milliseconds48(timestamps[0]),
                    &Value::Milliseconds48(timestamps[1])
                ],
                "group {group} var {variation}"
            );

            let record_width = 1 + value_width + 6;
            let mut truncated = Vec::new();
            dnp_push_counted_object(
                &mut truncated,
                group,
                variation,
                1,
                &payload[..record_width - 1],
            );
            let truncated_evidence = ev(&truncated);
            let incomplete = dn(&truncated_evidence);
            assert_eq!(
                incomplete.status(),
                Status::Incomplete,
                "group {group} var {variation} must require all six timestamp octets"
            );
            assert!(values(&incomplete, "value").is_empty());
        }
    }
}

#[test]
fn dnp_group4_event_variations_decode_all_double_bit_states_and_align_sibling() {
    for variation in [1, 2, 3] {
        let mut payload = Vec::new();
        let mut flags = Vec::new();
        let mut expected_times = Vec::new();
        for state in 0..4u8 {
            let raw_flags = 0x15 | (state << 6);
            flags.push(raw_flags);
            payload.push(raw_flags);
            match variation {
                1 => {}
                2 => {
                    let time = 0x0605_0403_0201u64 + u64::from(state);
                    let encoded_time = time.to_le_bytes();
                    payload.extend_from_slice(&encoded_time[..6]);
                    expected_times.push(Value::Milliseconds48(time));
                }
                3 => {
                    let time = 0x1230u16 + u16::from(state);
                    payload.extend_from_slice(&time.to_le_bytes());
                    expected_times.push(Value::RelativeMilliseconds16(time));
                }
                _ => unreachable!(),
            }
        }
        let mut bytes = Vec::new();
        dnp_push_counted_object(&mut bytes, 4, variation, 4, &payload);
        dnp_push_counted_object(&mut bytes, 20, 1, 1, &[0x81, 0xef, 0xbe, 0xad, 0xde]);

        let evidence = ev(&bytes);
        let r = dn(&evidence);
        assert_eq!(r.status(), Status::DecodedSubset, "variation {variation}");
        let decoded_flags = values(&r, "flags");
        for (index, raw_flags) in flags.iter().enumerate() {
            assert_eq!(
                decoded_flags[index],
                &Value::Unsigned(u64::from(*raw_flags)),
                "variation {variation}, raw flags {index}"
            );
        }
        let decoded_values = values(&r, "value");
        for state in 0..4u64 {
            assert_eq!(
                decoded_values[state as usize],
                &Value::Unsigned(state),
                "variation {variation}, state {state}"
            );
        }
        assert_eq!(decoded_values[4], &Value::Unsigned(0xdead_beef));
        assert_eq!(
            values(&r, "time"),
            expected_times.iter().collect::<Vec<_>>()
        );
    }
}

#[test]
fn modbus_extended_role_and_pair_vectors() {
    // V1.1b3 §§6.14–6.18, 6.21. Each tuple names an independently expected
    // numeric field from the response, including its contributing wire bytes.
    type Case<'a> = (&'a [u8], &'a [u8], &'a str, u64, std::ops::Range<usize>);
    let cases: &[Case<'_>] = &[
        (
            &[20, 7, 6, 0, 4, 0, 1, 0, 2],
            &[20, 6, 5, 6, 0x0d, 0xfe, 0, 0x20],
            "register_u16",
            0xdfe,
            11..13,
        ),
        (
            &[21, 9, 6, 0, 3, 0, 4, 0, 1, 0x12, 0x34],
            &[21, 9, 6, 0, 3, 0, 4, 0, 1, 0x12, 0x34],
            "record_number",
            4,
            12..14,
        ),
        (
            &[22, 0, 4, 0, 0xf2, 0, 0x25],
            &[22, 0, 4, 0, 0xf2, 0, 0x25],
            "or_mask",
            0x25,
            12..14,
        ),
        (
            &[23, 0, 3, 0, 2, 0, 7, 0, 1, 2, 0xfa, 0xce],
            &[23, 4, 0, 12, 0, 13],
            "register_u16",
            12,
            9..11,
        ),
        (
            &[24, 4, 0xde],
            &[24, 0, 6, 0, 2, 1, 2, 3, 4],
            "fifo_count",
            2,
            10..12,
        ),
        (
            &[43, 14, 4, 1],
            &[43, 14, 4, 0x81, 0, 0, 1, 1, 2, b'A', b'B'],
            "object_id",
            1,
            14..15,
        ),
    ];
    for (req, rsp, name, value, range) in cases {
        let request = root_message(&adu(req), Role::Request);
        let response = root_message(&adu(rsp), Role::Response);
        assert!(
            pcap_evidence_protocols::modbus::response_matches(&request, &response),
            "{req:?}"
        );
        let report = modbus::decode(response.raw(), Role::Response, Limits::default()).unwrap();
        assert!(report
            .records()
            .iter()
            .flat_map(|r| r.fields())
            .any(|f| f.name() == *name
                && f.value() == &Value::Unsigned(*value)
                && &f.range() == range));
        let exception = root_message(&adu(&[req[0] | 0x80, 2]), Role::Response);
        assert!(pcap_evidence_protocols::modbus::response_matches(
            &request, &exception
        ));
        for (data, role) in [(*req, Role::Request), (*rsp, Role::Response)] {
            let wire = adu(data);
            for end in 0..wire.len() {
                let captured = wire.slice(0..end).unwrap();
                let report = modbus::decode(&captured, role, Limits::default()).unwrap();
                assert_eq!(report.status(), Status::Incomplete);
                assert_eq!(report.consumed(), 0);
                assert_eq!(
                    report.issues()[0].code,
                    if end < 8 {
                        "modbus_mbap_truncated"
                    } else {
                        "modbus_adu_truncated"
                    }
                );
            }
            for end in 0..data.len() {
                let partial = adu(&data[..end]);
                assert_ne!(
                    modbus::decode(&partial, role, Limits::default())
                        .unwrap()
                        .status(),
                    Status::DecodedSubset
                );
            }
        }
    }
}

#[test]
fn modbus_extended_boundaries() {
    let valid = |bytes: &[u8], role| {
        modbus::decode(&adu(bytes), role, Limits::default())
            .unwrap()
            .status()
            == Status::DecodedSubset
    };
    // A write-file response echoes the entire request. A single subrecord
    // with 122 words fills the 253-byte PDU exactly.
    let record = |words: u8| {
        let mut bytes = vec![6, 0, 1, 0, 0, 0, words];
        bytes.resize(7 + 2 * usize::from(words), 0);
        bytes
    };
    for (records, size, expected) in [
        (record(122), 253, Status::DecodedSubset),
        ([record(1), record(118)].concat(), 254, Status::Rejected),
    ] {
        let mut pdu = vec![21, u8::try_from(records.len()).unwrap()];
        pdu.extend(records);
        assert_eq!(pdu.len(), size);
        let wire = adu(&pdu);
        for role in [Role::Request, Role::Response] {
            let report = modbus::decode(&wire, role, Limits::default()).unwrap();
            assert_eq!(report.status(), expected);
            if expected == Status::Rejected {
                assert_eq!(report.issues()[0].code, "modbus_mbap_fields");
            }
        }
        if expected == Status::DecodedSubset {
            assert!(pcap_evidence_protocols::modbus::response_matches(
                &root_message(&wire, Role::Request),
                &root_message(&wire, Role::Response)
            ));
        }
    }
    for (count, ok) in [(0, true), (31, true), (32, false)] {
        let mut p = vec![24, 0, 2 + count * 2, 0, count];
        p.resize(5 + 2 * count as usize, 0);
        assert_eq!(valid(&p, Role::Response), ok);
    }
    for (count, ok) in [(1, true), (121, true), (122, false)] {
        let mut p = vec![23, 0, 1, 0, 125, 0, 0, 0, count, 2 * count];
        p.resize(10 + 2 * usize::from(count), 0);
        assert_eq!(valid(&p, Role::Request), ok);
    }
    assert!(valid(&[20, 7, 6, 0, 1, 0x27, 0x0f, 0, 1], Role::Request));
    assert!(!valid(&[20, 7, 6, 0, 1, 0x27, 0x0f, 0, 2], Role::Request));
    assert!(!valid(&[20, 7, 6, 0, 1, 0, 0, 0, 125], Role::Request));
    assert!(!valid(&[21, 9, 6, 0, 0, 0, 4, 0, 1, 1, 2], Role::Request));
    assert!(!valid(
        &[43, 14, 4, 0x81, 255, 2, 1, 1, 1, 65],
        Role::Response
    ));
    assert!(!valid(
        &[43, 14, 1, 1, 0, 0, 2, 1, 1, 65, 1, 1, 66],
        Role::Response
    ));
    assert_eq!(
        modbus::decode(&adu(&[43, 13, 0]), Role::Request, Limits::default())
            .unwrap()
            .status(),
        Status::Unsupported
    );
}

#[test]
fn modbus_rejects_disagreeing_extended_replies_but_allows_device_stream_restart() {
    let paired = |req: &[u8], rsp: &[u8]| {
        let req = root_message(&adu(req), Role::Request);
        let rsp = root_message(&adu(rsp), Role::Response);
        assert!(req.shape_valid() && rsp.shape_valid());
        pcap_evidence_protocols::modbus::response_matches(&req, &rsp)
    };
    assert!(!paired(
        &[20, 14, 6, 0, 1, 0, 3, 0, 2, 6, 0, 1, 0, 8, 0, 1],
        &[20, 10, 3, 6, 0, 1, 5, 6, 0, 2, 0, 3]
    ));
    assert!(!paired(
        &[21, 9, 6, 0, 1, 0, 3, 0, 1, 0, 10],
        &[21, 9, 6, 0, 1, 0, 3, 0, 1, 0, 11]
    ));
    assert!(!paired(
        &[22, 0, 5, 0, 255, 0, 0],
        &[22, 0, 5, 0, 254, 0, 0]
    ));
    assert!(!paired(
        &[23, 0, 1, 0, 2, 0, 2, 0, 1, 2, 0, 9],
        &[23, 2, 0, 1]
    ));
    assert!(!paired(
        &[43, 14, 4, 1],
        &[43, 14, 4, 0x81, 0, 0, 1, 0, 1, 65]
    ));
    assert!(paired(
        &[43, 14, 1, 7],
        &[43, 14, 1, 1, 0, 0, 3, 0, 1, 65, 1, 1, 66, 2, 1, 67]
    ));
}

#[test]
fn modbus_device_pages_exceptions_and_legacy_short_writes() {
    for (bytes, role, status, issue) in [
        (
            &[16, 0, 1][..],
            Role::Request,
            Status::Incomplete,
            "modbus_write_header_truncated",
        ),
        (
            &[16, 0, 1],
            Role::Response,
            Status::Rejected,
            "modbus_pdu_shape",
        ),
        (
            &[3],
            Role::Response,
            Status::Incomplete,
            "modbus_byte_count_truncated",
        ),
        (
            &[43],
            Role::Request,
            Status::Rejected,
            "modbus_pdu_missing_field",
        ),
        (
            &[0x96, 8],
            Role::Response,
            Status::Rejected,
            "modbus_exception_role_or_code",
        ),
    ] {
        let raw = adu(bytes);
        let report = modbus::decode(&raw, role, Limits::default()).unwrap();
        assert_eq!(report.status(), status);
        assert_eq!(report.issues()[0].code, issue);
    }
    for bytes in [[0x94, 8], [0x95, 8], [0x83, 8]] {
        assert_eq!(
            modbus::decode(&adu(&bytes), Role::Response, Limits::default())
                .unwrap()
                .status(),
            Status::DecodedSubset
        );
    }
    for category in 1..=3 {
        for (more, next, ids, expected) in [
            (0, 0, &[0][..], Status::Rejected),
            (0, 0, &[0, 2], Status::Rejected),
            (255, 2, &[0], Status::Rejected),
            (255, 1, &[0], Status::DecodedSubset),
            (0, 0, &[2], Status::DecodedSubset),
        ] {
            let mut pdu = vec![43, 14, category, 3, more, next, ids.len() as u8];
            for &id in ids {
                pdu.extend([id, 1, b'A']);
            }
            assert_eq!(
                modbus::decode(&adu(&pdu), Role::Response, Limits::default())
                    .unwrap()
                    .status(),
                expected
            );
        }
    }
    let token = |mask, role| {
        pcap_evidence_protocols::modbus::correlation_token(&[22, 0, 1, 0, mask, 0, 0], role)
            .unwrap()
    };
    assert_eq!(
        pcap_evidence_protocols::modbus::mismatch_fields(
            &token(8, Role::Request),
            &token(7, Role::Response)
        )
        .unwrap()
        .encode(),
        r#"["and_mask"]"#
    );
}

#[test]
fn modbus_file_read_limits_and_a_malformed_second_record() {
    for (words, status) in [(121, Status::DecodedSubset), (122, Status::Rejected)] {
        let mut response = vec![20, 2 + 2 * words, 1 + 2 * words, 6];
        response.resize(4 + 2 * usize::from(words), 9);
        for (bytes, role) in [
            (&[20, 7, 6, 0, 1, 0, 0, 0, words][..], Role::Request),
            (response.as_slice(), Role::Response),
        ] {
            assert_eq!(
                modbus::decode(&adu(bytes), role, Limits::default())
                    .unwrap()
                    .status(),
                status
            );
        }
    }
    for declared in [4, 5, 8, 9] {
        let wire = adu(&[20, declared, 3, 6, 0x12, 0x34, 3, 7, 0x56, 0x78]);
        let report = modbus::decode(&wire, Role::Response, Limits::default()).unwrap();
        assert_eq!(report.status(), Status::Rejected);
        assert_eq!(report.consumed(), 13);
        assert_eq!(values(&report, "register_u16"), [&Value::Unsigned(0x1234)]);
        assert!(!root_message(&wire, Role::Response).shape_valid());
    }
    let clipped = adu(&[20, 3, 3, 6, 0x12, 0x34]);
    let report = modbus::decode(&clipped, Role::Response, Limits::default()).unwrap();
    assert_eq!(report.status(), Status::Rejected);
    assert!(values(&report, "register_u16").is_empty());
}

#[test]
fn device_pages_keep_valid_objects_before_a_rejected_suffix() {
    let wire = adu(&[43, 14, 1, 1, 0, 0, 2, 0, 1, b'A', 2, 1, b'B']);
    let r = modbus::decode(&wire, Role::Response, Limits::default()).unwrap();
    assert_eq!(r.status(), Status::Rejected);
    assert_eq!(values(&r, "object_id"), [&Value::Unsigned(0)]);
    let req = root_message(&adu(&[43, 14, 2, 3]), Role::Request);
    let rsp = root_message(
        &adu(&[43, 14, 2, 2, 255, 3, 3, 0, 1, b'A', 1, 1, b'B', 2, 1, b'C']),
        Role::Response,
    );
    assert!(req.shape_valid() && rsp.shape_valid());
    assert!(!pcap_evidence_protocols::modbus::response_matches(
        &req, &rsp
    ));
}

#[test]
fn unresolved_role_tail_witnesses_share_the_span_limit() {
    use pcap_evidence_core::json::Json;
    fn spans(json: &Json) -> usize {
        match json {
            Json::Object(fields) => fields
                .iter()
                .map(|(key, value)| match (key, value) {
                    (&"spans", Json::Array(items)) => items.len(),
                    _ => spans(value),
                })
                .sum(),
            Json::Array(items) => items.iter().map(spans).sum(),
            _ => 0,
        }
    }
    let adu = ev(&[0, 1, 0, 0, 0, 8, 1, 22, 0, 8, 0xff, 0, 0, 1]);
    for limit in 1..=16 {
        let output = modbus::alternatives_json(
            &adu,
            Role::Unknown,
            Limits {
                max_source_spans: limit,
                ..Limits::default()
            },
        );
        assert!(spans(&output) <= limit, "span budget {limit}: {output:?}");
        if limit == 13 {
            assert_eq!(spans(&output), 13);
            assert!(output.encode().contains("semantic_tail_spans"));
        }
        if limit == 16 {
            assert_eq!(spans(&output), 16);
            assert_eq!(output.encode().matches("decoded_subset").count(), 2);
        }
    }
}

#[test]
fn complete_malformed_modbus_records_preserve_their_witnessed_prefix() {
    for (pdu, consumed, field) in [
        (&[20, 5, 3, 6, 0x12, 0x34, 3][..], 13, "register_u16"),
        (
            &[43, 14, 1, 1, 0, 0, 3, 0, 1, 65, 1][..],
            17,
            "object_value_octet_count",
        ),
    ] {
        let wire = adu(pdu);
        let report = modbus::decode(&wire, Role::Response, Limits::default()).unwrap();
        assert_eq!(report.status(), Status::Rejected);
        assert_eq!(report.consumed(), consumed);
        assert_eq!(values(&report, field).len(), 1);
        let short = wire.slice(0..wire.len() - 1).unwrap();
        let incomplete = modbus::decode(&short, Role::Response, Limits::default()).unwrap();
        assert_eq!(incomplete.status(), Status::Incomplete);
        assert_eq!(incomplete.consumed(), 0);
    }
}
