//! Offline SNMP witnesses. Literal ASN.1 contents, with a small local
//! definite-length wrapper independent of the implementation under test.
use pcap_evidence_core::{publish::ByteBudget, ErrorCode};
use pcap_evidence_product::{
    output::EventFormat,
    protocols::Protocol::Snmp,
    registry::{self, FramingPlugin},
};
use pcap_evidence_protocols::{ProbeInput, ProbeResult, ProbeTransport};
use pcap_evidence_stream::{analyze_reader, NdjsonSink, ProtocolDetector, StreamConfig};
use pcap_evidence_testkit::{
    hex::{decode as hex, encode},
    json::{self, Value},
    packet::{Ethernet, Ipv4, Udp, ETHERTYPE_IPV4},
    sha256,
    tiny_capture::capture,
};

const FIXTURE: &[u8] = include_bytes!("../fixtures/snmp.bin");
const OID: &[u8] = &[43, 6, 1, 2, 1, 1, 1, 0];
const CONTROL: &str = "020101 020100 020100";
const COMMUNITY: &[u8] = b"opaque-marker";

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut b = vec![tag];
    match body.len() {
        0..=127 => b.push(body.len() as u8),
        128..=255 => b.extend([0x81, body.len() as u8]),
        n => {
            b.push(0x82);
            b.extend(u16::try_from(n).unwrap().to_be_bytes());
        }
    }
    b.extend(body);
    b
}
fn binding(oid: &[u8], value: &[u8]) -> Vec<u8> {
    tlv(0x30, &[tlv(6, oid), value.to_vec()].concat())
}
fn request(tag: u8, control: &str, bindings: &[u8]) -> Vec<u8> {
    tlv(tag, &[hex(control), tlv(0x30, bindings)].concat())
}
fn message(version: u8, pdu: &[u8]) -> Vec<u8> {
    tlv(
        0x30,
        &[vec![2, 1, version], tlv(4, COMMUNITY), pdu.to_vec()].concat(),
    )
}
fn response(value: &[u8]) -> Vec<u8> {
    message(1, &request(0xa2, CONTROL, &binding(OID, value)))
}
fn v3(header: &str, security: &[u8], data: &[u8]) -> Vec<u8> {
    tlv(
        0x30,
        &[
            vec![2, 1, 3],
            tlv(0x30, &hex(header)),
            tlv(4, security),
            data.to_vec(),
        ]
        .concat(),
    )
}
fn scope(pdu: &[u8]) -> Vec<u8> {
    tlv(
        0x30,
        &[
            tlv(4, b"engine-marker"),
            tlv(4, b"context-marker"),
            pdu.to_vec(),
        ]
        .concat(),
    )
}

#[track_caller]
fn assert_hidden(output: &[u8], markers: &[&[u8]]) {
    for marker in markers {
        for text in [
            *marker,
            encode(marker).as_bytes(),
            sha256::hex(marker).as_bytes(),
        ] {
            assert!(!output.windows(text.len()).any(|segment| segment == text));
        }
    }
}

#[track_caller]
fn decoded(b: &[u8]) -> Value {
    let frame = Snmp.decode(b).unwrap();
    assert_eq!(frame.consumed, b.len());
    let encoded = frame.json().encode_bounded(128 * 1024).unwrap();
    assert_hidden(encoded.as_bytes(), &[COMMUNITY]);
    let d = json::document(encoded);
    assert_eq!(d.str_at("decoder_version"), "product-framing/3");
    assert!(!d.bool_at("endpoint_behavior_established"));
    assert!(!d.bool_at("payload_semantics_complete"));
    for range in d.array_at("field_ranges") {
        assert!(range.dec_at("start") < range.dec_at("end"));
        assert!(range.dec_at("end") <= b.len() as u64);
    }
    if d.has("fields.snmp_varbinds") {
        let list = d.array_at("fields.snmp_varbinds");
        assert_eq!(list.len() as u64, d.dec_at("fields.varbind_count"));
        for (i, item) in list.iter().enumerate() {
            let start = item.dec_at("start") as usize;
            let end = item.dec_at("end") as usize;
            let oid = item.dec_at("oid_start") as usize..item.dec_at("oid_end") as usize;
            let tag = item.dec_at("value_tag_offset") as usize;
            let value = item.dec_at("value_start") as usize..item.dec_at("value_end") as usize;
            assert_eq!(item.dec_at("ordinal"), i as u64);
            assert_eq!(b[start], 0x30);
            assert!(start < oid.start && oid.start < oid.end);
            assert_eq!(oid.end, tag);
            assert_eq!(b[tag] as u64, item.u64_at("value_tag"));
            assert!(tag < value.start && value.start <= value.end);
            assert_eq!(value.end, end);
            assert!(end <= b.len());
            assert_eq!(value.len() as u64, item.dec_at("value_bytes"));
        }
    }
    d
}

#[track_caller]
fn fields(b: &[u8]) -> Value {
    let d = decoded(b);
    assert_eq!(d.str_at("support"), "implemented-partial");
    d.at("fields").clone()
}

#[track_caller]
fn malformed(b: &[u8]) {
    let e = Snmp.decode(b).unwrap_err();
    assert_eq!(e.code, ErrorCode::ProtocolFraming);
    assert_hidden(e.to_string().as_bytes(), &[COMMUNITY]);
}

#[test]
fn fixture_name_and_null_extent_are_observed_without_the_community() {
    let f = fields(FIXTURE);
    assert_eq!(f.dec_at("version"), 1);
    assert_eq!(f.dec_at("community_length"), 6);
    assert_eq!(f.dec_at("pdu_tag"), 0xa0);
    assert_eq!(f.str_at("pdu_type"), "get_request");
    assert_eq!(f.str_at("pdu_role"), "request");
    assert_eq!(f.dec_at("confirmed_class"), 1);
    assert_eq!(f.dec_at("request_id"), 1);
    assert_eq!(f.str_at("error_name"), "noError");
    let item = f.at("snmp_varbinds[0]");
    assert_eq!(item.str_at("oid"), "1.3.6.1.2.1.1.1.0");
    assert_eq!(item.dec_at("oid_start")..item.dec_at("oid_end"), 30..38);
    assert_eq!(item.str_at("value_type"), "null");
    assert_eq!(item.dec_at("value_start")..item.dec_at("value_end"), 40..40);
    assert!(!item.has("value"));
    let mut changed = FIXTURE.to_vec();
    changed[7..13].fill(0xab);
    assert_eq!(
        Snmp.decode(&changed).unwrap(),
        Snmp.decode(FIXTURE).unwrap()
    );
    for i in 0..FIXTURE.len() {
        assert_eq!(
            Snmp.decode(&FIXTURE[..i]).unwrap_err().code,
            ErrorCode::Truncated
        );
    }
}

#[test]
fn request_roles_and_error_controls_do_not_conflate_notifications_or_bulk() {
    for (tag, name, role, confirmed) in [
        (0xa1, "get_next_request", "request", 1),
        (0xa2, "response", "response", 0),
        (0xa3, "set_request", "request", 1),
        (0xa5, "get_bulk_request", "request", 1),
        (0xa6, "inform_request", "notification", 1),
        (0xa7, "trap_v2", "notification", 0),
        (0xa8, "report", "report", 0),
    ] {
        let f = fields(&message(1, &request(tag, CONTROL, &[])));
        assert_eq!(f.str_at("pdu_type"), name);
        assert_eq!(f.str_at("pdu_role"), role);
        assert_eq!(f.dec_at("confirmed_class"), confirmed);
        assert_eq!(f.has("error_status"), tag != 0xa5);
        assert_eq!(f.has("non_repeaters"), tag == 0xa5);
        assert!(f.array_at("snmp_varbinds").is_empty());
    }
    let b = message(
        1,
        &request(
            0xa5,
            "020480000000 020102 02047fffffff",
            &binding(OID, &[5, 0]),
        ),
    );
    let f = fields(&b);
    assert_eq!(f.str_at("request_id"), "-2147483648");
    assert_eq!(f.dec_at("non_repeaters"), 2);
    assert_eq!(f.dec_at("max_repetitions"), 2_147_483_647);
    assert_eq!(f.dec_at("varbind_count"), 1);
    assert!(!f.has("error_index"));
}

#[test]
fn response_errors_and_exceptions_keep_distinct_scopes() {
    let mut list = vec![];
    for tag in [0x80, 0x81, 0x82] {
        list.extend(binding(OID, &[tag, 0]));
    }
    let f = fields(&message(1, &request(0xa2, CONTROL, &list)));
    for (i, kind) in ["no_such_object", "no_such_instance", "end_of_mib_view"]
        .iter()
        .enumerate()
    {
        let item = &f.array_at("snmp_varbinds")[i];
        assert_eq!(item.str_at("value_type"), *kind);
        assert!(!item.has("value"));
    }
    assert_eq!(f.dec_at("error_status"), 0);
    let f = fields(&message(
        1,
        &request(0xa2, "0201ff 020112 020101", &binding(OID, &[5, 0])),
    ));
    assert_eq!(f.str_at("request_id"), "-1");
    assert_eq!(f.str_at("error_name"), "inconsistentName");
    assert_eq!(f.dec_at("error_index"), 1);
    let v1 = fields(&message(
        0,
        &request(0xa2, "020101 020102 020101", &binding(OID, &[5, 0])),
    ));
    assert_eq!(v1.str_at("error_name"), "noSuchName");
    let inconsistent = message(1, &request(0xa2, "020101 020100 020101", &[]));
    assert!(Snmp
        .decode(&inconsistent)
        .unwrap()
        .issues
        .contains(&"snmp_error_index_inconsistent_with_response"));
}

#[test]
fn signed_unsigned_values_and_long_form_lengths_preserve_exact_wire_values() {
    let examples = [
        ("020480000000", "integer", "-2147483648"),
        ("02047fffffff", "integer", "2147483647"),
        ("4004c0000202", "ip_address", "192.0.2.2"),
        ("410500ffffffff", "counter32", "4294967295"),
        ("420100", "gauge32_or_unsigned32", "0"),
        ("43020080", "time_ticks", "128"),
        (
            "460900ffffffffffffffff",
            "counter64",
            "18446744073709551615",
        ),
        ("0603883701", "object_identifier", "2.999.1"),
    ];
    let mut list = vec![];
    for (bytes, _, _) in examples {
        list.extend(binding(OID, &hex(bytes)));
    }
    let b = message(1, &request(0xa2, CONTROL, &list));
    assert_eq!(b[1], 0x81);
    let f = fields(&b);
    for (i, (bytes, kind, value)) in examples.into_iter().enumerate() {
        let item = &f.array_at("snmp_varbinds")[i];
        assert_eq!(item.str_at("value_type"), kind);
        assert_eq!(item.str_at("value"), value);
        let from = item.dec_at("value_tag_offset") as usize;
        let end = item.dec_at("value_end") as usize;
        assert_eq!(&b[from..end], hex(bytes));
    }
    // RFC 3417 allows more length octets than strictly required.
    let mut long = vec![0x30, 0x82, 0, FIXTURE[1]];
    long.extend_from_slice(&FIXTURE[2..]);
    assert_eq!(fields(&long).dec_at("snmp_varbinds[0].oid_start"), 32);
}

#[test]
fn oid_limits_apply_to_decoded_arcs_and_preserve_the_shared_ber_default() {
    let max = [hex("908080804f"), hex("8fffffff7f").repeat(126)].concat();
    assert_eq!(max.len(), 635);
    assert!(pcap_evidence_protocols::ber::oid(&max).is_err());
    let f = fields(&message(
        1,
        &request(0xa2, CONTROL, &binding(&max, &[5, 0])),
    ));
    let dotted = f.str_at("snmp_varbinds[0].oid");
    assert_eq!(dotted.split('.').count(), 128);
    assert_eq!(dotted, format!("2{}", ".4294967295".repeat(127)));
    for oid in [
        vec![],
        hex("80 00"),
        hex("2b 81"),
        hex("2b 80 01"),
        hex("9080808050"),
        hex("2b 9080808000"),
        [vec![43], vec![1; 127]].concat(),
        vec![255; 636],
    ] {
        malformed(&message(
            1,
            &request(0xa2, CONTROL, &binding(&oid, &[5, 0])),
        ));
        malformed(&response(&tlv(6, &oid)));
    }
}

#[test]
fn v1_trap_has_its_own_controls_and_application_types() {
    let b = message(
        0,
        &request(
            0xa4,
            "06072b06010401bf08 4004c0000201 020106 02012a 43050080000001",
            &binding(OID, &[0x41, 1, 7]),
        ),
    );
    let f = fields(&b);
    assert_eq!(f.str_at("enterprise_oid"), "1.3.6.1.4.1.8072");
    assert_eq!(f.str_at("agent_address"), "192.0.2.1");
    assert_eq!(f.dec_at("generic_trap"), 6);
    assert_eq!(f.dec_at("specific_trap"), 42);
    assert_eq!(f.dec_at("time_ticks"), 2_147_483_649);
    assert_eq!(f.str_at("snmp_varbinds[0].value"), "7");
    assert_eq!(f.str_at("pdu_type"), "trap_v1");
    assert!(!f.has("request_id") && !f.has("error_status"));
    for control in [
        "06012b 4004c0000201 020107 020100 430100",
        "06012b 4003c00002 020101 020100 430100",
        "06012b 4004c0000201 020101 020100 020100",
    ] {
        malformed(&message(0, &request(0xa4, control, &[])));
    }
}

#[test]
fn credentials_context_opaque_values_and_administrative_indexes_are_withheld() {
    let user = hex("2b 06 01 06 03 0f 01 02 02 01 02 00 04 6d61726b");
    let community = hex("2b 06 01 06 03 12 01 01 01 02 6d61726b");
    let list = [
        binding(OID, &tlv(4, b"string-marker")),
        binding(OID, &tlv(0x44, b"opaque-value")),
        binding(&user, &hex("02021abc")),
        binding(OID, &tlv(6, &community)),
    ]
    .concat();
    let b = v3(
        "02012a 020201e4 040105 020103",
        b"security-marker",
        &scope(&request(0xa3, CONTROL, &list)),
    );
    let f = fields(&b);
    for item in f.array_at("snmp_varbinds") {
        assert!(item.bool_at("value_withheld"));
        assert!(!item.has("value"));
    }
    assert!(f.bool_at("snmp_varbinds[2].oid_withheld"));
    assert!(!f.has("snmp_varbinds[2].oid"));
    let output = Snmp.decode(&b).unwrap().json().encode();
    assert_hidden(
        output.as_bytes(),
        &[
            b"engine-marker",
            b"context-marker",
            b"security-marker",
            b"string-marker",
            b"opaque-value",
        ],
    );
    assert!(!output.contains("109.97.114.107"));
    assert_eq!(f.dec_at("auth_flag"), 1);
    assert_eq!(f.dec_at("priv_flag"), 0);
    assert_eq!(f.dec_at("reportable_flag"), 1);
    assert_eq!(f.dec_at("message_id"), 42);
    assert_eq!(f.dec_at("message_max_size"), 484);
    assert_eq!(f.dec_at("security_model"), 3);
    assert_eq!(f.dec_at("context_engine_id_length"), 13);
    assert_eq!(f.dec_at("context_name_length"), 14);
    assert_eq!(f.dec_at("security_parameters_length"), 15);
}

#[test]
fn encrypted_scope_is_never_treated_as_a_pdu_even_when_plaintext_shaped() {
    let payload = scope(&request(
        0xa0,
        CONTROL,
        &binding(OID, &tlv(4, b"encrypted-marker")),
    ));
    let b = v3(
        "020101 020300ffff 040107 020103",
        b"security-marker",
        &tlv(4, &payload),
    );
    let d = decoded(&b);
    assert_eq!(d.str_at("support"), "metadata-only");
    assert_eq!(d.dec_at("fields.priv_flag"), 1);
    assert_eq!(d.dec_at("fields.auth_flag"), 1);
    assert_eq!(
        d.dec_at("fields.encrypted_pdu_length"),
        payload.len() as u64
    );
    assert!(!d.has("fields.snmp_varbinds") && !d.has("fields.pdu_tag"));
    let other = v3(
        "020101 020300ffff 040107 020103",
        b"another-private",
        &tlv(4, &vec![0xa0; payload.len()]),
    );
    let first = Snmp.decode(&b).unwrap();
    assert_eq!(first, Snmp.decode(&other).unwrap());
    assert_hidden(
        first.json().encode().as_bytes(),
        &[b"security-marker", b"encrypted-marker", &payload],
    );
}

#[test]
fn v3_flags_and_parameter_extent_control_the_visible_scoped_pdu() {
    let report = scope(&request(
        0xa8,
        CONTROL,
        &binding(&hex("2b 06 01 06 03 0f 01 01 02 00"), &[0x41, 1, 2]),
    ));
    let b = v3("02047fffffff 020201e4 040100 020103", &[], &report);
    let f = fields(&b);
    assert_eq!(f.dec_at("message_id"), 2_147_483_647);
    assert_eq!(f.dec_at("request_id"), 1);
    assert_eq!(f.str_at("pdu_role"), "report");
    assert_eq!(f.str_at("snmp_varbinds[0].oid"), "1.3.6.1.6.3.15.1.1.2.0");
    assert_eq!(f.str_at("snmp_varbinds[0].value"), "2");
    let reserved = v3("020101 020201e4 040184 020103", &[], &report);
    let d = Snmp.decode(&reserved).unwrap();
    assert!(d.issues.contains(&"snmpv3_reserved_flags_nonzero"));
    assert!(d.issues.contains(&"snmpv3_reportable_class_mismatch"));
    for invalid in [
        "0201ff 020201e4 040100 020103",
        "020101 020201e3 040100 020103",
        "020101 020201e4 040100 020100",
        "020101 020201e4 04020000 020103",
        "020101 020201e4 040102 020103",
        "020101 020201e4 040103 020103",
        "020101 020201e4 020100 020103",
        "020101 020201e4 040100",
    ] {
        malformed(&v3(invalid, &[], &report));
    }
    for broken in [
        hex("0400"),
        hex("3004 0400 0400"),
        hex("3006 020100 020100"),
    ] {
        malformed(&v3("020101 020201e4 040100 020103", &[], &broken));
    }
}

#[test]
fn malformed_versions_pdu_roles_and_control_integers_are_rejected() {
    for (version, tag) in [
        (0, 0xa5),
        (0, 0xa6),
        (0, 0xa7),
        (0, 0xa8),
        (1, 0xa4),
        (1, 0xa9),
        (2, 0xa0),
        (3, 0xa0),
    ] {
        malformed(&message(version, &request(tag, CONTROL, &[])));
    }
    for controls in [
        "0200 020100 020100",
        "02020001 020100 020100",
        "0202ffff 020100 020100",
        "02050080000000 020100 020100",
        "020101 0201ff 020100",
        "020101 020113 020100",
        "020101 020100 0201ff",
        "020101 040100 020100",
        "020101 020100",
        "020101 020100 020100 020100",
    ] {
        malformed(&message(1, &request(0xa2, controls, &[])));
    }
    malformed(&message(0, &request(0xa2, "020101 020106 020100", &[])));
    malformed(&message(1, &request(0xa5, "020101 0201ff 020101", &[])));
    malformed(&message(1, &request(0xa5, "020101 020101 0201ff", &[])));
}

#[test]
fn malformed_binding_shapes_and_widths_are_checked_before_projection() {
    for raw in [
        "0200",
        "02020001",
        "0202ffff",
        "050100",
        "800100",
        "810100",
        "820100",
        "4101ff",
        "4202007f",
        "43050100000000",
        "4609007fffffffffffffff",
        "4609010000000000000000",
        "4003010203",
        "40050102030405",
        "3000",
        "0000",
        "0101ff",
    ] {
        malformed(&response(&hex(raw)));
    }
    for raw in [
        "3000",
        "3003 06012b",
        "3005 04012b 0500",
        "3007 06012b 0500 0500",
    ] {
        malformed(&message(1, &request(0xa0, CONTROL, &hex(raw))));
    }
    for value in ["8000", "8100", "8200", "460101"] {
        malformed(&message(
            0,
            &request(0xa2, CONTROL, &binding(OID, &hex(value))),
        ));
    }
    // An inner declared extent cannot borrow bytes beyond its parent.
    let mut trailing = FIXTURE.to_vec();
    trailing[39] = 1;
    trailing.extend([0; 4]);
    assert!(Snmp.decode(&trailing).is_err());
    let mut indefinite = FIXTURE.to_vec();
    indefinite[1] = 128;
    indefinite.extend([0; 2]);
    assert_eq!(
        Snmp.decode(&indefinite).unwrap_err().code,
        ErrorCode::UnsupportedTransport
    );
}

#[test]
fn binding_count_and_output_budget_are_independent_of_control_counts() {
    let item = binding(&[43], &[5, 0]);
    let max = message(
        1,
        &request(0xa5, "020101 02047fffffff 02047fffffff", &item.repeat(256)),
    );
    let f = fields(&max);
    assert_eq!(f.array_at("snmp_varbinds").len(), 256);
    assert_eq!(f.dec_at("snmp_varbinds[255].ordinal"), 255);
    assert_eq!(
        Snmp.decode(&max)
            .unwrap()
            .json()
            .encode_bounded(8192)
            .unwrap_err()
            .code,
        ErrorCode::LimitExceeded
    );
    let extra = message(1, &request(0xa5, CONTROL, &item.repeat(257)));
    let error = Snmp.decode(&extra).unwrap_err();
    assert_eq!(error.code, ErrorCode::ProtocolFraming);
    assert_eq!(error.field, "snmp_varbinds");
}

fn packet(data: &[u8]) -> Vec<u8> {
    let src = [192, 0, 2, 1];
    let dst = [192, 0, 2, 2];
    let udp = Udp::new(12000, 12001).datagram_ipv4(src, dst, data);
    Ethernet::new(ETHERTYPE_IPV4).frame(&Ipv4::new(src, dst, 17).packet(&udp))
}

#[test]
fn datagrams_larger_than_the_probe_still_decode_the_final_binding() {
    let bindings = [
        binding(OID, &tlv(4, &[b'X'; 4096])),
        binding(&hex("2b06010201010300"), &hex("4303010203")),
    ]
    .concat();
    let pdu = request(0xa2, CONTROL, &bindings);
    let bodies = [
        message(0, &pdu),
        message(1, &pdu),
        v3("020101 020300ffff 040100 020103", &[], &scope(&pdu)),
    ];
    let config = StreamConfig {
        max_detectors: 64,
        max_source_bytes: 16 * 1024,
        window_packets: 4,
        max_plugin_events: 16,
        max_event_bytes: 64 * 1024,
        ..StreamConfig::default()
    };
    assert!(bodies.iter().all(|b| b.len() > config.max_probe_bytes));
    let source = capture(&bodies.each_ref().map(|b| packet(b)));
    let registry = registry::registry(&config, "it-full").unwrap();
    let output = ByteBudget {
        inner: Vec::new(),
        remaining: 128 * 1024,
    };
    let mut sink = NdjsonSink::new(output, "snmp", config.max_event_bytes).unwrap();
    analyze_reader(source.as_slice(), config, &registry, &mut sink).unwrap();
    let result = sink.finish().unwrap().inner;
    assert_hidden(&result, &[COMMUNITY, b"context-marker", &[b'X'; 32]]);
    let rows = json::lines(result);
    let messages = json::where_str(&rows, "event.data.protocol", "snmp");
    assert_eq!(messages.len(), bodies.len());
    for (event, body) in messages.iter().zip(&bodies) {
        assert_eq!(event.at("event.data"), &decoded(body));
        assert_eq!(
            event.dec_at("event.data.fields.snmp_varbinds[1].value"),
            0x010203
        );
    }
}

#[test]
fn a_prefix_candidate_requires_a_supported_envelope_and_never_overrides_full_validation() {
    let detect = |prefix: &[u8], transport| {
        FramingPlugin(Snmp).detect(&ProbeInput {
            source_port: 12000,
            destination_port: 12001,
            transport,
            prefix,
        })
    };
    let candidate = |b: &[u8]| matches!(detect(b, ProbeTransport::Udp), ProbeResult::Match { .. });
    let body = response(&tlv(4, &[0; 4096]));
    assert!(candidate(&body[..64]));
    assert_eq!(
        detect(&body[..64], ProbeTransport::Tcp),
        ProbeResult::NoMatch
    );
    // Definite four-octet length, with leading zeroes as permitted by BER.
    let long = [&[0x30, 0x84, 0, 0][..], &body[2..64]].concat();
    assert!(candidate(&long));
    for bytes in [
        hex("30 82 1000 020102 0400 a2"),
        hex("30 82 1000 020101 0500 a2"),
        hex("30 82 1000 020103 3000 0400"),
        hex("30 84 00010000 020101 0400 a2"),
        hex("30 80 020101 0400 a2"),
    ] {
        assert!(!candidate(&bytes));
    }
    let mut invalid = FIXTURE.to_vec();
    invalid[39] = 1;
    assert!(!candidate(&invalid));
    assert!(candidate(FIXTURE));
}

#[test]
fn product_profiles_keep_packet_ranges_and_omit_private_bytes() {
    let b = message(
        1,
        &request(
            0xa2,
            CONTROL,
            &[
                binding(OID, &tlv(4, b"string-marker")),
                binding(&hex("2b06010201010300"), &hex("4303010203")),
            ]
            .concat(),
        ),
    );
    let encrypted = v3(
        "020101 020201e4 040103 020103",
        b"security-marker",
        &tlv(4, b"encrypted-marker"),
    );
    let source = capture(&[packet(&b), packet(&encrypted)]);
    let markers: &[&[u8]] = &[
        COMMUNITY,
        b"string-marker",
        b"security-marker",
        b"encrypted-marker",
    ];
    for profile in ["it-full", "ics-full"] {
        let result = super::bounded_events::analyze(&source, profile, EventFormat::Ndjson);
        assert_hidden(&result, markers);
        let rows = json::lines(&result);
        let msgs = json::where_str(&rows, "event.data.protocol", "snmp");
        assert_eq!(msgs.len(), 2);
        for (i, body) in [&b, &encrypted].into_iter().enumerate() {
            let event = msgs[i].at("event");
            assert_eq!(event.at("data"), &decoded(body));
            assert_eq!(
                event.str_at("evidence.reconstructed_sha256"),
                sha256::hex(body)
            );
            assert!(event.at("stream_range").is_null());
        }
        let msg = msgs[0].at("event");
        let span = msg.at("evidence.spans[0]");
        let at = (span.dec_at("record_offset") + 16 + span.dec_at("packet_start")) as usize;
        let ticks = msg.at("data.fields.snmp_varbinds[1]");
        let range =
            at + ticks.dec_at("value_start") as usize..at + ticks.dec_at("value_end") as usize;
        assert_eq!(&source[range], &[1, 2, 3]);
        assert_eq!(ticks.dec_at("value"), 0x010203);
        #[cfg(feature = "binary")]
        {
            let tlv = super::bounded_events::analyze(&source, profile, EventFormat::Tlv);
            assert_hidden(&tlv, markers);
            assert!(tlv.windows(13).any(|s| s == b"snmp_varbinds"));
        }
    }
}

#[test]
fn extra_datagram_bytes_remain_a_separate_issue() {
    let data = [FIXTURE, FIXTURE].concat();
    assert_eq!(Snmp.decode(&data).unwrap(), Snmp.decode(FIXTURE).unwrap());
    let source = capture(&[packet(&data)]);
    let rows = json::lines(super::bounded_events::analyze(
        &source,
        "it-full",
        EventFormat::Ndjson,
    ));
    assert_eq!(
        json::where_str(&rows, "event.data.protocol", "snmp").len(),
        1
    );
    let issues = json::where_str(
        &rows,
        "event.data.reason",
        "trailing_datagram_bytes_not_interpreted",
    );
    assert_eq!(issues.len(), 1);
    assert_eq!(
        issues[0].dec_at("event.evidence.spans[0].packet_start"),
        42 + FIXTURE.len() as u64
    );
}

#[test]
fn inform_and_v2_trap_prefixes_check_names_types_and_order() {
    let ticks = binding(&hex("2b06010201010300"), &hex("43012a"));
    let notification = binding(&hex("2b060106030101040100"), &hex("06092b0601060301010501"));
    for tag in [0xa6, 0xa7] {
        let b = message(
            1,
            &request(tag, CONTROL, &[&ticks[..], &notification].concat()),
        );
        let f = fields(&b);
        assert_eq!(
            f.str_at("snmp_varbinds[0].notification_field"),
            "sysUpTime.0"
        );
        assert_eq!(
            f.str_at("snmp_varbinds[1].notification_field"),
            "snmpTrapOID.0"
        );
        assert_eq!(f.str_at("snmp_varbinds[1].value"), "1.3.6.1.6.3.1.1.5.1");
        assert_eq!(f.dec_at("confirmed_class"), u64::from(tag == 0xa6));
        for malformed_prefix in [
            &ticks[..],
            &[&notification[..], &ticks].concat(),
            &[&ticks[..], &ticks].concat(),
        ] {
            let b = message(1, &request(tag, CONTROL, malformed_prefix));
            assert!(Snmp
                .decode(&b)
                .unwrap()
                .issues
                .contains(&"snmp_notification_prefix_incomplete_or_invalid"));
        }
    }
}
