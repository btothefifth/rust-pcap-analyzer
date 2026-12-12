//! Small MQTT 5.0 wire witnesses based on OASIS §2.2.2 and §3.
use pcap_evidence_core::ErrorCode;
use pcap_evidence_product::{
    output::EventFormat,
    protocols::{Frame, Protocol},
};
use pcap_evidence_protocols::mqtt::Direction;
use pcap_evidence_testkit::{
    hex::decode as hex,
    json,
    tiny_capture::{capture, tcp},
};

const CONNECT: &str = "0004 4d515454 05 02 0000";

// These synthetic sections fit in at most two variable-byte length octets.
fn prefixed(bytes: &[u8]) -> Vec<u8> {
    let n = bytes.len();
    assert!(n < 16384);
    let mut out = if n < 128 {
        vec![n as u8]
    } else {
        vec![0x80 | (n & 127) as u8, (n >> 7) as u8]
    };
    out.extend(bytes);
    out
}

fn packet(header: u8, before: &str, properties: &[u8], after: &[u8]) -> Vec<u8> {
    let mut body = hex(before);
    body.extend(prefixed(properties));
    body.extend(after);
    let mut out = vec![header];
    out.extend(prefixed(&body));
    out
}

fn client() -> Direction {
    let mut d = Direction::default();
    d.decode(&packet(0x10, CONNECT, &[], &hex("0001 61")))
        .unwrap();
    d
}

fn server() -> Direction {
    let mut d = Direction::default();
    d.decode(&hex("20 03 0000 00")).unwrap();
    d
}

fn field(frame: &Frame, name: &str) -> json::Value {
    json::document(
        frame
            .fields
            .iter()
            .find(|f| f.name == name)
            .unwrap()
            .value
            .encode(),
    )
}

fn rejected(d: &mut Direction, packet: &[u8]) {
    let err = d.decode(packet).unwrap_err();
    assert_eq!(err.code, ErrorCode::ProtocolFraming, "{packet:x?}");
}

#[test]
fn connect_and_will_properties_are_independent_ordered_and_private() {
    let report = |marker: &str| {
        let props = hex(&format!(
            "11 ffffffff 21 00ff 22 0000 27 00010000 17 00 19 01
             16 0002 {marker} 15 0002 {marker} 26 0002 {marker} 0002 {marker}"
        ));
        let will = hex(&format!(
            "18 0000003c 01 00 02 00000000 03 0002 {marker}
             08 0002 {marker} 09 0002 {marker} 26 0002 {marker} 0002 {marker}"
        ));
        let mut payload = hex(&format!("0002 {marker}"));
        payload.extend(prefixed(&will));
        payload.extend(hex(&format!(
            "0002 {marker} 0002 {marker} 0002 {marker} 0002 {marker}"
        )));
        let wire = packet(0x10, "0004 4d515454 05 c6 0000", &props, &payload);
        let decoded = Protocol::Mqtt.decode(&wire).unwrap();
        assert_eq!(decoded.consumed, wire.len());
        let data = json::document(decoded.json().encode());
        assert_eq!(data.str_at("decoder_version"), "product-framing/3");
        for (field, length, start, bytes) in [
            ("mqtt_properties", "property_bytes", 12, &props),
            (
                "mqtt_will_properties",
                "will_property_bytes",
                17 + props.len(),
                &will,
            ),
        ] {
            assert_eq!(data.dec_at(&format!("fields.{length}")), bytes.len() as u64);
            let range = decoded.fields.iter().find(|f| f.name == field).unwrap();
            assert_eq!((range.start, range.end), (start, start + 1 + bytes.len()));
            let mut cursor = start + 1;
            for entry in data.array_at(&format!("fields.{field}")) {
                assert_eq!(entry.dec_at("start"), cursor as u64);
                assert_eq!(entry.u64_at("id"), u64::from(wire[cursor]));
                cursor = entry.dec_at("end") as usize;
                if matches!(
                    entry.str_at("type"),
                    "binary_data" | "utf8_string" | "utf8_string_pair"
                ) {
                    assert!(entry.at("value").is_null());
                }
            }
            assert_eq!(cursor, range.end);
        }
        assert_eq!(
            data.u64_at("fields.mqtt_properties[0].value"),
            u64::from(u32::MAX)
        );
        assert_eq!(data.u64_at("fields.mqtt_properties[1].value"), 255);
        assert_eq!(data.u64_at("fields.mqtt_properties[2].value"), 0);
        assert_eq!(data.u64_at("fields.mqtt_properties[3].value"), 65536);
        assert_eq!(
            data.str_at("fields.mqtt_will_properties[0].name"),
            "will_delay_interval"
        );
        assert_eq!(data.u64_at("fields.mqtt_will_properties[0].value"), 60);
        decoded
    };
    assert_eq!(report("6162"), report("6364"));
}

#[test]
fn connack_and_publish_expose_integers_but_keep_text_and_binary_private() {
    let mut d = Direction::default();
    let connack = packet(
        0x20,
        "0000",
        &hex("12 0001 78 13 0000 1a 0001 79 1f 0000
         24 01 25 00 28 01 29 01 2a 00"),
        &[],
    );
    let frame = d.decode(&connack).unwrap();
    let values = field(&frame, "mqtt_properties");
    assert_eq!(values.str_at("[0].name"), "assigned_client_identifier");
    assert!(values.at("[0].value").is_null());
    assert_eq!(values.u64_at("[1].value"), 0);
    assert_eq!(values.str_at("[4].name"), "maximum_qos");
    assert_eq!(values.u64_at("[4].value"), 1);
    let publish = |marker: &str| {
        let props = hex(&format!(
            "0b 01 26 0002 {marker} 0002 {marker} 0b 8001 0b ffffff7f
             26 0002 {marker} 0002 {marker} 09 0002 ffff 03 0002 {marker}"
        ));
        packet(0x32, "0001 61 1234", &props, &hex(marker))
    };
    let frame = d.decode(&publish("7478")).unwrap();
    assert_eq!(frame, d.decode(&publish("7579")).unwrap());
    assert_eq!(field(&frame, "payload_bytes"), json::dec(2));
    let values = field(&frame, "mqtt_properties");
    assert_eq!(values.str_at("[0].type"), "variable_byte_integer");
    assert_eq!(values.u64_at("[0].value"), 1);
    assert_eq!(values.u64_at("[2].value"), 128);
    assert_eq!(values.u64_at("[3].value"), 268435455);
    assert_eq!(values.str_at("[4].type"), "utf8_string_pair");
    assert!(values.at("[5].value").is_null());
    rejected(&mut client(), &publish("7478"));
}

#[test]
fn topic_alias_needs_a_version_and_a_nonzero_property_in_this_publish() {
    let wire = hex("30 06 0000 03 23 0009");
    let mut d = client();
    let frame = d.decode(&wire).unwrap();
    assert_eq!(frame.issues, ["topic_alias_not_resolved"]);
    assert_eq!(field(&frame, "mqtt_properties").u64_at("[0].value"), 9);
    assert!(!frame.fields.iter().any(|f| f.name == "topic_sha256"));
    rejected(&mut d, &hex("30 03 0000 00"));
    rejected(&mut d, &hex("30 06 0000 03 23 0000"));
    let mut unknown = Direction::default();
    rejected(&mut unknown, &wire);
    let opaque = unknown.decode(&hex("30 07 0001 61 03 23 0009")).unwrap();
    assert_eq!(opaque.issues, ["mqtt_version_dependent_tail_opaque"]);
    assert!(!opaque.fields.iter().any(|f| f.name == "mqtt_properties"));
    unknown
        .decode(include_bytes!("../fixtures/mqtt.bin"))
        .unwrap();
    rejected(&mut unknown, &wire);
}

#[test]
fn misplaced_duplicate_or_invalid_properties_never_commit_a_declaration() {
    let mut d = Direction::default();
    for props in [
        "00",
        "80 01",
        "ff ff ff 7f",
        "a1 00 0001",
        "23 0001",
        "18 00000000",
        "21 0001 21 0002",
        "17 02",
        "19 ff",
        "21 0000",
        "27 00000000",
        "26 0001 ff 0000",
        "26 0000 0001 00",
        "26 0000",
        "16 0000",
        "15 0001 ff",
    ] {
        rejected(&mut d, &packet(0x10, CONNECT, &hex(props), &hex("0001 61")));
    }
    for props in [
        "24 02",
        "25 02",
        "28 02",
        "29 02",
        "2a 02",
        "19 01",
        "12 0001 00",
        "13 0001 13 0001",
    ] {
        rejected(&mut d, &packet(0x20, "0000", &hex(props), &[]));
    }
    for props in [
        "21 0001",
        "23 0001",
        "0b 01",
        "18 00000001 18 00000002",
        "08 0001 23",
    ] {
        let mut body = hex("0001 61");
        body.extend(prefixed(&hex(props)));
        body.extend(hex("0001 62 0000"));
        rejected(
            &mut d,
            &packet(0x10, "0004 4d515454 05 06 0000", &[], &body),
        );
    }
    rejected(
        &mut d,
        &packet(
            0x10,
            "0004 4d515454 05 82 0000",
            &[],
            &hex("0001 61 0001 ff"),
        ),
    );
    d.decode(&hex("20 03 0000 00")).unwrap();
    for props in [
        "01 02",
        "08 0000",
        "08 0001 2b",
        "03 0001 ff",
        "0b 00",
        "0b 8100",
        "0b 80808080 01",
        "23 0001 23 0002",
        "01 00 01 01",
        "11 00000000",
    ] {
        rejected(&mut d, &packet(0x30, "0001 61", &hex(props), &[]));
    }
}

#[test]
fn declared_property_end_precedes_payload_and_sibling_even_on_error() {
    let mut d = server();
    for truncated in [
        "23 00",
        "01",
        "02 000000",
        "0b 80",
        "03 0003 61",
        "26 0000 0002 61",
        "09 0004 61",
    ] {
        let mut wire = packet(0x30, "0001 61", &hex(truncated), b"abcd");
        wire.extend(hex("d000"));
        rejected(&mut d, &wire);
    }
    rejected(&mut d, &hex("30 05 0001 61 8000"));
    rejected(&mut d, &hex("30 07 0001 61 04 23 0001 d000"));
    let good = hex("30 07 0001 61 03 23 0001");
    for n in 0..good.len() {
        assert_eq!(d.decode(&good[..n]).unwrap_err().code, ErrorCode::Truncated);
    }
    let wire = [good.clone(), hex("d000")].concat();
    assert_eq!(d.decode(&wire).unwrap().consumed, good.len());
    assert_eq!(d.decode(&wire[good.len()..]).unwrap().consumed, 2);
}

#[test]
fn property_contexts_cover_subscription_and_reply_packets() {
    let mut d = client();
    let subscribe = |p: &str| packet(0x82, "0001", &hex(p), &hex("0001 61 01"));
    let frame = d.decode(&subscribe("0b 8001")).unwrap();
    assert_eq!(field(&frame, "mqtt_properties").u64_at("[0].value"), 128);
    rejected(&mut d, &subscribe("0b 01 0b 02"));
    rejected(&mut d, &subscribe("0b 00"));
    rejected(
        &mut d,
        &packet(0xa2, "0001", &hex("0b 01"), &hex("0001 61")),
    );
    d.decode(&packet(0xa2, "0001", &hex("26 0000 0000"), &hex("0001 61")))
        .unwrap();
    for (header, before, after) in [
        (0x40, "0001 00", ""),
        (0x50, "0001 00", ""),
        (0x62, "0001 00", ""),
        (0x70, "0001 00", ""),
        (0x90, "0001", "01"),
        (0xb0, "0001", "00"),
        (0xe0, "00", ""),
    ] {
        let mut reply = server();
        let wire = |props: &str| packet(header, before, &hex(props), &hex(after));
        let frame = reply.decode(&wire("1f 0000 26 0000 0000")).unwrap();
        assert_eq!(
            field(&frame, "mqtt_properties").str_at("[0].name"),
            "reason_string"
        );
        rejected(&mut reply, &wire("1f 0000 1f 0000"));
        rejected(&mut reply, &wire("11 00000000"));
    }
    for short in ["40 02 0001", "40 03 0001 00", "e0 00", "e0 01 00"] {
        let frame = d.decode(&hex(short)).unwrap();
        assert!(!frame.fields.iter().any(|f| f.name == "mqtt_properties"));
    }
    d.decode(&packet(0xe0, "00", &hex("11 00000000"), &[]))
        .unwrap();
    let auth = |props: &str| packet(0xf0, "18", &hex(props), &[]);
    let frame = d.decode(&auth("15 0001 61 16 0001 ff")).unwrap();
    assert_eq!(frame, d.decode(&auth("15 0001 62 16 0001 00")).unwrap());
    rejected(&mut d, &auth("16 0000"));
    rejected(&mut d, &auth("15 0000 15 0000"));
}

#[test]
fn repeated_properties_are_bounded_before_projection() {
    let mut d = client();
    let packet_with = |count| packet(0x30, "0001 61", &hex("26 0000 0000").repeat(count), &[]);
    let frame = d.decode(&packet_with(128)).unwrap();
    let items = field(&frame, "mqtt_properties");
    assert_eq!(items.array_at("").len(), 128);
    assert_eq!(items.dec_at("[0].start"), 8);
    assert_eq!(items.dec_at("[127].end"), frame.consumed as u64);
    let error = d.decode(&packet_with(129)).unwrap_err();
    assert_eq!(error.code, ErrorCode::ProtocolFraming);
    assert_eq!(error.field, "mqtt_properties");
}

#[test]
fn split_property_ranges_stay_message_relative_in_product_events() {
    let initial = packet(0x10, CONNECT, &[], &hex("0001 61"));
    let publish = packet(0x30, "0001 61", &hex("02 0000002a"), b"x");
    let first = [&initial[..], &publish[..8]].concat();
    let source = capture(&[
        tcp(false, 100, 0, 2, &[]),
        tcp(false, 101, 0, 0x18, &first),
        tcp(false, 101 + first.len() as u32, 0, 0x18, &publish[8..]),
    ]);
    let rows = json::lines(super::bounded_events::analyze(
        &source,
        "it-full",
        EventFormat::Ndjson,
    ));
    let messages = json::where_str(&rows, "event.data.protocol", "mqtt");
    assert_eq!(messages.len(), 2);
    let event = messages[1].at("event");
    assert_eq!(event.dec_at("stream_range.start"), initial.len() as u64);
    assert_eq!(event.array_at("evidence.spans").len(), 2);
    let entry = event.at("data.fields.mqtt_properties[0]");
    assert_eq!(entry.dec_at("start"), 6);
    assert_eq!(entry.dec_at("end"), 11);
    assert_eq!(entry.u64_at("value"), 42);
    assert_eq!(event.dec_at("data.fields.payload_bytes"), 1);
}

#[test]
fn connack_reason_codes_and_direction_are_bound_to_the_declared_sender() {
    let mut peer = Direction::default();
    rejected(&mut peer, &hex("20 03 0001 00"));
    rejected(&mut peer, &hex("20 03 008b 00"));
    peer.decode(&hex("20 03 0000 00")).unwrap();
    for wire in [
        "82 07 0001 00 0001 61 01",
        "a2 06 0001 00 0001 61",
        "c0 00",
        "e0 01 04",
    ] {
        rejected(&mut peer, &hex(wire));
    }
    peer.decode(&hex("d0 00")).unwrap();
    let mut source = client();
    for wire in ["90 04 0001 00 01", "b0 04 0001 00 00", "d0 00", "e0 01 9c"] {
        rejected(&mut source, &hex(wire));
    }
    source.decode(&hex("c0 00")).unwrap();
}

#[test]
fn version_five_checks_each_reply_code_before_preserving_state() {
    for (header, good, wrong) in [
        (0x40, 0x10, 0x92),
        (0x50, 0x97, 0x11),
        (0x62, 0x92, 0x10),
        (0x70, 0x92, 0x10),
        (0x90, 0xa2, 0x11),
        (0xb0, 0x11, 0xa1),
    ] {
        let mut wire = if header >= 0x90 {
            vec![header, 4, 0, 1, 0, wrong]
        } else {
            vec![header, 3, 0, 1, wrong]
        };
        let mut d = server();
        rejected(&mut d, &wire);
        *wire.last_mut().unwrap() = good;
        d.decode(&wire).unwrap();
    }
    let reference = hex("1c 0001 78");
    rejected(
        &mut Direction::default(),
        &packet(0x20, "0000", &reference, &[]),
    );
    for reason in ["009c", "009d"] {
        Direction::default()
            .decode(&packet(0x20, reason, &reference, &[]))
            .unwrap();
    }
    rejected(&mut server(), &hex("f0 02 80 00"));
}

#[test]
fn shared_filters_require_a_group_and_forbid_no_local() {
    let mut sender = client();
    for (filter, opts, accepted) in [
        ("$share//a", 0, false),
        ("$share/g", 0, false),
        ("$share/+/a", 0, false),
        ("$share/g/", 0, false),
        ("$share/g/a", 4, false),
        ("$share/g/+", 1, true),
        ("$share/g//a", 0, true),
        ("ordinary", 4, true),
    ] {
        let mut payload = (filter.len() as u16).to_be_bytes().to_vec();
        payload.extend(filter.as_bytes());
        payload.push(opts);
        let wire = packet(0x82, "0001", &[], &payload);
        assert_eq!(sender.decode(&wire).is_ok(), accepted, "{filter} {opts}");
    }
}

#[test]
fn implicit_auth_success_obeys_the_same_direction_as_explicit_success() {
    for packet in ["f0 00", "f0 06 00 04 15 0001 78"] {
        rejected(&mut client(), &hex(packet));
        let msg = server().decode(&hex(packet)).unwrap();
        assert_eq!(
            msg.fields.iter().any(|f| f.name == "reason_code"),
            packet != "f0 00"
        );
    }
}
