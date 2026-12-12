use pcap_evidence_core::ErrorCode;
use pcap_evidence_product::protocols::Protocol;
use pcap_evidence_protocols::mqtt::Direction;
use pcap_evidence_testkit::{hex::decode as hex, json};

#[test]
fn mqtt_connect_edges_and_payload_omission() {
    let b = include_bytes!("../fixtures/mqtt.bin");
    for n in 0..b.len() {
        assert_eq!(
            Protocol::Mqtt.decode(&b[..n]).unwrap_err().code,
            ErrorCode::Truncated
        );
    }
    let r = Protocol::Mqtt.decode(b).unwrap().json().encode();
    assert!(!r.contains("test"));
    let r = json::document(r);
    assert_eq!(r.str_at("fields.protocol_level"), "4");
    assert_eq!(r.str_at("fields.keep_alive_seconds"), "60");
    let mut d = Direction::default();
    let mut with_will = b.to_vec();
    with_will[9] = 6;
    with_will.extend(hex("0003 612f62 0006 6f7061717565"));
    with_will[1] = (with_will.len() - 2) as u8;
    let result = d.decode(&with_will).unwrap();
    assert!(!format!("{result:?}").contains("opaque"));
    assert!(d.decode(b).is_err());
    let mut invalid = b.to_vec();
    for (offset, value) in [(8, 3), (9, 1), (9, 0x18), (9, 32), (9, 4), (13, 5), (15, 0)] {
        invalid[offset] = value;
        assert!(Protocol::Mqtt.decode(&invalid).is_err(), "{offset} {value}");
        invalid[offset] = b[offset];
    }
}

#[test]
fn mqtt_v5_properties_and_variable_length_never_consume_a_sibling() {
    let mut d = Direction::default();
    let mut wire =
        hex("10 14 0004 4d515454 05 02 0000 03 21000a 0004 74657374 32 09 0002 6162 0001 00 6666");
    let first = d.decode(&wire).unwrap();
    assert_eq!(first.consumed, 22);
    assert_eq!(
        first
            .fields
            .iter()
            .find(|f| f.name == "property_bytes")
            .unwrap()
            .value
            .encode(),
        "\"3\""
    );
    let second = d.decode(&wire[first.consumed..]).unwrap();
    assert_eq!(second.consumed, 11);
    assert_eq!(
        second
            .fields
            .iter()
            .find(|f| f.name == "payload_bytes")
            .unwrap()
            .value
            .encode(),
        "\"2\""
    );
    wire[12] = 0x7f;
    assert!(Protocol::Mqtt.decode(&wire).is_err());
    let mut long = hex("30 8001 0001 61 00");
    long.resize(131, 0x41);
    assert_eq!(d.decode(&long).unwrap().consumed, 131);
    for bytes in [
        "30 8000",
        "30 ffffffff00",
        "30 808004",
        "c1 00",
        "c0 0100",
        "40020000",
        "300300012b",
        "3803000161",
        "20020105",
        "3600",
        "100100",
    ] {
        assert!(Protocol::Mqtt.decode(&hex(bytes)).is_err(), "{bytes}");
    }
}

#[test]
fn mqtt_reply_code_and_filter_counts_respect_the_profile() {
    let mut d = Direction::default();
    d.decode(&hex("20 02 0000")).unwrap();
    assert!(d.decode(&hex("20 02 0000")).is_err());
    assert!(d.decode(&hex("90 03 0001 03")).is_err());
    assert!(d.decode(&hex("90 02 0001")).is_err());
    let results = d.decode(&hex("90 06 0001 00010280")).unwrap();
    assert_eq!(
        results
            .fields
            .iter()
            .find(|f| f.name == "result_codes")
            .unwrap()
            .value
            .encode(),
        "[0,1,2,128]"
    );
    let mut client = Direction::default();
    client
        .decode(include_bytes!("../fixtures/mqtt.bin"))
        .unwrap();
    for count in [128, 129] {
        let size = 2 + count * 4;
        let mut packet = vec![0x82, 0x80 | (size % 128) as u8, (size / 128) as u8, 0, 1];
        packet.extend([0, 1, b'a', 0].repeat(count));
        assert_eq!(client.decode(&packet).is_ok(), count == 128);
    }
    for invalid in [
        "82 06 0001 000161 03",
        "82 07 0001 00026123 00",
        "82 08 0001 0003232f61 00",
        "82 02 0001",
    ] {
        assert!(client.decode(&hex(invalid)).is_err(), "{invalid}");
    }
}

#[test]
fn a_publish_crossing_the_probe_needs_both_topic_evidence_and_service_port() {
    use pcap_evidence_product::output::EventFormat;
    use pcap_evidence_testkit::{
        packet::{Ethernet, Ipv4, Tcp, ETHERTYPE_IPV4},
        tiny_capture,
    };
    let mut wire = hex("30 8020 0002 6162");
    wire.resize(4099, 0x31);
    for (port, valid_topic, expected) in [(1883, true, 1), (2000, true, 0), (1883, false, 0)] {
        wire[6] = if valid_topic { b'b' } else { b'#' };
        let (src, dst) = ([192, 0, 2, 1], [192, 0, 2, 2]);
        let packets = [
            (0, 2, &[][..]),
            (1, 0x18, &wire[..3000]),
            (3001, 0x18, &wire[3000..]),
        ]
        .map(|(sequence, flags, data)| {
            let b = Tcp {
                sequence,
                flags,
                ..Tcp::new(40001, port)
            }
            .segment_ipv4(src, dst, data);
            Ethernet::new(ETHERTYPE_IPV4).frame(&Ipv4::new(src, dst, 6).packet(&b))
        });
        let output = super::bounded_events::analyze(
            &tiny_capture::capture(&packets),
            "it-full",
            EventFormat::Ndjson,
        );
        let rows = json::lines(&output);
        let messages = json::where_str(&rows, "event.data.protocol", "mqtt");
        assert_eq!(messages.len(), expected);
        if expected == 1 {
            assert_eq!(messages[0].dec_at("event.data.consumed"), 4099);
            assert_eq!(messages[0].array_at("event.evidence.spans").len(), 2);
        }
    }
}

#[test]
fn connect_report_is_independent_of_optional_values() {
    let report = |marker: &[u8]| {
        let mut wire = include_bytes!("../fixtures/mqtt.bin").to_vec();
        wire[9] = 0xc6;
        wire.extend(hex("0003 612f62"));
        for _ in 0..3 {
            wire.extend_from_slice(&(marker.len() as u16).to_be_bytes());
            wire.extend_from_slice(marker);
        }
        wire[1] = (wire.len() - 2) as u8;
        let decoded = Protocol::Mqtt.decode(&wire).unwrap();
        assert_eq!(decoded.consumed, wire.len());
        assert_eq!(decoded.json(), decoded.clone().into_json());
        decoded.into_json().encode()
    };
    let view = report(b"opaque");
    assert_eq!(view, report(b"second"));
    assert!(!view.contains("opaque") && !view.contains("6f7061717565"));
    assert_eq!(json::document(view).str_at("fields.will_present"), "1");
}
