//! Synthetic legacy MS/TP witnesses. Literal CRCs computed independently
//! with MSB-first division, reversing octets for the link transmission order.
use super::bounded_events::analyze;
use pcap_evidence_core::{
    provenance::{EvidenceBytes, PacketId},
    ErrorCode, Result,
};
use pcap_evidence_product::{
    deep::{self, Context, Limits, Report, Status},
    output::EventFormat,
    protocols::Protocol::BacnetMstp,
};
use pcap_evidence_testkit::{capture::Pcap, hex::decode as hex, json, sha256};

const WHO_IS: &str = "55ff 06 ff 02 0004 2a 0100 1008 bcf9";
const READ: &str = "55ff 05 01 02 000d 22 0104 0003070c 0c00000001 1955 3ec5";
const ACK: &str = "55ff 06 01 02 0013 a1 0100 30070c 0c00000001 1955 3e 444239999a 3f 7574";

fn depth(b: &[u8], limits: &Limits) -> Result<Report> {
    let id = PacketId {
        capture: [7; 32],
        frame: 9,
        record_offset: 203,
    };
    deep::decode(
        "bacnet_mstp",
        &EvidenceBytes::from_packet(b, id, 12),
        &Context::default(),
        limits,
    )
}

fn accepted(b: &[u8]) -> (json::Value, Report) {
    let d = BacnetMstp.decode(b).unwrap();
    let r = depth(b, &Limits::default()).unwrap();
    assert_eq!(r.protocol, "bacnet_mstp");
    assert_eq!(d.consumed, b.len());
    assert_eq!(r.evidence.data(), b);
    for f in &r.fields {
        let name = match f.name.as_str() {
            "service_tags" => continue,
            "property_id" => "property_identifier",
            "device_instance" => "object_instance",
            "device_low" => "device_instance_low",
            "device_high" => "device_instance_high",
            "max_apdu" => "maximum_apdu",
            "array_index" => "property_array_index",
            "priority" => "write_priority",
            name => name,
        };
        let other = d
            .fields
            .iter()
            .find(|other| other.name == name)
            .unwrap_or_else(|| panic!("missing product field {name}"));
        assert_eq!(other.value, f.value, "{}", f.name);
        assert_eq!(other.start..other.end, f.range, "{}", f.name);
    }
    let v = json::document(d.json().encode());
    assert!(!v.bool_at("endpoint_behavior_established"));
    assert!(!json::document(r.encode().unwrap()).bool_at("device_effect_established"));
    (v, r)
}

fn rejected(b: &[u8], code: ErrorCode, field: &str) {
    for error in [
        BacnetMstp.decode(b).unwrap_err(),
        depth(b, &Limits::default()).unwrap_err(),
    ] {
        assert_eq!(error.code, code, "{b:02x?}");
        assert_eq!(error.field, field, "{b:02x?}");
    }
}

#[test]
fn empty_data_and_control_frames_have_no_crc16_or_npdu() {
    for (kind, crc) in [0x40, 0xc6, 0x4f, 0xc9, 0x5e, 0xd8, 0x51, 0xd7]
        .into_iter()
        .enumerate()
    {
        let b = [0x55, 0xff, kind as u8, 1, 2, 0, 0, crc];
        let (v, r) = accepted(&b);
        assert_eq!(v.dec_at("fields.frame_type"), kind as u64);
        assert_eq!(v.dec_at("fields.header_crc"), u64::from(crc));
        assert!(!v.has("fields.data_crc"));
        assert!(!v.has("fields.npdu_version"));
        if matches!(kind, 5 | 6) {
            assert_eq!(r.notes[0].code, "mstp_data_without_npdu");
            assert_eq!(r.notes[0].range, 5..7);
        } else {
            assert!(r.notes.is_empty());
        }
    }
}

#[test]
fn only_data_frame_types_admit_an_npdu() {
    for (kind, crc) in [
        (0, 0xbd),
        (1, 0x3b),
        (2, 0xb2),
        (3, 0x34),
        (4, 0xa3),
        (7, 0x2a),
    ] {
        let mut b = hex(WHO_IS);
        b[2] = kind;
        b[3] = 1;
        b[7] = crc;
        if matches!(kind, 3 | 4) {
            let (v, r) = accepted(&b);
            assert!(!v.has("fields.apdu_type"));
            assert_eq!(v.str_at("issues[0]"), "mstp_test_payload_opaque");
            assert_eq!(r.notes[0].range, 8..12);
        } else {
            rejected(&b, ErrorCode::ProtocolFraming, "mstp_length");
        }
    }
    let mut max = hex("55ff 03 01 02 01f5 31");
    max.extend([0xaa; 501]);
    max.extend([0x4f, 0x0e, 0xff]);
    let (v, _) = accepted(&max);
    assert_eq!(v.dec_at("fields.data_length"), 501);
    assert_eq!(v.dec_at("fields.padding"), 255);
    rejected(
        &hex("55ff 04 01 02 01f6 a7"),
        ErrorCode::ProtocolFraming,
        "mstp_length",
    );
    rejected(
        &hex("55ff 00 01 ff 0000 62"),
        ErrorCode::ProtocolFraming,
        "mstp_source",
    );
    for kind in [8, 32, 33, 128] {
        let mut b = hex(WHO_IS);
        b[2] = kind;
        rejected(&b, ErrorCode::UnsupportedTransport, "mstp_type");
    }
}

#[test]
fn crc_and_trailer_checks_precede_inner_parsing() {
    let b = hex(WHO_IS);
    for end in 1..b.len() {
        rejected(
            &b[..end],
            ErrorCode::Truncated,
            if end < 8 { "mstp_header" } else { "mstp_data" },
        );
    }
    for (index, name) in [
        (7, "mstp_header_crc"),
        (8, "mstp_data_crc"),
        (13, "mstp_data_crc"),
    ] {
        let mut changed = b.clone();
        changed[index] ^= 1;
        rejected(&changed, ErrorCode::Checksum, name);
    }
    for suffix in [&[0][..], &[0xff, 0xff], &[0x55, 0xff]] {
        let mut changed = b.clone();
        changed.extend(suffix);
        rejected(&changed, ErrorCode::ProtocolFraming, "mstp_padding");
    }
    // CRC-valid envelopes with a short APDU, vendor id, or service tag.
    for (wire, field) in [
        ("55ff 06 01 02 0003 50 0100 10 918c", "unconfirmed_request"),
        ("55ff 06 01 02 0004 ac 0180 82 00 f553", "npdu_vendor"),
        ("55ff 06 01 02 0005 52 0100 1008 09 a712", "bacnet_value"),
    ] {
        rejected(&hex(wire), ErrorCode::ProtocolFraming, field);
    }
}

#[test]
fn application_ranges_start_at_the_link_preamble_and_end_before_the_crc() {
    let (who, report) = accepted(&hex(WHO_IS));
    assert_eq!(who.dec_at("fields.header_crc"), 0x2a);
    assert_eq!(who.dec_at("fields.data_crc"), 0xf9bc);
    assert_eq!(who.str_at("fields.service_name"), "Who-Is");
    for (name, range) in [
        ("header_crc", 7..8),
        ("npdu_control", 9..10),
        ("service_choice", 11..12),
        ("data_crc", 12..14),
    ] {
        let f = report.fields.iter().find(|f| f.name == name).unwrap();
        assert_eq!(f.range, range);
    }
    let (read, _) = accepted(&hex(READ));
    assert_eq!(read.str_at("fields.service_name"), "ReadProperty");
    assert_eq!(read.dec_at("fields.invoke_id"), 7);
    assert_eq!(read.dec_at("fields.object_instance"), 1);
    assert_eq!(read.str_at("fields.property_name"), "present-value");
    let mut ack = hex(ACK);
    ack.push(0xff);
    let (v, report) = accepted(&ack);
    assert_eq!(v.str_at("fields.property_value.value"), "46.4");
    let f = report
        .fields
        .iter()
        .find(|f| f.name == "property_value")
        .unwrap();
    assert_eq!(f.range, 21..26);
    let raw = report.evidence.slice(f.range.clone()).unwrap();
    assert_eq!(raw.data(), hex("444239999a"));
    assert_eq!(raw.spans()[0].packet_start, 33);
    assert_eq!(raw.spans()[0].packet.frame, 9);
}

#[test]
fn network_addresses_vendor_messages_and_reply_bit_mismatches_are_distinct() {
    let (v, _) = accepted(&hex(
        "55ff 06 01 02 000e aa 0128 123402aabb 010201cc 07 1008 d13e",
    ));
    assert_eq!(v.dec_at("fields.destination_network"), 0x1234);
    assert_eq!(v.dec_at("fields.source_network"), 0x0102);
    assert_eq!(v.dec_at("fields.hop_count"), 7);
    assert_eq!(
        v.str_at("fields.destination_address_sha256"),
        sha256::hex(&[0xaa, 0xbb])
    );
    assert_eq!(
        v.str_at("fields.source_address_sha256"),
        sha256::hex(&[0xcc])
    );
    assert_eq!(v.str_at("fields.service_name"), "Who-Is");
    let (v, r) = accepted(&hex("55ff 06 01 02 0007 ad 0180 82 002d 0810 dfa8"));
    assert_eq!(v.dec_at("fields.network_vendor_id"), 45);
    assert!(!v.has("fields.apdu_type"));
    assert_eq!(r.notes[0].code, "network_message_body_opaque");
    assert_eq!(r.notes[0].range, 13..15);
    let (v, r) = accepted(&hex("55ff 05 01 02 0004 25 0100 1008 bcf9"));
    assert_eq!(
        v.str_at("issues[0]"),
        "mstp_npdu_reply_expectation_mismatch"
    );
    assert_eq!(r.notes[0].status, Status::Ambiguous);
}

#[test]
fn unsupported_and_segmented_services_do_not_claim_service_tags() {
    for (wire, code, status) in [
        (
            "55ff 06 01 02 0006 53 0100 1077 ffaa 48c9",
            "service_semantics_opaque",
            Status::Unsupported,
        ),
        (
            "55ff 05 01 02 0009 df 0104 0c050e00010c ff 65d2",
            "segmented_service_requires_scoped_reassembly",
            Status::Incomplete,
        ),
    ] {
        let (v, r) = accepted(&hex(wire));
        assert!(!v.has("fields.property_identifier"));
        assert!(!r.fields.iter().any(|f| f.name == "service_tags"));
        assert_eq!(r.notes[0].status, status);
        assert_eq!(r.notes[0].code, code);
    }
}

#[test]
fn depth_limits_are_enforced_separately_from_product_service_bounds() {
    let b = hex(ACK);
    for (limits, name) in [
        (
            Limits {
                input_bytes: b.len() - 1,
                ..Limits::default()
            },
            "depth_input",
        ),
        (
            Limits {
                fields: 2,
                ..Limits::default()
            },
            "depth_fields",
        ),
        (
            Limits {
                work: 1,
                ..Limits::default()
            },
            "depth_work",
        ),
    ] {
        let e = depth(&b, &limits).unwrap_err();
        assert_eq!(e.code, ErrorCode::LimitExceeded);
        assert_eq!(e.field, name);
    }
}

#[test]
fn product_link_event_binds_the_complete_padded_frame() {
    let mut b = hex(WHO_IS);
    b.push(0xff);
    let capture = Pcap::new(165).packet(1, 0, &b).bytes();
    let rows = json::lines(analyze(&capture, "ics-full", EventFormat::Ndjson));
    let links = json::where_str(&rows, "event.data.protocol", "bacnet_mstp");
    assert_eq!(links.len(), 1);
    let event = links[0].at("event");
    assert_eq!(event.str_at("kind"), "network.observed");
    assert_eq!(event.dec_at("evidence.spans[0].packet_start"), 0);
    assert_eq!(event.dec_at("evidence.byte_length"), b.len() as u64);
    assert_eq!(
        event.str_at("evidence.reconstructed_sha256"),
        sha256::hex(&b)
    );
    assert_eq!(event.str_at("data.fields.service_name"), "Who-Is");
}
