//! Literal EPSG DS 301 control units. Both views use message-relative offsets.
use super::bounded_events::analyze;
use pcap_evidence_core::{
    json::Json,
    provenance::{EvidenceBytes, PacketId},
    ErrorCode,
};
use pcap_evidence_product::{
    deep::{self, Context, Limits, Report, Status},
    output::EventFormat,
    protocols::Protocol::Powerlink,
};
use pcap_evidence_testkit::{hex::decode as hex, json, packet::Ethernet, tiny_capture::capture};
use std::ops::Range;

fn depth(b: &[u8], limits: &Limits) -> pcap_evidence_core::Result<Report> {
    let raw = EvidenceBytes::from_packet(
        b,
        PacketId {
            capture: [1; 32],
            frame: 1,
            record_offset: 24,
        },
        22,
    );
    deep::decode("powerlink", &raw, &Context::default(), limits)
}

fn check(b: &[u8], body: &[(&str, u64, Range<usize>)]) -> Report {
    let envelope = Powerlink.decode(b).unwrap();
    let report = depth(b, &Limits::default()).unwrap();
    assert_eq!(envelope.consumed, b.len());
    assert_eq!(envelope.support, "implemented-partial");
    assert_eq!(envelope.fields.len(), 3 + body.len());
    let poll = matches!(b[0] & 0x7f, 3 | 4);
    assert_eq!(
        report.fields.len(),
        envelope.fields.len() + usize::from(poll)
    );
    if poll {
        let pdo = report
            .fields
            .iter()
            .find(|f| f.name == "pdo_bytes")
            .unwrap();
        assert_eq!(pdo.range, 10..b.len());
        assert_eq!(pdo.basis, "powerlink_process_data_requires_mapping");
        assert!(!envelope.fields.iter().any(|f| f.name == "pdo_bytes"));
    }
    let headers = [
        ("message_type", u64::from(b[0] & 0x7f), 0..1),
        ("destination", b[1].into(), 1..2),
        ("source", b[2].into(), 2..3),
    ];
    for (name, value, range) in headers.iter().chain(body) {
        let field = envelope.fields.iter().find(|f| f.name == *name).unwrap();
        assert_eq!(field.value, Json::string(value.to_string()), "{name}");
        assert_eq!(&(field.start..field.end), range, "{name}");
        let depth_name = match *name {
            "source" => "source_node",
            "destination" => "destination_node",
            key => key,
        };
        let item = report.fields.iter().find(|f| f.name == depth_name).unwrap();
        assert_eq!(item.value, field.value, "{name}");
        assert_eq!(&item.range, range, "{name}");
    }
    let product = json::document(envelope.json().encode());
    assert!(!product.bool_at("endpoint_behavior_established"));
    assert!(!product.bool_at("payload_semantics_complete"));
    let depth_json = json::document(report.encode().unwrap());
    assert!(!depth_json.bool_at("device_effect_established"));
    assert!(!depth_json.bool_at("normative_conformance_certified"));
    report
}

const SOC: &str = "01 ff f0 00 c0 00 78563412 01000080 1122334455667788";
const PREQ: &str = "03 21 f0 00 25 00 31 00 0300 aabbcc";
const PRES: &str = "04 ff 21 fd 11 3a 13 00 0000";
const SOA: &str = "05 ff f0 fd 06 00 02 21 20";

#[test]
fn control_fields_keep_full_width_and_distinct_request_and_response_layouts() {
    let soc = check(
        &hex(SOC),
        &[
            ("flags1", 0xc0, 4..5),
            ("net_time_seconds", 0x1234_5678, 6..10),
            ("net_time_nanoseconds_word", 0x8000_0001, 10..14),
            ("relative_time_us", 0x8877_6655_4433_2211, 14..22),
        ],
    );
    assert!(soc
        .notes
        .iter()
        .any(|n| n.range == (6..22) && n.status == Status::Unsupported));
    let preq = check(
        &hex(PREQ),
        &[
            ("flags1", 0x25, 4..5),
            ("flags2", 0, 5..6),
            ("pdo_version", 0x31, 6..7),
            ("pdo_size", 3, 8..10),
        ],
    );
    let pdo = preq.fields.iter().find(|f| f.name == "pdo_bytes").unwrap();
    assert_eq!(pdo.range, 10..13);
    assert_eq!(pdo.value, Json::string("aabbcc"));
    assert_eq!(preq.notes[0].range, 10..13);
    assert_eq!(
        preq.notes[0].code,
        "powerlink_process_data_requires_mapping"
    );
    let pres = check(
        &hex(PRES),
        &[
            ("nmt_state", 0xfd, 3..4),
            ("flags1", 0x11, 4..5),
            ("flags2", 0x3a, 5..6),
            ("pdo_version", 0x13, 6..7),
            ("pdo_size", 0, 8..10),
        ],
    );
    assert!(pres.notes.is_empty());
    check(
        &hex(SOA),
        &[
            ("nmt_state", 0xfd, 3..4),
            ("flags1", 6, 4..5),
            ("requested_service_id", 2, 6..7),
            ("requested_service_target", 0x21, 7..8),
            ("epl_version", 0x20, 8..9),
        ],
    );
    let asnd = check(&hex("06 f0 21 05 deadbeef"), &[("service_id", 5, 3..4)]);
    assert_eq!(asnd.notes[0].range, 4..8);
    assert_eq!(asnd.notes[0].code, "asnd_service_semantics");
}

#[test]
fn a_short_body_preserves_the_header_candidate_and_depth_reports_incomplete() {
    for wire in [SOC, PREQ, PRES, SOA, "06 f0 21 05"] {
        let b = hex(wire);
        for end in 0..b.len() {
            let prefix = &b[..end];
            let product = Powerlink.decode(prefix);
            if end < 3 {
                assert_eq!(product.unwrap_err().code, ErrorCode::Truncated);
            } else {
                let d = product.unwrap();
                assert_eq!(d.consumed, end);
                assert_eq!(d.fields.len(), 3);
                assert_eq!(d.support, "metadata-only");
                assert!(d.issues.contains(&"powerlink_body_truncated"));
            }
            let error = depth(prefix, &Limits::default()).unwrap_err();
            assert_eq!(error.code, ErrorCode::Truncated, "{wire} {end}");
        }
    }
}

#[test]
fn pdo_extent_excludes_trailers_and_rejects_impossible_sizes() {
    let mut wire = hex(PRES);
    wire[8..10].copy_from_slice(&1490_u16.to_le_bytes());
    wire.resize(1500, 0xab);
    assert_eq!(
        Powerlink.decode(&wire).unwrap().support,
        "implemented-partial"
    );
    assert_eq!(
        depth(&wire, &Limits::default()).unwrap().notes[0].range,
        10..1500
    );
    wire.extend([0x55, 0x66]);
    let r = depth(&wire, &Limits::default()).unwrap();
    assert_eq!(r.notes[1].range, 1500..1502);
    assert_eq!(r.notes[1].code, "powerlink_trailing_ethernet_bytes");
    wire[8..10].copy_from_slice(&1491_u16.to_le_bytes());
    let frame = Powerlink.decode(&wire).unwrap();
    assert_eq!(frame.support, "metadata-only");
    assert!(frame.issues.contains(&"powerlink_pdo_size_out_of_range"));
    assert_eq!(
        depth(&wire, &Limits::default()).unwrap_err().code,
        ErrorCode::ProtocolFraming
    );
}

#[test]
fn reserved_and_unrecognized_types_are_explicit_and_depth_limits_still_bind() {
    let mut wire = hex(SOC);
    wire[0] |= 0x80;
    wire[1] = 1;
    let d = Powerlink.decode(&wire).unwrap();
    assert!(d.issues.contains(&"powerlink_reserved_type_bit"));
    let report = depth(&wire, &Limits::default()).unwrap();
    assert!(report.notes.iter().any(|n| n.code == "soc_not_broadcast"));
    assert!(report
        .notes
        .iter()
        .any(|n| n.code == "powerlink_reserved_type_bit"));
    let limits = Limits {
        fields: 6,
        ..Limits::default()
    };
    assert_eq!(
        depth(&wire, &limits).unwrap_err().code,
        ErrorCode::LimitExceeded
    );
    wire[0] = 7;
    assert_eq!(Powerlink.decode(&wire).unwrap().support, "metadata-only");
    let report = depth(&wire, &Limits::default()).unwrap();
    assert_eq!(report.support, "implemented-partial");
    assert_eq!(report.notes[0].code, "powerlink_message_type_unknown");
    assert_eq!(report.fields.len(), 3);
    wire[0] = 2;
    assert_eq!(
        Powerlink.decode(&wire).unwrap_err().code,
        ErrorCode::ProtocolFraming
    );
}

#[test]
fn tagged_ethernet_maps_control_fields_to_the_original_bytes() {
    let wire = hex(PREQ);
    let frame = Ethernet::new(0x88ab).vlan(2).vlan(3).frame(&wire);
    let bytes = capture(std::slice::from_ref(&frame));
    let rows = json::lines(analyze(&bytes, "ics-full", EventFormat::Ndjson));
    let candidates = json::where_str(&rows, "event.data.protocol", "powerlink");
    assert_eq!(candidates.len(), 1);
    let event = candidates[0].at("event");
    assert_eq!(event.str_at("kind"), "network.observed");
    assert_eq!(event.str_at("status"), "candidate");
    assert_eq!(event.dec_at("evidence.spans[0].packet_start"), 22);
    assert_eq!(event.dec_at("evidence.byte_length"), wire.len() as u64);
    let ranges = event.array_at("data.field_ranges");
    let size = json::where_str(ranges, "name", "pdo_size")[0];
    let at = 22 + size.dec_at("start") as usize;
    let end = 22 + size.dec_at("end") as usize;
    assert_eq!(&frame[at..end], &[3, 0]);
    assert_eq!(event.dec_at("data.fields.pdo_size"), 3);
}
