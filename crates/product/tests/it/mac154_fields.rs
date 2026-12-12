//! Synthetic IEEE 802.15.4 MPDUs. The literal FCS values are CRC-16/KERMIT
//! check values computed independently with bit-reversed CRC-HQX.
use super::bounded_events::analyze;
use pcap_evidence_core::{
    provenance::{EvidenceBytes, PacketId},
    ErrorCode, Result,
};
use pcap_evidence_product::{
    deep::{self, Context, Limits, Status},
    layer,
    output::EventFormat,
    protocols::{Decoded, Protocol::Ieee802154},
};
use pcap_evidence_testkit::{capture::Pcap, hex::decode as hex, json, sha256};

fn decode(link: u32, b: &[u8]) -> Decoded {
    let (at, d) = layer::decode(link, b).unwrap().unwrap();
    assert_eq!(at, 0);
    assert_eq!(d.protocol, Ieee802154);
    assert_eq!(d.consumed, b.len());
    assert!(d.fields.iter().all(|f| f.start < f.end && f.end <= b.len()));
    d
}

fn depth(b: &[u8], fcs_present: bool) -> Result<deep::Report> {
    report_for("zigbee", b, fcs_present, &Limits::default())
}

fn report_for(name: &str, b: &[u8], fcs_present: bool, limits: &Limits) -> Result<deep::Report> {
    let bytes = EvidenceBytes::from_packet(
        b,
        PacketId {
            capture: [1; 32],
            frame: 1,
            record_offset: 24,
        },
        0,
    );
    let context = Context {
        fcs_present,
        ..Context::default()
    };
    deep::decode(name, &bytes, &context, limits)
}

#[test]
fn a_rejected_checksum_still_costs_work_in_both_views() {
    let bad = hex("6198 2a 3412 cdab 7856 7081");
    let limits = Limits {
        work: bad.len() - 1,
        ..Limits::default()
    };
    for name in ["ieee802154", "zigbee"] {
        let e = report_for(name, &bad, true, &limits).unwrap_err();
        assert_eq!(e.code, ErrorCode::LimitExceeded);
        assert_eq!(e.field, "depth_work");
    }
}

fn field(d: &Decoded, name: &str, value: u64, start: usize, end: usize) {
    let f = d.fields.iter().find(|f| f.name == name).unwrap();
    assert_eq!((f.start, f.end), (start, end), "{name}");
    assert_eq!(f.value, value.to_string().into(), "{name}");
}

#[test]
fn link_type_selects_the_trailer_and_preserves_whole_frame_evidence() {
    let wire = hex("6198 2a 3412 cdab 7856 7181");
    let bare = &wire[..9];
    let no_fcs = decode(230, bare);
    assert_eq!(no_fcs, Ieee802154.decode(bare).unwrap());
    assert_eq!(no_fcs.support, "implemented-partial");
    assert!(no_fcs.issues.is_empty());
    assert_eq!(no_fcs.protocol.decoder_version(), "product-framing/3");
    for (name, value, start, end) in [
        ("mac_frame_control", 0x9861, 0, 2),
        ("frame_type", 1, 0, 1),
        ("security_enabled", 0, 0, 1),
        ("frame_pending", 0, 0, 1),
        ("ack_request", 1, 0, 1),
        ("pan_compression", 1, 0, 1),
        ("destination_address_mode", 2, 1, 2),
        ("frame_version", 1, 1, 2),
        ("source_address_mode", 2, 1, 2),
        ("mac_sequence", 42, 2, 3),
        ("destination_pan", 0x1234, 3, 5),
        ("destination_address", 0xabcd, 5, 7),
        ("source_address", 0x5678, 7, 9),
    ] {
        field(&no_fcs, name, value, start, end);
    }
    assert!(!no_fcs.fields.iter().any(|f| f.name == "source_pan"));
    let with_fcs = decode(195, &wire);
    field(&with_fcs, "fcs", 0x8171, 9, 11);
    assert_eq!(decode(230, &wire).fields, no_fcs.fields);
    assert!(layer::decode(191, &wire).unwrap().is_none());

    for (link, b, expected) in [(195, wire.as_slice(), with_fcs), (230, bare, no_fcs)] {
        let pcap = Pcap::new(link).packet(1, 0, b).bytes();
        let rows = json::lines(analyze(&pcap, "it-light", EventFormat::Ndjson));
        let matches = json::where_str(&rows, "event.data.protocol", "ieee802154");
        assert_eq!(matches.len(), 1);
        let event = matches[0].at("event");
        assert_eq!(event.str_at("status"), "candidate");
        assert_eq!(event.dec_at("evidence.spans[0].packet_start"), 0);
        assert_eq!(event.dec_at("evidence.byte_length"), b.len() as u64);
        assert_eq!(
            event.str_at("evidence.reconstructed_sha256"),
            sha256::hex(b)
        );
        assert_eq!(event.at("data"), &json::document(expected.json().encode()));
    }
}

#[test]
fn mixed_widths_and_independent_pan_ids_leave_the_network_header_at_its_wire_offset() {
    let b = hex("019c 2a 3412 efcdab8967452301 efbe 7516 0900 3412 7856 1e9a 41e0");
    let d = decode(195, &b);
    field(&d, "destination_address_mode", 3, 1, 2);
    field(&d, "destination_address", 0x0123_4567_89ab_cdef, 5, 13);
    field(&d, "source_pan", 0xbeef, 13, 15);
    field(&d, "source_address", 0x1675, 15, 17);
    field(&d, "fcs", 0xe041, 25, 27);
    assert!(!d.fields.iter().any(|f| f.name.starts_with("nwk_")));
    let report = depth(&b, true).unwrap();
    let find = |name: &str| report.fields.iter().find(|f| f.name == name).unwrap();
    assert_eq!(find("destination_mac").range, 5..13);
    assert_eq!(find("destination_mac").value, "efcdab8967452301".into());
    assert_eq!(find("source_pan").range, 13..15);
    assert_eq!(find("source_mac").range, 15..17);
    assert_eq!(find("nwk_frame_control").range, 17..19);
    assert_eq!(find("nwk_sequence").range, 24..25);
    assert_eq!(report.notes[0].range.end, 25);
    for cut in 0..17 {
        assert!(Ieee802154.decode(&b[..cut]).is_err(), "{cut}");
        assert!(depth(&b[..cut], false).is_err(), "{cut}");
    }
}

#[test]
fn absent_addresses_never_create_pan_or_address_fields() {
    let ack = decode(195, &hex("0200 7f c83e"));
    field(&ack, "frame_type", 2, 0, 1);
    field(&ack, "mac_sequence", 127, 2, 3);
    assert!(!ack
        .fields
        .iter()
        .any(|f| f.name.ends_with("_pan") || f.name.ends_with("_address")));
    let source = decode(230, &hex("01c0 30 1234 0102030405060708"));
    field(&source, "source_pan", 0x3412, 3, 5);
    field(&source, "source_address", 0x0807_0605_0403_0201, 5, 13);
    assert!(!source.fields.iter().any(|f| f.name == "destination_pan"));
    let destination = decode(230, &hex("0108 31 1234 abcd"));
    field(&destination, "destination_address", 0xcdab, 5, 7);
    assert!(!destination.fields.iter().any(|f| f.name == "source_pan"));
}

#[test]
fn ignored_layouts_and_protected_payloads_cannot_supply_a_sequence_or_network_fields() {
    for (link, body) in [(230, "05"), (195, "05 ad57")] {
        let d = decode(link, &hex(body));
        assert_eq!(d.support, "metadata-only");
        field(&d, "frame_type", 5, 0, 1);
    }
    // Suppressed sequence, IE, newer version and short multipurpose FCF.
    for wire in [
        "0121", "0121 77", "0101 77", "0102 77", "0120 77", "0124 77", "05 77 88",
    ] {
        let b = hex(wire);
        let d = decode(230, &b);
        assert_eq!(d.support, "metadata-only");
        assert!(!d.issues.is_empty());
        assert!(d.fields.iter().all(|f| f.end <= 2));
        let report = depth(&b, false).unwrap();
        assert_eq!(report.notes[0].status, Status::Unsupported);
        assert!(report.fields.iter().all(|f| f.range.end <= 2));
    }

    let b = hex("6998 2a 3412 cdab 7856 0900 3412 7856 1e9a 3497");
    let d = decode(195, &b);
    field(&d, "security_enabled", 1, 0, 1);
    assert_eq!(d.issues, ["mac_security_payload_opaque"]);
    assert!(d.fields.iter().all(|f| f.end <= 9 || f.name == "fcs"));
    let report = depth(&b, true).unwrap();
    assert!(report.fields.iter().all(|f| f.range.end <= 9));
    assert_eq!(report.notes[0].code, "mac_security_payload_opaque");
    assert_eq!(report.notes[0].range, 9..17);
}

#[test]
fn invalid_modes_compression_and_checksums_are_rejected_before_upper_layers() {
    for wire in [
        "0104 00", "0140 00", "4100 00", "4108 00", "4180 00", "8108 00",
    ] {
        let b = hex(wire);
        assert_eq!(
            Ieee802154.decode(&b).unwrap_err().code,
            ErrorCode::ProtocolFraming
        );
        assert_eq!(
            depth(&b, false).unwrap_err().code,
            ErrorCode::ProtocolFraming
        );
    }
    let bad = hex("6198 2a 3412 cdab 7856 7081");
    assert_eq!(
        layer::decode(195, &bad).unwrap_err().code,
        ErrorCode::Checksum
    );
    let report = depth(&bad, true).unwrap();
    assert!(report.fields.is_empty());
    assert_eq!(report.notes[0].status, Status::Rejected);
    assert_eq!(report.notes[0].range, 9..11);

    // A valid checksum after just one octet of a two-octet address.
    let short = hex("6198 2a 3412 cdab 78 8351");
    assert_eq!(
        layer::decode(195, &short).unwrap_err().code,
        ErrorCode::Truncated
    );
    assert_eq!(depth(&short, true).unwrap_err().code, ErrorCode::Truncated);

    let mut frame = hex("6198 2a 3412 cdab 7856");
    frame.resize(125, 0);
    assert_eq!(decode(230, &frame).consumed, 125);
    frame.extend([0x09, 0x84]);
    assert_eq!(decode(195, &frame).consumed, 127);
    assert_eq!(layer::decode(230, &frame).unwrap_err().field, "mac_frame");
    frame.push(0);
    assert_eq!(layer::decode(195, &frame).unwrap_err().field, "mac_frame");
}

#[test]
fn a_snaplen_cut_never_supplies_an_fcs_or_a_complete_link_unit() {
    let bytes = hex("6198 2a 3412 cdab 7856 7181");
    for link in [195, 230] {
        let pcap = Pcap::new(link)
            .record(1, 0, 13, &bytes)
            .packet(2, 0, &bytes)
            .bytes();
        let rows = json::lines(analyze(&pcap, "it-light", EventFormat::Ndjson));
        let matches = json::where_str(&rows, "event.data.protocol", "ieee802154");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].dec_at("event.evidence.spans[0].frame"), 2);
    }
}

#[test]
fn ieee802154_depth_can_observe_a_mac_without_a_network_header() {
    let frame = hex("6198 2a 3412 cdab 7856 7181");
    let bytes = EvidenceBytes::from_packet(
        &frame,
        PacketId {
            capture: [1; 32],
            frame: 1,
            record_offset: 24,
        },
        0,
    );
    let context = Context {
        fcs_present: true,
        ..Context::default()
    };
    let report = deep::decode("ieee802154", &bytes, &context, &Limits::default()).unwrap();
    assert_eq!(report.protocol, "ieee802154");
    assert_eq!(
        report
            .fields
            .iter()
            .find(|f| f.name == "source_address")
            .unwrap()
            .range,
        7..9
    );
    assert!(report.fields.iter().all(|f| !f.name.starts_with("nwk_")));
    let report = depth(&frame, true).unwrap();
    assert_eq!(report.notes[0].code, "zigbee_nwk_incomplete");
}
