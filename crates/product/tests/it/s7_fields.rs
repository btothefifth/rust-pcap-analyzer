//! Literal, offline S7 service witnesses. Only the enclosing lengths vary.
use super::bounded_events::analyze;
use pcap_evidence_core::{
    provenance::{EvidenceBytes, PacketId},
    ErrorCode,
};
use pcap_evidence_product::{
    deep::{continuation::Parser, Context, Limits, Status},
    output::EventFormat,
    protocols::Protocol::S7,
};
use pcap_evidence_protocols::iso::{depth, frame::SegmentState};
use pcap_evidence_testkit::{
    hex::decode as hex,
    json::{self, Value},
    sha256,
    tiny_capture::{capture, tcp},
};

fn evidence(raw: &[u8], frame: u64) -> EvidenceBytes {
    EvidenceBytes::from_packet(
        raw,
        PacketId {
            capture: [4; 32],
            frame,
            record_offset: frame * 100,
        },
        54,
    )
}

fn pdu(ros: u8, parameters: &str, data: &str) -> Vec<u8> {
    let mut b = vec![0x32, ros, 0, 0, 0x12, 0x34];
    let parameters = hex(parameters);
    let data = hex(data);
    b.extend((parameters.len() as u16).to_be_bytes());
    b.extend((data.len() as u16).to_be_bytes());
    if matches!(ros, 2 | 3) {
        b.extend([0, 0]);
    }
    b.extend(parameters);
    b.extend(data);
    b
}

fn dt(payload: &[u8], end: bool) -> Vec<u8> {
    let mut b = vec![3, 0];
    b.extend(((payload.len() + 7) as u16).to_be_bytes());
    b.extend([2, 0xf0, if end { 0x80 } else { 0 }]);
    b.extend(payload);
    b
}

const READ: &str = "04 02 120a1005 000a 000b 84 0000a0 120a1001 0001 0000 81 000013";
const WRITE: &str = "05 02 120a1002 0001 0001 84 000000 120a1004 0001 0001 84 000008";
const WRITTEN: &str = "00 04 0008 41 00 00 04 0010 1234";

#[track_caller]
fn decoded(s7: &[u8]) -> Value {
    let b = dt(s7, true);
    let d = S7.decode(&b).unwrap();
    assert_eq!(d.consumed, b.len());
    let object = json::document(d.json().encode_bounded(16384).unwrap());
    assert!(!object.bool_at("endpoint_behavior_established"));
    assert!(!object.bool_at("payload_semantics_complete"));
    for f in object.array_at("field_ranges") {
        assert!(f.dec_at("start") < f.dec_at("end") && f.dec_at("end") <= b.len() as u64);
    }
    object
}

#[test]
fn job_addresses_preserve_wire_and_byte_bit_coordinates() {
    let s = pdu(1, READ, "");
    let d = decoded(&s);
    assert_eq!(d.str_at("support"), "implemented-partial");
    let f = d.at("fields");
    assert_eq!(f.dec_at("pdu_reference"), 0x1234);
    assert_eq!(f.dec_at("function"), 4);
    assert_eq!(f.dec_at("item_count"), 2);
    let a = f.at("s7_items[0].address");
    assert_eq!(a.dec_at("start")..a.dec_at("end"), 19..31);
    assert_eq!(a.u64_at("db_number"), 11);
    assert_eq!(a.u64_at("elements"), 10);
    assert_eq!(a.u64_at("element_bits"), 16);
    assert_eq!(a.dec_at("bit_address"), 160);
    assert_eq!(a.u64_at("byte_address"), 20);
    assert_eq!(a.u64_at("bit_offset"), 0);
    let second = f.at("s7_items[1]");
    assert_eq!(second.dec_at("ordinal"), 1);
    assert!(!second.has("data"));
    assert_eq!(second.u64_at("address.area"), 0x81);
    assert_eq!(second.u64_at("address.bit_offset"), 3);
    assert_eq!(second.u64_at("address.byte_address"), 2);
    assert_eq!(
        second.dec_at("address.address_start")..second.dec_at("address.address_end"),
        40..43
    );
    let report = depth::s7(&evidence(&s, 1), &Limits::default()).unwrap();
    let address = report
        .fields
        .iter()
        .find(|f| f.name == "item[1].address")
        .unwrap();
    assert_eq!(address.range, 24..36);
    let a = json::document(address.value.encode());
    assert_eq!(a.dec_at("address_start")..a.dec_at("address_end"), 33..36);
    assert_eq!(a.dec_at("bit_address"), 19);
}

#[test]
fn write_item_values_are_bound_to_bytes_excluding_alignment() {
    let s = pdu(1, WRITE, WRITTEN);
    let d = decoded(&s);
    let a = d.at("fields.s7_items[0].data");
    assert!(!a.has("raw") && !a.has("return_code"));
    assert_eq!(a.u64_at("reserved"), 0);
    assert_eq!(a.u64_at("declared_length"), 8);
    assert_eq!(a.str_at("length_unit"), "bits");
    assert_eq!(a.dec_at("start")..a.dec_at("end"), 43..48);
    assert_eq!(a.dec_at("alignment_offset"), 48);
    assert_eq!(a.u64_at("alignment_byte"), 0);
    assert_eq!(a.str_at("value_sha256"), sha256::hex(b"A"));
    let b = d.at("fields.s7_items[1].data");
    assert_eq!(b.dec_at("value_start")..b.dec_at("value_end"), 53..55);
    assert_eq!(b.str_at("value_sha256"), sha256::hex(&[0x12, 0x34]));
    assert!(!b.has("alignment_offset"));
    let mut odd = s;
    odd[41] = 0x64;
    let frame = S7.decode(&dt(&odd, true)).unwrap();
    assert!(frame.issues.contains(&"nonzero_s7_alignment_byte"));
    let report = depth::s7(&evidence(&odd, 1), &Limits::default()).unwrap();
    let pad = &report.notes[0];
    assert_eq!(pad.status, Status::Ambiguous);
    assert_eq!(pad.range, 41..42);
    let data = report
        .fields
        .iter()
        .find(|f| f.name == "item[0].data")
        .unwrap();
    assert_eq!(data.range, 36..42);
    assert_eq!(json::document(data.value.encode()).str_at("raw"), "41");
}

#[test]
fn read_replies_use_the_data_transport_size_and_preserve_item_errors() {
    let s = pdu(
        3,
        "04 04",
        "ff 03 0001 01 00 05 00 0000 ff 07 0004 41200000 ff 09 0003 010203",
    );
    let d = decoded(&s);
    let items = d.array_at("fields.s7_items");
    assert_eq!(items.len(), 4);
    assert!(!items[0].has("address"));
    for (i, (code, unit, bytes)) in [
        (0xff, "bits", "01"),
        (5, "none", ""),
        (0xff, "bytes", "41200000"),
        (0xff, "bytes", "010203"),
    ]
    .into_iter()
    .enumerate()
    {
        let data = items[i].at("data");
        assert_eq!(data.u64_at("return_code"), code);
        assert_eq!(data.str_at("length_unit"), unit);
        assert_eq!(data.dec_at("value_bytes"), hex(bytes).len() as u64);
        assert_eq!(data.str_at("value_sha256"), sha256::hex(&hex(bytes)));
    }
    let d = decoded(&pdu(3, "04 02", "ff 05 0010 0102 ff 06 0004 01020304"));
    assert_eq!(d.dec_at("fields.s7_items[0].data.value_bytes"), 2);
    assert_eq!(d.dec_at("fields.s7_items[1].data.value_bytes"), 4);
}

#[test]
fn write_status_octets_are_ordered_and_not_interpreted_as_data() {
    let d = decoded(&pdu(3, "05 03", "ff 05 0a"));
    for (i, code) in [255, 5, 10].into_iter().enumerate() {
        let item = &d.array_at("fields.s7_items")[i];
        assert!(!item.has("address") && !item.has("data"));
        let result = item.at("result");
        assert_eq!(result.u64_at("return_code"), code);
        assert_eq!(result.dec_at("start"), 21 + i as u64);
        assert_eq!(result.dec_at("end"), 22 + i as u64);
    }
}

#[test]
fn setup_requests_are_distinct_from_ack_data_and_header_errors() {
    for (ros, name) in [(1, "requested_pdu_length"), (3, "negotiated_pdu_length")] {
        let d = decoded(&pdu(ros, "f0 00 0001 0002 01e0", ""));
        assert_eq!(d.at("fields").dec_at(name), 480);
        assert_eq!(d.dec_at("fields.max_amq_calling"), 1);
        assert_eq!(d.dec_at("fields.max_amq_called"), 2);
    }
    let mut s = pdu(3, "04 01", "");
    s[10] = 0x81;
    s[11] = 4;
    let d = decoded(&s);
    assert_eq!(d.dec_at("fields.error_class"), 0x81);
    assert_eq!(d.dec_at("fields.error_code"), 4);
    assert!(!d.has("fields.function") && !d.has("fields.s7_items"));
    assert!(S7
        .decode(&dt(&s, true))
        .unwrap()
        .issues
        .contains(&"s7_header_error_body_opaque"));
    for ros in [2, 7] {
        let d = decoded(&pdu(ros, READ, ""));
        assert!(!d.has("fields.function") && !d.has("fields.s7_items"));
    }
}

#[test]
fn unknown_syntax_types_and_areas_never_produce_partial_item_lists() {
    for s in [
        pdu(1, "04 02 120a1005 000a 000b 84 0000a0 1202b200", ""),
        pdu(1, "04 01 120a101d 0001 0000 1d 000001", ""),
        pdu(1, "04 01 120a1002 0001 0000 84 080001", ""),
        pdu(1, "04 01 120a1002 0001 0000 80 000001", ""),
        pdu(3, "04 01", "ff 20 0001 00"),
    ] {
        let d = decoded(&s);
        assert_eq!(d.str_at("support"), "metadata-only");
        assert!(!d.has("fields.s7_items"));
        let report = depth::s7(&evidence(&s, 1), &Limits::default()).unwrap();
        assert_eq!(report.notes[0].status, Status::Unsupported);
        assert!(!report.fields.iter().any(|f| f.name.starts_with("item[")));
    }
}

#[test]
fn complete_invalid_item_extents_cannot_consume_a_successor() {
    let next = dt(&pdu(1, READ, ""), true);
    for i in 0..next.len() {
        assert_eq!(
            S7.decode(&next[..i]).unwrap_err().code,
            ErrorCode::Truncated
        );
    }
    for s in [
        pdu(1, "04", ""),
        pdu(1, "04 00", ""),
        pdu(1, "04 01 120910", ""),
        pdu(1, "04 01 120a1001 0000 0000 84 000000", ""),
        pdu(1, READ, "00"),
        pdu(1, "f0 01 0001 0002 01e0", ""),
        pdu(3, "05 02", "ff"),
        pdu(3, "05 01", "ff 00"),
        pdu(3, "04 01 00", "ff 04 0008 41"),
        pdu(3, "04 01", "ff 00 0000"),
        pdu(3, "04 01", "ff 03 ffff 00"),
        pdu(3, "04 02", "ff 04 0008 41"),
        pdu(1, WRITE, "ff 04 0008 41 00 00 04 0010 1234"),
        pdu(1, WRITE, "00 04 0007 41 00 00 04 0010 1234"),
        pdu(1, WRITE, "00 04 0008 41 00 00 04 0010 12"),
    ] {
        let error = depth::s7(&evidence(&s, 1), &Limits::default()).unwrap_err();
        let joined = [dt(&s, true), next.clone()].concat();
        let frame = S7.decode(&joined).unwrap_err();
        assert_eq!(frame.code, ErrorCode::ProtocolFraming, "{s:02x?}");
        assert_eq!(frame.offset, error.offset + 7);
        assert_eq!(frame.field, error.field);
    }
    // An empty TSDU must not inspect the next octet as its protocol ID.
    let empty = dt(&[], true);
    assert_eq!(
        S7.decode(&[empty.clone(), vec![0x32]].concat()).unwrap(),
        S7.decode(&empty).unwrap()
    );
    let short_ack = dt(&hex("3203 0000 0001 0000 0000"), true);
    assert_eq!(
        S7.decode(&[short_ack, next].concat()).unwrap_err().code,
        ErrorCode::ProtocolFraming
    );
}

#[test]
fn item_limits_stop_before_projection() {
    let s = pdu(1, READ, "");
    let limits = Limits {
        elements: 1,
        ..Limits::default()
    };
    let error = depth::s7(&evidence(&s, 1), &limits).unwrap_err();
    assert_eq!(error.code, ErrorCode::LimitExceeded);
    assert_eq!(error.field, "s7_items");
    let maximum = S7
        .decode(&dt(&pdu(3, "05 ff", &"ff".repeat(255)), true))
        .unwrap();
    assert_eq!(
        maximum.json().encode_bounded(128).unwrap_err().code,
        ErrorCode::LimitExceeded
    );
    let d = json::document(maximum.json().encode_bounded(65536).unwrap());
    assert_eq!(d.array_at("fields.s7_items").len(), 255);
}

#[test]
fn cotp_assembly_decodes_only_at_eot_and_preserves_item_evidence_across_seams() {
    let s = pdu(1, WRITE, WRITTEN);
    let first = dt(&s[..47], false);
    let tail = dt(&s[47..], true);
    let combined = [&first[..], &tail].concat();
    for boundary in 0..=combined.len() {
        let mut parser = Parser::new("s7", Limits::default(), Context::default()).unwrap();
        let mut output = vec![];
        for (index, (at, b)) in [
            (0, &combined[..boundary]),
            (boundary, &combined[boundary..]),
        ]
        .into_iter()
        .enumerate()
        {
            parser
                .feed(at as i64, &evidence(b, index as u64 + 1), &mut |item| {
                    output.push(item);
                    Ok(())
                })
                .unwrap();
            if index == 0 && boundary < combined.len() {
                assert!(output.is_empty());
            }
        }
        assert!(parser.finish().unwrap().is_none());
        assert_eq!(output.len(), 1);
        let report = &output[0].report;
        assert_eq!(report.protocol, "s7");
        assert_eq!(report.evidence.data(), s);
        let field = report
            .fields
            .iter()
            .find(|f| f.name == "item[1].data")
            .unwrap();
        assert_eq!(field.range, 42..48);
        let value = report.evidence.slice(46..48).unwrap();
        assert_eq!(value.data(), &[0x12, 0x34]);
        assert_eq!(value.spans().len(), 2);
        if boundary == first.len() {
            assert_eq!(value.spans()[0].packet_start, 54 + 7 + 46);
            assert_eq!(value.spans()[1].packet_start, 54 + 7);
            assert_eq!(value.spans()[1].packet.frame, 2);
        }
    }
}

#[test]
fn continuation_rejection_needs_a_cut_before_fresh_data() {
    let first = dt(&[0x32, 1], false);
    let next = dt(&pdu(1, READ, ""), true);
    let tail = dt(&[0, 0], true);
    for (retained_bytes, expected) in [(3, ErrorCode::LimitExceeded), (128, ErrorCode::Truncated)] {
        let mut parser = Parser::new(
            "s7",
            Limits {
                retained_bytes,
                ..Limits::default()
            },
            Context::default(),
        )
        .unwrap();
        let mut output = vec![];
        let mut emit = |item| {
            output.push(item);
            Ok(())
        };
        parser.feed(0, &evidence(&first, 1), &mut emit).unwrap();
        let error = parser
            .feed(first.len() as i64, &evidence(&tail, 2), &mut emit)
            .unwrap_err();
        assert_eq!(error.code, expected);
        let error = parser
            .feed(
                (first.len() + tail.len()) as i64,
                &evidence(&next, 3),
                &mut emit,
            )
            .unwrap_err();
        assert_eq!(error.field, "continuation_requires_cut");
        parser.cut("failed_continuation").unwrap();
        if retained_bytes >= 128 {
            parser.feed(100, &evidence(&next, 4), &mut emit).unwrap();
            assert_eq!(output.len(), 1);
            assert_eq!(output[0].report.evidence.data(), &next[7..]);
        } else {
            assert!(output.is_empty());
        }
    }
}

#[test]
fn cotp_marker_honors_truncation_expedited_and_connection_boundaries() {
    let mut state = SegmentState::default();
    let ordinary = dt(&pdu(1, READ, ""), true);
    let first = dt(&[], false);
    let mut expedited = ordinary.clone();
    expedited[5] = 0x10;
    assert_eq!(state.final_continuation(&first).unwrap(), None);
    assert_eq!(state.final_continuation(&expedited).unwrap(), None);
    let report = depth::tpkt(&evidence(&expedited, 1), &Limits::default()).unwrap();
    assert_eq!(report.notes[0].code, "cotp_expedited_payload_opaque");
    for split in 0..ordinary.len() {
        assert_eq!(
            state
                .final_continuation(&ordinary[..split])
                .unwrap_err()
                .code,
            ErrorCode::Truncated
        );
    }
    assert_eq!(
        state.final_continuation(&ordinary).unwrap(),
        Some(ordinary.len())
    );
    assert_eq!(state.final_continuation(&ordinary).unwrap(), None);
    assert_eq!(state.final_continuation(&first).unwrap(), None);
    let cr = hex("0300 000b 06e0 0000 0001 00");
    assert_eq!(state.final_continuation(&cr).unwrap(), None);
    assert_eq!(state.final_continuation(&ordinary).unwrap(), None);
}

#[test]
fn product_never_decodes_a_known_final_continuation_as_a_fresh_service() {
    let first = dt(&[0x32, 1], false);
    let next = dt(&pdu(1, READ, ""), true);
    for tail in [next.clone(), dt(&[0x32], true)] {
        let split = tail.len() - 1;
        let source = capture(&[
            tcp(false, 100, 0, 2, &[]),
            tcp(false, 101, 0, 0x18, &[&first[..], &tail[..split]].concat()),
            tcp(
                false,
                101 + (first.len() + split) as u32,
                0,
                0x18,
                &[&tail[split..], &next].concat(),
            ),
        ]);
        let rows = json::lines(analyze(&source, "ics-full", EventFormat::Ndjson));
        let msgs = json::where_str(&rows, "event.data.protocol", "s7");
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0].dec_at("event.data.fields.end_of_tsdu"), 0);
        assert_eq!(msgs[1].dec_at("event.data.fields.item_count"), 2);
        assert_eq!(
            msgs[1].dec_at("event.stream_range.start"),
            (first.len() + tail.len()) as u64
        );
        let issue = json::where_str(&rows, "event.data.reason", "cotp_segmented_tsdu_end_opaque");
        assert_eq!(issue.len(), 1);
        assert_eq!(issue[0].array_at("event.evidence.spans").len(), 2);
        assert_eq!(
            issue[0].str_at("event.evidence.reconstructed_sha256"),
            sha256::hex(&tail)
        );
    }
}

#[test]
fn product_split_write_range_resolves_to_both_packets() {
    let message = dt(&pdu(1, WRITE, WRITTEN), true);
    let source = capture(&[
        tcp(false, 100, 0, 2, &[]),
        tcp(false, 101, 0, 0x18, &message[..54]),
        tcp(false, 155, 0, 0x18, &message[54..]),
    ]);
    let rows = json::lines(analyze(&source, "ics-full", EventFormat::Ndjson));
    let msgs = json::where_str(&rows, "event.data.protocol", "s7");
    assert_eq!(msgs.len(), 1);
    let event = msgs[0].at("event");
    let data = event.at("data.fields.s7_items[1].data");
    let mut bytes = vec![];
    for span in event.array_at("evidence.spans") {
        let start = span.dec_at("start");
        let at = span.dec_at("record_offset") + 16 + span.dec_at("packet_start");
        let lo = at + data.dec_at("value_start").max(start) - start;
        let hi = at + data.dec_at("value_end").min(span.dec_at("end")) - start;
        assert_eq!(hi - lo, 1);
        bytes.extend_from_slice(&source[lo as usize..hi as usize]);
    }
    assert_eq!(bytes, [0x12, 0x34]);
    assert_eq!(sha256::hex(&bytes), data.str_at("value_sha256"));
}

#[test]
fn product_gap_releases_a_pending_cotp_marker() {
    let first = dt(&[0x32, 1], false);
    let next = dt(&pdu(1, READ, ""), true);
    let source = capture(&[
        tcp(false, 100, 0, 2, &[]),
        tcp(false, 101, 0, 0x18, &first),
        tcp(false, 120, 0, 0x18, &next),
    ]);
    let rows = json::lines(analyze(&source, "ics-full", EventFormat::Ndjson));
    assert_eq!(json::where_str(&rows, "event.kind", "stream.gap").len(), 1);
    let msgs = json::where_str(&rows, "event.data.protocol", "s7");
    assert_eq!(msgs.len(), 2);
    assert_eq!(msgs[1].dec_at("event.data.fields.item_count"), 2);
}
