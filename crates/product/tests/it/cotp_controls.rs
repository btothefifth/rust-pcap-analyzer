//! Synthetic X.224 controls in RFC 1006 records. Every offset includes TPKT.
use super::bounded_events::analyze;
use pcap_evidence_core::{
    provenance::{EvidenceBytes, PacketId},
    ErrorCode,
};
use pcap_evidence_product::{
    deep::{self, Context, Limits},
    output::EventFormat,
    protocols::Protocol::S7,
};
use pcap_evidence_testkit::{
    hex::decode as hex,
    json::{self, Value},
    sha256,
    tiny_capture::{capture, tcp},
};

const CR: &str = "0300 0019 14 e0 0000 1234 00 c0010a c105616c706861 c2020102";
const CC: &str = "0300 0013 0e d0 1234 5678 00 c200 c00109 c0010b";
const DR: &str = "0300 0010 0b 80 1234 5678 03 e003aabbcc";
const DC: &str = "0300 000a 05 c0 5678 1234";

fn depth(b: &[u8], limits: &Limits) -> pcap_evidence_core::Result<deep::Report> {
    let bytes = EvidenceBytes::from_packet(
        b,
        PacketId {
            capture: [4; 32],
            frame: 1,
            record_offset: 24,
        },
        54,
    );
    deep::decode("iso_cotp", &bytes, &Context::default(), limits)
}

fn control(b: &[u8]) -> Value {
    let d = S7.decode(b).unwrap();
    assert_eq!(d.consumed, b.len());
    assert!(d.issues.contains(&"cotp_control_only"));
    let value = json::document(d.json().encode());
    assert_eq!(value.str_at("decoder_version"), "product-framing/3");
    assert!(!value.bool_at("endpoint_behavior_established"));
    assert!(!value.bool_at("payload_semantics_complete"));
    let f = value.at("fields");
    for absent in [
        "rosctr",
        "pdu_reference",
        "function",
        "s7_items",
        "end_of_tsdu",
    ] {
        assert!(!f.has(absent));
    }
    assert_eq!(f.dec_at("tpkt_length"), b.len() as u64);
    assert_eq!(f.dec_at("cotp_length_indicator"), u64::from(b[4]));
    assert_eq!(f.dec_at("tpdu_type"), u64::from(b[5]));

    let report = depth(b, &Limits::default()).unwrap();
    assert_eq!(report.protocol, "iso_cotp");
    let mut parameters = report
        .fields
        .iter()
        .filter(|x| x.name.starts_with("parameter["));
    for field in d.fields {
        if field.name != "cotp_parameters" {
            let other = report.fields.iter().find(|x| x.name == field.name).unwrap();
            assert_eq!(field.value, other.value);
            assert_eq!(field.start..field.end, other.range);
            continue;
        }
        let mut next = field.start;
        for (index, item) in f.array_at(field.name).iter().enumerate() {
            let start = item.dec_at("start") as usize;
            let end = item.dec_at("end") as usize;
            assert_eq!(start, next);
            assert_eq!(end, start + 2 + usize::from(b[start + 1]));
            assert_eq!(item.u64_at("code"), u64::from(b[start]));
            assert_eq!(item.u64_at("length"), u64::from(b[start + 1]));
            assert!(!item.bool_at("connection_context_verified"));
            assert!(!item.has("value_hex"));
            for range in item.array_at("field_ranges") {
                let name = range.str_at("name");
                let a = range.dec_at("start") as usize;
                let z = range.dec_at("end") as usize;
                assert!(item.has(name) && start <= a && a < z && z <= end);
                if name == "value_sha256" {
                    assert_eq!(a..z, start + 2..end);
                    assert_eq!(item.str_at(name), sha256::hex(&b[a..z]));
                }
            }
            let other = parameters.next().unwrap();
            assert_eq!(other.name, format!("parameter[{}]", index + 1));
            assert_eq!(other.range, start..end);
            let nested = json::document(other.value.encode());
            assert_eq!(nested.str_at("name"), item.str_at("name"));
            assert_eq!(nested.u64_at("code"), item.u64_at("code"));
            next = end;
        }
        assert_eq!(next, field.end);
        assert_eq!(next, 5 + usize::from(b[4]));
    }
    assert!(parameters.next().is_none());
    value
}

#[test]
fn cr_and_cc_retain_order_repeats_and_nil_selector_without_product_raw_values() {
    let cr = hex(CR);
    let v = control(&cr);
    assert_eq!(v.str_at("support"), "implemented-partial");
    let f = v.at("fields");
    assert_eq!(f.str_at("cotp_control"), "connection_request");
    assert_eq!(f.dec_at("source_reference"), 0x1234);
    assert_eq!(f.dec_at("destination_reference"), 0);
    assert_eq!(f.dec_at("class_option"), 0);
    assert_eq!(f.dec_at("transport_class"), 0);
    let params = f.array_at("cotp_parameters");
    assert_eq!(params[0].u64_at("tpdu_size_exponent"), 10);
    assert_eq!(params[0].u64_at("tpdu_size_bytes"), 1024);
    assert_eq!(params[1].str_at("name"), "calling_tsap");
    assert_eq!(params[1].str_at("value_sha256"), sha256::hex(b"alpha"));
    assert_eq!(params[2].str_at("name"), "called_tsap");
    assert_eq!(params[2].str_at("value_sha256"), sha256::hex(&[1, 2]));
    let report = depth(&cr, &Limits::default()).unwrap();
    let selector = report
        .fields
        .iter()
        .find(|x| x.name == "parameter[2]")
        .unwrap();
    assert_eq!(
        json::document(selector.value.encode()).str_at("value_hex"),
        "616c706861"
    );

    let cc = control(&hex(CC));
    let f = cc.at("fields");
    assert_eq!(f.str_at("cotp_control"), "connection_confirm");
    assert_eq!(f.dec_at("destination_reference"), 0x1234);
    assert_eq!(f.dec_at("source_reference"), 0x5678);
    let params = f.array_at("cotp_parameters");
    assert_eq!(params[0].str_at("name"), "responding_tsap");
    assert_eq!(params[0].u64_at("length"), 0);
    assert!(!params[0].has("value_sha256"));
    assert_eq!(params[1].u64_at("tpdu_size_bytes"), 512);
    assert_eq!(params[2].u64_at("tpdu_size_bytes"), 2048);
}

#[test]
fn disconnects_have_distinct_layouts_and_no_connection_parameters() {
    let dr = control(&hex(DR));
    let f = dr.at("fields");
    assert_eq!(f.str_at("cotp_control"), "disconnect_request");
    assert_eq!(f.dec_at("disconnect_reason"), 3);
    assert!(!f.has("class_option"));
    assert_eq!(f.str_at("cotp_parameters[0].name"), "opaque");
    assert_eq!(
        f.str_at("cotp_parameters[0].value_sha256"),
        sha256::hex(&hex("aabbcc"))
    );
    let dc = control(&hex(DC));
    let f = dc.at("fields");
    assert_eq!(f.str_at("cotp_control"), "disconnect_confirm");
    assert_eq!(f.dec_at("destination_reference"), 0x5678);
    assert_eq!(f.dec_at("source_reference"), 0x1234);
    assert!(!f.has("disconnect_reason") && !f.has("cotp_parameters"));
    assert_eq!(dc.str_at("support"), "metadata-only");
}

#[test]
fn unsupported_profiles_and_control_payloads_stay_explicit() {
    for (wire, issue) in [
        (DC, "cotp_dc_outside_class_zero"),
        (DR, "cotp_parameter_opaque"),
        (
            "0300 000b 06 80 0001 0002 80",
            "cotp_disconnect_reason_outside_class_zero",
        ),
        (
            "0300 000e 09 e0 0000 0001 20 c0010a",
            "nonzero_transport_class",
        ),
        (
            "0300 000e 09 d0 0001 0002 00 c0010c",
            "cotp_tpdu_size_outside_class_zero",
        ),
        // Complete-looking S7 header inside initial user data.
        (
            "0300 0015 06 e0 0000 0001 00 3201 0000 1234 0000 0000",
            "cotp_connection_user_data_opaque",
        ),
    ] {
        let b = hex(wire);
        let v = control(&b);
        assert!(S7.decode(&b).unwrap().issues.contains(&issue));
        let report = depth(&b, &Limits::default()).unwrap();
        assert!(report
            .notes
            .iter()
            .any(|n| n.code == issue && n.status == deep::Status::Unsupported));
        assert!(report.fields.iter().all(|f| f.name != "s7"));
        if b[5] == 0xe0 && b[10] != 0 {
            assert_eq!(v.str_at("support"), "metadata-only");
            assert_eq!(v.str_at("fields.cotp_parameters[0].name"), "opaque");
        }
    }
}

#[test]
fn only_incomplete_tpkts_can_need_more_bytes() {
    for wire in [CR, CC, DR, DC] {
        let b = hex(wire);
        for end in 0..b.len() {
            assert_eq!(S7.decode(&b[..end]).unwrap_err().code, ErrorCode::Truncated);
            assert_eq!(
                depth(&b[..end], &Limits::default()).unwrap_err().code,
                ErrorCode::Truncated
            );
        }
        assert_eq!(
            S7.decode(&[b.clone(), hex(CR)].concat()).unwrap(),
            S7.decode(&b).unwrap()
        );
    }
    for wire in [
        "0300 000a 05 e0 0000 0001",
        "0300 000b 06 e1 0000 0001 00",
        "0300 000b 06 e0 0001 0001 00",
        "0300 000b 06 d0 0001 0002 01",
        "0300 000a 05 80 0001 0002",
        "0300 000b 06 c0 0001 0002 00",
        "0300 000b 05 c0 0001 0002 00",
        "0300 000c 06 80 0001 0002 03 00",
        "0300 000d 08 80 0001 0002 03 e0ff",
        "0300 000e 08 e0 0000 0001 00 c101 aa",
        "0300 000d 08 e0 0000 0001 00 c000",
        "0300 000f 0a e0 0000 0001 00 c0020102",
        "0300 000e 09 d0 0001 0002 00 c001ff",
    ] {
        // Neither user data nor the next record may finish a malformed TLV.
        let b = [hex(wire), hex(CC)].concat();
        assert_eq!(
            S7.decode(&b).unwrap_err().code,
            ErrorCode::ProtocolFraming,
            "{wire}"
        );
        assert_eq!(
            depth(&b, &Limits::default()).unwrap_err().code,
            ErrorCode::ProtocolFraming,
            "{wire}"
        );
    }
}

#[test]
fn parameter_work_has_distinct_wire_and_configured_limits() {
    let cc = |params: Vec<u8>| {
        let mut b = hex("0300 0000 00 d0 0001 0002 00");
        b[2..4].copy_from_slice(&((11 + params.len()) as u16).to_be_bytes());
        b[4] = (6 + params.len()) as u8;
        b.extend(params);
        b
    };
    let at_limit = cc([0xc2, 0].repeat(64));
    assert_eq!(
        control(&at_limit).array_at("fields.cotp_parameters").len(),
        64
    );
    let limit = Limits {
        elements: 63,
        ..Limits::default()
    };
    let error = depth(&at_limit, &limit).unwrap_err();
    assert_eq!(error.code, ErrorCode::LimitExceeded);
    assert_eq!(error.field, "cotp_parameters");
    for b in [
        cc([0xc2, 0].repeat(65)),
        cc([vec![0xc2, 247], vec![0; 247]].concat()),
    ] {
        assert_eq!(S7.decode(&b).unwrap_err().code, ErrorCode::ProtocolFraming);
        assert_eq!(
            depth(&b, &Limits::default()).unwrap_err().code,
            ErrorCode::ProtocolFraming
        );
    }
}

#[test]
fn split_selector_and_coalesced_next_control_keep_separate_packet_evidence() {
    let cr = hex(CR);
    let cc = hex(CC);
    let source = capture(&[
        tcp(false, 100, 0, 2, &[]),
        tcp(false, 101, 0, 0x18, &cr[..18]),
        tcp(false, 119, 0, 0x18, &[&cr[18..], &cc].concat()),
    ]);
    let output = analyze(&source, "ics-full", EventFormat::Ndjson);
    let text = std::str::from_utf8(&output).unwrap();
    assert!(!text.contains("alpha") && !text.contains("616c706861"));
    let rows = json::lines(&output);
    let requests = json::where_str(
        &rows,
        "event.data.fields.cotp_control",
        "connection_request",
    );
    let confirms = json::where_str(
        &rows,
        "event.data.fields.cotp_control",
        "connection_confirm",
    );
    assert_eq!((requests.len(), confirms.len()), (1, 1));
    assert_eq!(requests[0].array_at("event.evidence.spans").len(), 2);
    assert_eq!(
        requests[0].str_at("event.evidence.reconstructed_sha256"),
        sha256::hex(&cr)
    );
    assert_eq!(
        confirms[0].dec_at("event.stream_range.start"),
        cr.len() as u64
    );
    assert_eq!(
        confirms[0].str_at("event.evidence.reconstructed_sha256"),
        sha256::hex(&cc)
    );
}
