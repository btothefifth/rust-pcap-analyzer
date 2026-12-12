//! Tiny BER literals, independent of the shared BER reader and capture tools.
use super::{depth::decode, frame::iec61850};
use crate::{
    depth::{Limits, Report, Status},
    framing::Frame,
};
use pcap_evidence_core::{
    json::Json,
    provenance::{EvidenceBytes, PacketId},
    ErrorCode, Result,
};
use pcap_evidence_testkit::{
    hex::{decode as hex, encode},
    json,
};

fn unit(tag: u8, body: &[u8]) -> Vec<u8> {
    assert!(body.len() <= 127);
    let mut out = vec![
        0,
        1,
        0,
        (10 + body.len()) as u8,
        0,
        0,
        0,
        0,
        tag,
        body.len() as u8,
    ];
    out.extend(body);
    out
}

fn depth(goose: bool, b: &[u8], limits: &Limits) -> Result<Report> {
    let packet = PacketId {
        capture: [1; 32],
        frame: 1,
        record_offset: 24,
    };
    let bytes = EvidenceBytes::from_packet(b, packet, 18);
    decode(
        if goose { "goose" } else { "sampled_values" },
        &bytes,
        limits,
    )
}

fn product(frame: &Frame) -> json::Value {
    for f in &frame.fields {
        assert!(f.start < f.end && f.end <= frame.consumed);
    }
    json::document(Json::object(frame.fields.iter().map(|f| (f.name, f.value.clone()))).encode())
}

#[test]
fn goose_ranges_signed_bounds_time_and_opaque_nested_values() {
    // No explicit simulation or ndsCom. One top-level structure, two leaves.
    let body = hex("8003616263 810203e8 820164 840800000013abcdefe5
                    850500ffffffff 860100 880101 8a0101 ab0ba2098301ff8904deadbeef");
    let mut b = unit(0x61, &body);
    let n = b.len();
    b.extend([0xaa; 9]);
    let frame = iec61850(true, &b).unwrap();
    assert_eq!(frame.consumed, n);
    assert_eq!(frame.support, "implemented-partial");
    assert!(!frame.issues.contains(&"required_goose_field_missing"));
    assert!(!frame.issues.contains(&"dataset_count_mismatch"));
    let v = product(&frame);
    assert_eq!(v.dec_at("state_number"), u64::from(u32::MAX));
    assert_eq!(v.dec_at("time_allowed_to_live_ms"), 1000);
    assert_eq!(v.dec_at("observed_dataset_entries"), 1);
    let time = v.at("iec61850_fields[3].value");
    assert_eq!(time.u64_at("seconds"), 19);
    assert_eq!(time.dec_at("fraction_24"), 0xabcdef);
    assert!(time.bool_at("clock_failure"));
    assert!(time.bool_at("clock_not_synchronized"));
    assert!(time.bool_at("leap_second_known"));
    assert_eq!(time.u64_at("accuracy_code"), 5);
    let leaf = v.at("iec61850_fields[8].value[0].value[1]");
    assert_eq!(leaf.str_at("name"), "octet_string");
    assert_eq!(leaf.dec_at("value_start"), (n - 4) as u64);
    assert_eq!(leaf.dec_at("value_end"), n as u64);
    assert_eq!(leaf.str_at("value.sha256").len(), 64);
    let encoded = frame
        .fields
        .iter()
        .map(|f| f.value.encode())
        .collect::<String>();
    assert!(!encoded.contains("deadbeef") && !encoded.contains("616263"));
    let r = depth(true, &b, &Limits::default()).unwrap();
    let find = |name| r.fields.iter().find(|f| f.name == name).unwrap();
    assert_eq!(find("gocb_ref").value, Json::from("616263"));
    assert_eq!(find("event_time.quality").range, 31..32);
    assert_eq!(r.notes.len(), 1);
    assert_eq!(r.notes[0].range, n..b.len());
}

#[test]
fn sampled_values_keep_separate_asdus_fixed_widths_and_opaque_samples() {
    let mut a = hex("800161 8202ffff 830480000001 84080000000180000040
                     850102 86020fa0 8704deadbeef 880101");
    let mut sequence = vec![0x30, a.len() as u8];
    sequence.extend_from_slice(&a);
    a[5..7].copy_from_slice(&[0, 0]);
    sequence.extend([0x30, a.len() as u8]);
    sequence.extend_from_slice(&a);
    let mut envelope = vec![0x80, 1, 2, 0xa2, sequence.len() as u8];
    envelope.extend(sequence);
    let mut b = unit(0x60, &envelope);
    b[4] = 0x80;
    let f = iec61850(false, &b).unwrap();
    assert_eq!(f.issues.len(), 2);
    let v = product(&f);
    assert_eq!(v.dec_at("header_simulation"), 1);
    assert_eq!(v.dec_at("asdu_count"), 2);
    assert_eq!(v.dec_at("observed_asdus"), 2);
    let row = v.at("iec61850_fields[1].value[0]");
    assert_eq!(row.u64_at("value[1].value"), 65535);
    assert_eq!(row.u64_at("value[2].value"), 0x80000001);
    assert_eq!(row.u64_at("value[5].value"), 4000);
    assert_eq!(row.dec_at("value[6].value.octets"), 4);
    assert_eq!(
        row.dec_at("end"),
        v.dec_at("iec61850_fields[1].value[1].start")
    );
    assert_eq!(v.u64_at("iec61850_fields[1].value[1].value[1].value"), 0);
    let report = depth(false, &b, &Limits::default()).unwrap();
    let field = report
        .fields
        .iter()
        .find(|f| f.name == "asdu[1].reference_time.quality")
        .unwrap();
    assert_eq!(b[field.range.clone()], [0x40]);
    assert_eq!(report.notes.len(), 2);
}

#[test]
fn retained_unknowns_are_hashed_and_count_disagreements_lack_authority() {
    let marker = b"opaque-marker";
    let mut body = hex("8a0101 ab00 8c0d");
    body.extend(marker);
    let b = unit(0x61, &body);
    let f = iec61850(true, &b).unwrap();
    assert!(f.issues.contains(&"dataset_count_mismatch"));
    assert!(f.issues.contains(&"goose_unknown_field"));
    assert_eq!(product(&f).dec_at("iec61850_fields[2].value.octets"), 13);
    let r = depth(true, &b, &Limits::default()).unwrap();
    assert!(r.notes.iter().any(|n| n.status == Status::Rejected));
    assert!(!r.encode().unwrap().contains(&encode(marker)));
    let ambiguous = unit(0x60, &hex("800102 800101 a200"));
    let r = depth(false, &ambiguous, &Limits::default()).unwrap();
    assert!(r.notes.iter().any(|n| n.status == Status::Ambiguous));
    assert!(!r.notes.iter().any(|n| n.code == "sv_asdu_count_mismatch"));
    assert!(iec61850(false, &ambiguous).is_err());
}

#[test]
fn malformed_forms_widths_extensions_and_limits() {
    for (goose, body) in [
        (true, "8501ff"),
        (true, "85050100000000"),
        (true, "a5020400"),
        (true, "8700"),
        (true, "840100"),
        (true, "8b00"),
        (false, "8000"),
        (false, "8003010000"),
        (false, "a2053003820101"),
        (false, "a2023100"),
        (false, "8200"),
    ] {
        let b = unit(if goose { 0x61 } else { 0x60 }, &hex(body));
        assert!(iec61850(goose, &b).is_err(), "{body}");
        assert!(depth(goose, &b, &Limits::default()).is_err(), "{body}");
    }
    let mut b = unit(0x61, &hex("8701ff ab03 830100"));
    for end in 0..b.len() {
        assert!(iec61850(true, &b[..end]).is_err());
        assert!(depth(true, &b[..end], &Limits::default()).is_err());
    }
    let limits = Limits {
        elements: 3,
        ..Limits::default()
    };
    assert_eq!(
        depth(true, &b, &limits).unwrap_err().code,
        ErrorCode::LimitExceeded
    );
    b[7] = 1;
    assert_eq!(
        iec61850(true, &b).unwrap_err().code,
        ErrorCode::UnsupportedTransport
    );
    let r = depth(true, &b, &Limits::default()).unwrap();
    assert_eq!(r.notes[0].code, "iec61850_reserved");
    assert!(!r.fields.iter().any(|f| f.name == "all_data"));
}

#[test]
fn goose_depth_preserves_known_siblings_and_uses_apdu_offsets() {
    let b = unit(0x61, &hex("8a0101 ab08 a206 85017f 8f01aa"));
    let r = depth(true, &b, &Limits::default()).unwrap();
    let data = r.fields.iter().find(|f| f.name == "all_data").unwrap();
    let tree = json::document(data.value.encode());
    let structure = tree.at("[0]");
    assert_eq!(structure.str_at("kind"), "structure");
    let integer = structure.at("value[0]");
    let opaque = structure.at("value[1]");
    assert_eq!(integer.str_at("value"), "127");
    assert_eq!(opaque.str_at("name"), "unknown_data");
    assert_eq!(opaque.str_at("value.sha256").len(), 64);
    for (element, raw) in [
        (structure, "a20685017f8f01aa"),
        (integer, "85017f"),
        (opaque, "8f01aa"),
    ] {
        let start = element.dec_at("start") as usize;
        let end = element.dec_at("end") as usize;
        assert_eq!(&b[start..end], hex(raw));
    }
}

#[test]
fn goose_data_accepts_sign_octet_and_valid_bit_string_padding() {
    let b = unit(
        0x61,
        &hex("8a0104 ab16 860900ffffffffffffffff 840100 84020780 840200ff"),
    );
    let f = iec61850(true, &b).unwrap();
    assert!(!f.issues.contains(&"goose_data_choice_or_shape"));
    let v = product(&f);
    let items = v.array_at("iec61850_fields[1].value");
    assert_eq!(items[0].str_at("name"), "unsigned");
    assert!(items[1..]
        .iter()
        .all(|item| item.str_at("name") == "bit_string"));
    let r = depth(true, &b, &Limits::default()).unwrap();
    let data = r.fields.iter().find(|f| f.name == "all_data").unwrap();
    let values = json::document(data.value.encode());
    assert_eq!(values.dec_at("[0].value"), u64::MAX);
    assert_eq!(values.str_at("[1].value.hex"), "");
    assert_eq!(values.u64_at("[2].value.unused"), 7);
    assert_eq!(values.str_at("[2].value.hex"), "80");
    assert_eq!(values.str_at("[3].value.hex"), "ff");
}

#[test]
fn goose_data_keeps_invalid_leaf_opaque_and_decodes_its_sibling() {
    for raw in [
        "8609010000000000000000", // nine significant octets
        "84020800",               // more than seven unused bits
        "840101",                 // unused bits without data
        "84020307",               // nonzero padding bits
    ] {
        let leaf = hex(raw);
        let mut body = hex("8a0101 ab00 a200");
        body[4] = (leaf.len() + 5) as u8;
        body[6] = (leaf.len() + 3) as u8;
        body.extend_from_slice(&leaf);
        body.extend(hex("85017f"));
        let b = unit(0x61, &body);
        let f = iec61850(true, &b).unwrap();
        assert!(f.issues.contains(&"goose_data_choice_or_shape"), "{raw}");
        let v = product(&f);
        let items = v.array_at("iec61850_fields[1].value[0].value");
        assert_eq!(items[0].str_at("name"), "unknown_data");
        assert_eq!(
            items[0].str_at("value.sha256"),
            pcap_evidence_testkit::sha256::hex(&leaf[2..])
        );
        assert_eq!(items[1].str_at("name"), "integer");
        let r = depth(true, &b, &Limits::default()).unwrap();
        let note = r
            .notes
            .iter()
            .find(|n| n.code == "goose_data_choice_or_shape")
            .unwrap();
        assert_eq!(note.status, Status::Unsupported);
        assert_eq!(&b[note.range.clone()], leaf);
        let data = r.fields.iter().find(|f| f.name == "all_data").unwrap();
        let values = json::document(data.value.encode());
        assert_eq!(values.at("[0].value[0]"), &items[0]);
        assert_eq!(values.str_at("[0].value[1].value"), "127");
    }
}
