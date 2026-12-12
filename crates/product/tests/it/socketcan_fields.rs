//! Complete LINKTYPE_CAN_SOCKETCAN records, including stripped padding.
use super::bounded_events::analyze;
use pcap_evidence_core::ErrorCode;
use pcap_evidence_product::{
    layer,
    output::EventFormat,
    protocols::{Decoded, Protocol::SocketCan},
};
use pcap_evidence_testkit::{capture::Pcap, hex::decode as hex, json, sha256};

fn decode(bytes: &[u8]) -> Decoded {
    let (at, d) = layer::decode(227, bytes).unwrap().unwrap();
    assert_eq!(at, 0);
    assert_eq!(d.protocol, SocketCan);
    assert_eq!(d, SocketCan.decode(bytes).unwrap());
    assert_eq!(d.consumed, bytes.len());
    assert!(d.fields.iter().all(|f| f.start < f.end && f.end <= 8));
    d
}

fn field(d: &Decoded, name: &str, value: u64, start: usize, end: usize) {
    let f = d.fields.iter().find(|f| f.name == name).unwrap();
    assert_eq!((f.start, f.end), (start, end), "{name}");
    assert_eq!(f.value, value.to_string().into(), "{name}");
}

#[test]
fn classical_uses_big_endian_id_and_a_separate_optional_length_code() {
    let b = hex("00000123 08 00 00 0b 1122334455667788");
    assert!(layer::decode(190, &b).unwrap().is_none());
    let d = decode(&b);
    assert_eq!(d.protocol.decoder_version(), "product-framing/2");
    assert_eq!(d.support, "implemented-partial");
    assert!(d.issues.is_empty());
    for (name, value, start, end) in [
        ("can_id_flags", 0x123, 0, 4),
        ("extended", 0, 0, 1),
        ("remote_request", 0, 0, 1),
        ("error_frame", 0, 0, 1),
        ("can_id", 0x123, 2, 4),
        ("data_length", 8, 4, 5),
        ("len8_dlc", 11, 7, 8),
    ] {
        field(&d, name, value, start, end);
    }
    assert!(!d.fields.iter().any(|f| f.name == "fd_flags"));
    let unpadded = hex("000007ff 01 00 00 00 aa");
    let mut padded = unpadded.clone();
    padded.resize(16, 0xcc);
    assert_eq!(decode(&unpadded).fields, decode(&padded).fields);
    field(&decode(&[0; 8]), "data_length", 0, 4, 5);
}

#[test]
fn fd_uses_the_explicit_marker_or_original_size_and_retains_the_observed_bits() {
    let b = hex("81234567 0c 07 00 00 0102030405060708090a0b0c");
    let d = decode(&b);
    assert_eq!(d.support, "implemented-partial");
    field(&d, "can_id_flags", 0x8123_4567, 0, 4);
    field(&d, "can_id", 0x0123_4567, 0, 4);
    field(&d, "extended", 1, 0, 1);
    field(&d, "data_length", 12, 4, 5);
    field(&d, "fd_flags", 7, 5, 6);
    field(&d, "bit_rate_switch", 1, 5, 6);
    field(&d, "error_state_indicator", 1, 5, 6);
    field(&d, "fdf", 1, 5, 6);
    assert!(!d.fields.iter().any(|f| f.name == "len8_dlc"));
    let mut old = hex("000007ff 08 02 00 00");
    old.resize(72, 0);
    let legacy = decode(&old);
    field(&legacy, "can_id", 0x7ff, 2, 4);
    field(&legacy, "bit_rate_switch", 0, 5, 6);
    field(&legacy, "error_state_indicator", 1, 5, 6);
    field(&legacy, "fdf", 0, 5, 6);
    field(&decode(&hex("00000001 00 04 00 00")), "fdf", 1, 5, 6);
}

#[test]
fn a_remote_request_has_no_data_and_an_error_mask_is_never_a_can_id() {
    let rtr = decode(&hex("dfffffff 08 00 00 0f"));
    field(&rtr, "can_id", 0x1fff_ffff, 0, 4);
    field(&rtr, "remote_request", 1, 0, 1);
    field(&rtr, "requested_length", 8, 4, 5);
    field(&rtr, "len8_dlc", 15, 7, 8);
    assert!(!rtr.fields.iter().any(|f| f.name == "data_length"));
    let error = decode(&hex("20000204 08 00 00 00 0011223344556677"));
    assert_eq!(error.support, "metadata-only");
    assert_eq!(error.issues, ["can_error_details_opaque"]);
    field(&error, "error_frame", 1, 0, 1);
    field(&error, "error_class", 0x204, 0, 4);
    assert!(!error.fields.iter().any(|f| f.name == "can_id"));
}

#[test]
fn the_xl_marker_takes_precedence_even_at_the_fd_record_size() {
    let mut xl = hex("00000567 80 04 0100 11223344 aa");
    xl.resize(72, 0);
    let d = decode(&xl);
    assert_eq!(d.support, "metadata-only");
    assert_eq!(d.issues, ["can_xl_unsupported"]);
    assert_eq!(d.fields.len(), 1);
    field(&d, "xl_flags", 0x80, 4, 5);
    assert_eq!(
        SocketCan.decode(&xl[..12]).unwrap_err().code,
        ErrorCode::Truncated
    );
    xl[6] = 0;
    assert_eq!(SocketCan.decode(&xl).unwrap_err().field, "can_xl_length");
}

#[test]
fn missing_bytes_and_impossible_flag_or_length_combinations_fail() {
    for (header, count) in [("00000123 08 00 00 00", 8), ("81234567 40 04 00 00", 64)] {
        let mut b = hex(header);
        b.resize(8 + count, 0);
        decode(&b);
        for cut in 0..b.len() {
            assert_eq!(
                SocketCan.decode(&b[..cut]).unwrap_err().code,
                ErrorCode::Truncated,
                "{cut}"
            );
        }
        b.push(0);
        assert_eq!(SocketCan.decode(&b).unwrap_err().field, "socketcan_frame");
    }
    for (body, name, offset) in [
        ("00000800 00 00 00 00", "can_id", 0),
        ("00000001 09 00 00 00", "can_length", 4),
        ("00000001 41 04 00 00", "can_length", 4),
        ("00000001 00 01 00 00", "can_fd_flags", 5),
        ("00000001 00 84 00 00", "can_fd_flags", 5),
        ("00000001 00 00 01 00", "can_reserved", 6),
        ("00000001 00 04 00 01", "can_reserved", 7),
        ("40000001 08 00 00 10", "can_len8_dlc", 7),
        ("40000001 00 04 00 00", "can_id_flags", 0),
        ("60000001 08 00 00 00", "can_id_flags", 0),
        ("20000001 08 04 00 00", "can_id_flags", 0),
        ("20000001 07 00 00 00", "can_length", 4),
    ] {
        let e = layer::decode(227, &hex(body)).unwrap_err();
        assert_eq!(e.code, ErrorCode::ProtocolFraming);
        assert_eq!((e.field, e.offset), (name, offset), "{body}");
    }
}

#[test]
fn snaplen_cannot_reclassify_an_old_fd_prefix_as_a_complete_classical_frame() {
    let mut fd = hex("00000123 02 00 00 00 abcd");
    fd.resize(72, 0);
    let pcap = Pcap::new(227)
        .record(1, 0, 72, &fd[..16])
        .packet(2, 0, &fd)
        .bytes();
    let rows = json::lines(analyze(&pcap, "it-light", EventFormat::Ndjson));
    let events = json::where_str(&rows, "event.data.protocol", "socketcan");
    assert_eq!(events.len(), 1);
    let e = events[0].at("event");
    assert_eq!(e.str_at("status"), "candidate");
    assert_eq!(e.dec_at("evidence.spans[0].frame"), 2);
    assert_eq!(e.dec_at("evidence.spans[0].packet_start"), 0);
    assert_eq!(e.dec_at("evidence.byte_length"), 72);
    assert_eq!(e.str_at("evidence.reconstructed_sha256"), sha256::hex(&fd));
    assert_eq!(e.at("data"), &json::document(decode(&fd).json().encode()));
}
