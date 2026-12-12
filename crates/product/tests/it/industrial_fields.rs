//! Offline binary witnesses for the product framing facade and event sinks.
//! All command fixtures are literal bytes. Only outer lengths and XORs vary.
use super::bounded_events::analyze;
use pcap_evidence_core::ErrorCode;
use pcap_evidence_product::{
    output::EventFormat,
    protocols::Protocol::{self, Ads, FinsTcp, FinsUdp, HartIp, Melsec},
    registry,
};
use pcap_evidence_testkit::{
    hex::decode as hex,
    json::{self, Value},
    packet::{Ethernet, Ipv4, Udp, ETHERTYPE_IPV4},
    sha256,
    tiny_capture::{capture, tcp},
};

#[track_caller]
fn decode(p: Protocol, b: &[u8]) -> Value {
    let d = p.decode(b).unwrap();
    assert_eq!(d.consumed, b.len());
    let object = json::document(d.json().encode_bounded(16384).unwrap());
    assert!(!object.bool_at("endpoint_behavior_established"));
    assert!(!object.bool_at("payload_semantics_complete"));
    let fields = object.at("fields");
    for f in object.array_at("field_ranges") {
        let name = f.str_at("name");
        let range = f.dec_at("start") as usize..f.dec_at("end") as usize;
        assert!(range.start < range.end && range.end <= b.len());
        let value = fields.str_at(name);
        if name.ends_with("_sha256") {
            assert_eq!(value, sha256::hex(&b[range]), "{name}");
        }
    }
    object
}

fn fields(p: Protocol, b: &[u8]) -> Value {
    let d = decode(p, b);
    assert_eq!(d.str_at("support"), "implemented-partial");
    d.at("fields").clone()
}

#[track_caller]
fn malformed(p: Protocol, b: &[u8]) {
    let e = p.decode(b).unwrap_err();
    assert_eq!(e.code, ErrorCode::ProtocolFraming, "{p:?} {b:02x?}");
}

fn fins_tcp(command: u32, body: &[u8]) -> Vec<u8> {
    let mut b = b"FINS".to_vec();
    b.extend((8 + body.len() as u32).to_be_bytes());
    b.extend(command.to_be_bytes());
    b.extend([0; 4]);
    b.extend(body);
    b
}

const FINS_READ: &str = "800002 000100 000200 7f 0101 82 000a00 000a";

#[test]
fn fins_read_keeps_udp_and_tcp_routing_and_offsets_distinct() {
    // W342 §3-4-1 reads ten words from D00010.
    let udp = hex(FINS_READ);
    let tcp = fins_tcp(2, &udp);
    let u = fields(FinsUdp, &udp);
    let t = fields(FinsTcp, &tcp);
    assert_eq!(u.dec_at("command"), 0x0101);
    assert_eq!(t.dec_at("command"), 2);
    assert_eq!(t.dec_at("fins_command"), 0x0101);
    for f in [u, t] {
        assert_eq!(f.dec_at("destination_node"), 1);
        assert_eq!(f.dec_at("source_node"), 2);
        assert_eq!(f.dec_at("service_id"), 127);
        assert_eq!(f.dec_at("response_required"), 1);
        assert_eq!(f.dec_at("memory_area"), 0x82);
        assert_eq!(f.dec_at("word_address"), 10);
        assert_eq!(f.dec_at("element_count"), 10);
        assert_eq!(f.dec_at("element_bytes"), 2);
    }
    for (p, b, offset) in [(FinsUdp, &udp, 13), (FinsTcp, &tcp, 29)] {
        let d = p.decode(b).unwrap();
        let word = d.fields.iter().find(|f| f.name == "word_address").unwrap();
        assert_eq!(word.start..word.end, offset..offset + 2);
        for i in 0..b.len() {
            if let Ok(short) = p.decode(&b[..i]) {
                assert_eq!((p, i, short.support), (FinsUdp, 12, "metadata-only"));
                assert!(short.issues.contains(&"fins_memory_request_body_missing"));
            }
        }
    }
}

#[test]
fn fins_tcp_node_exchange_is_separate_from_routed_frames() {
    assert_eq!(
        fields(FinsTcp, &fins_tcp(0, &[0; 4])).dec_at("client_node"),
        0
    );
    let nodes = fields(FinsTcp, &fins_tcp(1, &hex("000000fe 00000002")));
    assert_eq!(nodes.dec_at("client_node"), 254);
    assert_eq!(nodes.dec_at("server_node"), 2);
    malformed(FinsTcp, &fins_tcp(1, &[0; 8]));
    malformed(FinsTcp, &fins_tcp(0, &[0, 0, 0, 255]));
    malformed(FinsTcp, &fins_tcp(3, &[0]));
    malformed(FinsTcp, &fins_tcp(2, &[0; 11]));
    malformed(FinsTcp, &fins_tcp(2, &hex("c00002 000200 000100 7f 0101")));
    let mut error = fins_tcp(1, &[0; 8]);
    error[15] = 0x22;
    let d = decode(FinsTcp, &error);
    assert!(!d.has("fields.client_node"));
    assert_eq!(d.dec_at("fields.error_code"), 0x22);
    assert_eq!(
        decode(FinsTcp, &fins_tcp(9, &[1])).str_at("support"),
        "metadata-only"
    );
}

#[test]
fn fins_memory_counts_are_typed_by_area_including_zero_items() {
    let build = |tail: &str| hex(&format!("810002 000100 000200 7f {tail}"));
    let b = build("0102 02 00100f 0003 010001");
    let f = fields(FinsUdp, &b);
    assert_eq!(f.dec_at("element_bytes"), 1);
    assert_eq!(f.dec_at("bit_address"), 15);
    assert_eq!(f.dec_at("response_required"), 0);
    assert_eq!(f.str_at("write_data_sha256"), sha256::hex(&[1, 0, 1]));
    let fill = fields(FinsUdp, &build("0103 b1 000200 0020 1234"));
    assert_eq!(fill.dec_at("element_count"), 32);
    let transfer = fields(FinsUdp, &build("0105 82000200 b0000300 0020"));
    assert_eq!(transfer.dec_at("target_word_address"), 3);
    assert_eq!(transfer.dec_at("target_memory_area"), 0xb0);
    for tail in ["0101 82 000100 0000", "0102 82 000100 0000"] {
        assert_eq!(fields(FinsUdp, &build(tail)).dec_at("element_count"), 0);
    }
    for tail in [
        "0101 82 000100 0001 00",
        "0101 82 000101 0001",
        "0102 02 000110 0001 01",
        "0102 02 000100 0001 02",
        "0102 82 000100 0001 01",
        "0102 82 000100 ffff 01",
        "0103 02 000100 0001 0001",
        "0105 82000200 b0000301 0001",
    ] {
        malformed(FinsUdp, &build(tail));
    }
    let unknown = decode(FinsUdp, &build("0102 ff 000201 0001 00ff00"));
    assert!(unknown.has("fields.opaque_data_sha256"));
    assert!(!unknown.has("fields.element_bytes"));
}

#[test]
fn fins_multiple_reads_check_every_item_without_inventing_request_context() {
    let request = hex("800002 000100 000200 7f 0104 82000100 02000202");
    let response = hex("c00002 000200 000100 7f 0104 0000 821234 0201");
    for b in [&request, &response] {
        let f = fields(FinsUdp, b);
        assert_eq!(f.dec_at("memory_item_count"), 2);
        assert!(f.has("memory_items_sha256"));
        malformed(FinsUdp, &b[..b.len() - 1]);
    }
    let mut many = request[..12].to_vec();
    many.extend([0x82, 0, 1, 0].repeat(167));
    assert_eq!(fields(FinsUdp, &many).dec_at("memory_item_count"), 167);
    many.extend([0x82, 0, 1, 0]);
    malformed(FinsUdp, &many);
    let read = decode(FinsUdp, &hex("c00002 000200 000100 7f 0101 0000 0100"));
    assert!(read.has("fields.opaque_data_sha256"));
    assert!(!read.has("fields.word_address"));
    let ack = fields(FinsUdp, &hex("c00002 000200 000100 7f 0102 0000"));
    assert_eq!(ack.dec_at("end_code"), 0);
    let error = decode(FinsUdp, &hex("c00002 000200 000100 7f 0104 1101 ff"));
    assert_eq!(error.dec_at("fields.end_code"), 0x1101);
    assert!(!error.has("fields.memory_item_count"));
}

#[test]
fn fins_checks_control_and_limits_in_both_transports() {
    let mut b = hex("800002 000100 000200 7f 9999");
    b.resize(2012, 0);
    for (p, raw) in [(FinsUdp, b.clone()), (FinsTcp, fins_tcp(2, &b))] {
        assert_eq!(decode(p, &raw).str_at("support"), "metadata-only");
    }
    b.push(0);
    malformed(FinsUdp, &b);
    malformed(FinsTcp, &fins_tcp(2, &b));
    for (at, value) in [(0, 0x82), (1, 1), (2, 8)] {
        let mut b = hex(FINS_READ);
        b[at] = value;
        malformed(FinsUdp, &b);
        malformed(FinsTcp, &fins_tcp(2, &b));
    }
}

fn ads(command: u16, flags: u16, data: &[u8]) -> Vec<u8> {
    let mut raw = vec![0, 0];
    raw.extend((32 + data.len() as u32).to_le_bytes());
    raw.extend(hex("01 02 03 04 01 01 5303 0a 14 1e 28 01 01 0080"));
    raw.extend(command.to_le_bytes());
    raw.extend(flags.to_le_bytes());
    raw.extend((data.len() as u32).to_le_bytes());
    raw.extend(hex("00000000 12345678"));
    raw.extend(data);
    raw
}

#[test]
fn ads_read_write_body_and_return_size_do_not_share_a_length() {
    let data = hex("03f00000 78563412 00010000 03000000 414243");
    let f = fields(Ads, &ads(9, 4, &data));
    assert_eq!(f.str_at("target_net_id"), "1.2.3.4.1.1");
    assert_eq!(f.str_at("source_net_id"), "10.20.30.40.1.1");
    assert_eq!(f.dec_at("target_port"), 851);
    assert_eq!(f.dec_at("source_port"), 32768);
    assert_eq!(f.dec_at("invoke_id"), 0x78563412);
    assert_eq!(f.dec_at("index_group"), 0xf003);
    assert_eq!(f.dec_at("index_offset"), 0x12345678);
    assert_eq!(f.dec_at("read_length"), 256);
    assert_eq!(f.dec_at("write_length"), 3);
    assert_eq!(f.str_at("write_data_sha256"), sha256::hex(b"ABC"));
    for cmd in [2, 9] {
        let result = fields(Ads, &ads(cmd, 5, &hex("00000000 02000000 cafe")));
        assert_eq!(result.dec_at("returned_length"), 2);
        assert_eq!(
            result.str_at("read_data_sha256"),
            sha256::hex(&[0xca, 0xfe])
        );
        assert!(!result.has("index_group"));
        malformed(Ads, &ads(cmd, 5, &hex("00000000 ffffffff cafe")));
    }
    fields(Ads, &ads(2, 4, &data[..12]));
    fields(Ads, &ads(3, 4, &hex("11223344 01000000 02000000 0102")));
    malformed(Ads, &ads(3, 4, &data[..12]));
    malformed(Ads, &ads(9, 4, &data[..18]));
}

#[test]
fn ads_devices_states_and_results_stay_separate_from_ams_errors() {
    for cmd in [1, 4] {
        fields(Ads, &ads(cmd, 4, &[]));
        malformed(Ads, &ads(cmd, 4, &[0]));
    }
    let mut info = hex("00000000 03 01 3412");
    info.extend(*b"private-hostname");
    let raw = ads(1, 5, &info);
    let f = fields(Ads, &raw);
    assert_eq!(f.dec_at("version_build"), 0x1234);
    assert_eq!(
        f.str_at("device_name_sha256"),
        sha256::hex(b"private-hostname")
    );
    assert!(!Ads
        .decode(&raw)
        .unwrap()
        .json()
        .encode()
        .contains("private-hostname"));
    let state = fields(Ads, &ads(4, 5, &hex("00000000 0500 0201")));
    assert_eq!(state.dec_at("ads_state"), 5);
    assert_eq!(state.dec_at("device_state"), 258);
    fields(Ads, &ads(5, 4, &hex("0600 0100 00000000")));
    for cmd in [3, 5, 7] {
        fields(Ads, &ads(cmd, 5, &[0; 4]));
        malformed(Ads, &ads(cmd, 5, &[0; 5]));
    }
    let mut ams = ads(4, 5, &hex("00000000 0500 0000"));
    ams[30] = 3;
    let header_error = decode(Ads, &ams);
    assert!(!header_error.has("fields.result"));
    let result = fields(Ads, &ads(4, 5, &hex("04070000 0500 0000")));
    assert_eq!(result.dec_at("result"), 0x704);
    assert!(!result.has("ads_state"));
    let non_ads = decode(Ads, &ads(4, 0, &[]));
    assert_eq!(non_ads.str_at("support"), "metadata-only");
}

#[test]
fn ads_subscription_fields_and_notification_nested_extents() {
    let mut spec = hex("03f00000 02000000 02000000 04000000 20000000 10000000");
    spec.extend([0; 16]);
    assert_eq!(fields(Ads, &ads(6, 4, &spec)).dec_at("cycle_time"), 16);
    spec[39] = 1;
    malformed(Ads, &ads(6, 4, &spec));
    let added = fields(Ads, &ads(6, 5, &hex("00000000 34120000")));
    let deleted = fields(Ads, &ads(7, 4, &hex("34120000")));
    assert_eq!(
        added.dec_at("notification_handle"),
        deleted.dec_at("notification_handle")
    );
    let n = hex("1a000000 01000000 8877665544332211 01000000 34120000 02000000 1234");
    let sample = fields(Ads, &ads(8, 4, &n));
    assert_eq!(sample.dec_at("timestamp_filetime"), 0x1122_3344_5566_7788);
    assert_eq!(sample.dec_at("notification_handle"), 0x1234);
    assert_eq!(
        sample.str_at("sample_data_sha256"),
        sha256::hex(&[0x12, 0x34])
    );
    for at in [0, 4, 16, 24] {
        let mut bad = n.clone();
        bad[at..at + 4].fill(255);
        malformed(Ads, &ads(8, 4, &bad));
    }
    let mut repeated = n.clone();
    repeated.extend(&n[8..]);
    repeated[0] = 48;
    repeated[4] = 2;
    let multiple = fields(Ads, &ads(8, 4, &repeated));
    assert_eq!(multiple.dec_at("stamp_count"), 2);
    assert!(!multiple.has("notification_handle"));
    assert!(multiple.has("opaque_data_sha256"));
    repeated[4] = 1;
    malformed(Ads, &ads(8, 4, &repeated));
}

fn melsec(response: bool, data: &str) -> Vec<u8> {
    let mut b = hex("5000 02 ff ff03 07");
    if response {
        b[0] = 0xd0;
    }
    let data = hex(data);
    b.extend((data.len() as u16).to_le_bytes());
    b.extend(data);
    b
}

#[test]
fn melsec_batch_reads_and_writes_distinguish_address_width_and_units() {
    let f = fields(Melsec, &melsec(false, "1000 0104 0000 563412 a8 0200"));
    assert_eq!(f.dec_at("monitoring_timer"), 16);
    assert_eq!(f.dec_at("network"), 2);
    assert_eq!(f.dec_at("station_number"), 255);
    assert_eq!(f.dec_at("module_io_number"), 0x3ff);
    assert_eq!(f.dec_at("multidrop_station"), 7);
    assert_eq!(f.dec_at("device_number"), 0x123456);
    assert_eq!(f.dec_at("device_code"), 0xa8);
    assert_eq!(f.str_at("access_unit"), "word");
    let wide = fields(
        Melsec,
        &melsec(false, "1000 0114 0200 78563412 a800 0200 34127856"),
    );
    assert_eq!(wide.dec_at("device_number"), 0x1234_5678);
    assert_eq!(wide.dec_at("device_points"), 2);
    assert_eq!(
        wide.str_at("write_data_sha256"),
        sha256::hex(&hex("34127856"))
    );
    let bits = fields(
        Melsec,
        &melsec(false, "1000 0114 0100 0a0000 90 0500 101010"),
    );
    assert_eq!(bits.str_at("access_unit"), "bit");
    assert_eq!(bits.dec_at("device_points"), 5);
    for data in [
        "1000 0104 0000 000000 a8 0000",
        "1000 0104 0000 000000 a8 c103",
        "1000 0104 0300 00000000 9000 011c",
        "1000 0104 0000 000000 a8 0100 00",
        "1000 0114 0100 000000 90 0100 11",
        "1000 0114 0100 000000 90 0200 20",
        "1000 0114 0100 000000 90 0300 11",
        "1000 0114 0000 000000 a8 0200 1112",
    ] {
        malformed(Melsec, &melsec(false, data));
    }
    fields(Melsec, &melsec(false, "1000 0104 0300 00000000 9000 001c"));
    fields(Melsec, &melsec(false, "1000 0104 0000 000000 a8 c003"));
    let ext = decode(Melsec, &melsec(false, "1000 0104 8000 000000 a8 0200"));
    assert!(!ext.has("fields.device_number"));
    assert!(ext.has("fields.opaque_data_sha256"));
}

#[test]
fn melsec_random_counts_select_word_double_word_and_set_reset_sizes() {
    let read = fields(
        Melsec,
        &melsec(false, "1000 0304 0000 0101 010000a8 020000a8"),
    );
    assert_eq!(read.dec_at("word_points"), 1);
    assert_eq!(read.dec_at("double_word_points"), 1);
    assert_eq!(
        read.str_at("word_items_sha256"),
        sha256::hex(&hex("010000a8"))
    );
    assert_eq!(
        read.str_at("double_word_items_sha256"),
        sha256::hex(&hex("020000a8"))
    );
    let write = fields(
        Melsec,
        &melsec(false, "1000 0214 0200 0001 78563412 a800 11223344"),
    );
    assert_eq!(write.dec_at("device_number"), 0x1234_5678);
    assert_eq!(
        write.str_at("write_data_sha256"),
        sha256::hex(&hex("11223344"))
    );
    fields(Melsec, &melsec(false, "1000 0214 0100 01 000000 90 01"));
    fields(
        Melsec,
        &melsec(false, "1000 0214 0300 01 00000000 9000 0100"),
    );
    for data in [
        "1000 0304 0000 0000",
        "1000 0304 0000 0101 000000a8",
        "1000 0214 0200 0001 78563412 a800 1122",
        "1000 0214 0100 01 000000 90 02",
        "1000 0214 0300 01 00000000 9000 0101",
    ] {
        malformed(Melsec, &melsec(false, data));
    }
}

#[test]
fn melsec_success_cannot_identify_a_command_but_error_information_can() {
    let ok = decode(Melsec, &melsec(true, "0000 0104 0000"));
    assert!(!ok.has("fields.command"));
    assert!(ok.has("fields.opaque_data_sha256"));
    let error = fields(Melsec, &melsec(true, "51c0 03 04 0102 05 0104 0000 abcd"));
    assert_eq!(error.dec_at("end_code"), 0xc051);
    assert_eq!(error.dec_at("command"), 0x0401);
    assert_eq!(error.dec_at("error_station_number"), 4);
    assert_eq!(error.dec_at("error_module_io_number"), 0x201);
    assert_eq!(error.dec_at("error_multidrop_station"), 5);
    assert_eq!(
        error.str_at("opaque_data_sha256"),
        sha256::hex(&[0xab, 0xcd])
    );
    malformed(Melsec, &melsec(true, "51c0 03 04 0102 05 0104 00"));
    malformed(Melsec, &melsec(false, "1000 0104"));
}

fn hart(kind: u8, id: u8, body: &[u8]) -> Vec<u8> {
    let mut b = vec![1, kind, id, 0, 0x12, 0x34];
    b.extend((8 + body.len() as u16).to_be_bytes());
    b.extend(body);
    b
}

fn token(kind: u8, data: &str) -> Vec<u8> {
    let mut pdu = hex(data);
    pdu.push(pdu.iter().fold(0, |a, b| a ^ b));
    hart(kind, 3, &pdu)
}

#[test]
fn hart_session_control_lengths_nak_and_unsupported_messages() {
    for kind in [0, 1] {
        let f = fields(HartIp, &hart(kind, 0, &hex("01 0000ea60")));
        assert_eq!(f.dec_at("inactivity_close_ms"), 60_000);
        assert_eq!(f.dec_at("sequence"), 0x1234);
        malformed(HartIp, &hart(kind, 0, &[1, 0, 0]));
        for id in [1, 2] {
            decode(HartIp, &hart(kind, id, &[]));
            malformed(HartIp, &hart(kind, id, &[0]));
        }
    }
    let mut nak = hart(15, 0, &[]);
    nak[3] = 8;
    assert!(registry::signature(HartIp, &nak));
    assert_eq!(decode(HartIp, &nak).dec_at("fields.status"), 8);
    nak[1] = 0x1f;
    assert!(!registry::signature(HartIp, &nak));
    malformed(HartIp, &nak);
    let unknown = decode(HartIp, &hart(1, 4, &[1, 2]));
    assert_eq!(unknown.str_at("support"), "metadata-only");
    assert!(!unknown.has("fields.command"));
}

#[test]
fn hart_short_and_long_token_address_checksums_and_revision_7_identity() {
    let short = hart(0, 3, &hex("02 80 00 00 82"));
    let f = fields(HartIp, &short);
    assert_eq!(f.dec_at("polling_address"), 0);
    assert_eq!(f.dec_at("primary_master"), 1);
    let long = token(
        1,
        "86 9234010203 00 18 0080 fe1234 05 07 03 04 0b 00 010203 0504 0102 00 1234 5678 01",
    );
    let f = fields(HartIp, &long);
    assert_eq!(f.dec_at("device_status"), 0x80);
    assert_eq!(f.dec_at("address_device_type_low14"), 0x1234);
    assert_eq!(f.dec_at("address_device_id"), 0x010203);
    assert_eq!(f.dec_at("device_id"), 0x010203);
    assert_eq!(f.dec_at("protocol_revision"), 7);
    assert_eq!(f.dec_at("manufacturer_id"), 0x1234);
    assert_eq!(f.dec_at("configuration_change_counter"), 0x0102);
    let mut wrong = long.clone();
    wrong[13] ^= 1;
    let e = HartIp.decode(&wrong).unwrap_err();
    assert_eq!(e.code, ErrorCode::Checksum);
    assert_eq!(e.offset as usize, long.len() - 1);
    malformed(HartIp, &token(1, "86 9234010203 00 01 00"));
    malformed(HartIp, &token(0, "86 9234010203 00 00"));
    malformed(HartIp, &token(1, "86 9234010203 00 07 0000 fe1234 05 07"));
    let extended = fields(HartIp, &token(1, "86 9234010203 1f 06 0000 0201 0102"));
    assert_eq!(extended.dec_at("extended_command"), 513);
    assert!(extended.has("opaque_data_sha256"));
    malformed(HartIp, &token(0, "82 9234010203 1f 01 02"));
}

#[test]
fn hart_short_address_measurement_replies_stay_opaque() {
    let short = token(1, "06 80 01 07 0000 20 41200000");
    let d = decode(HartIp, &short);
    assert_eq!(d.dec_at("fields.command"), 1);
    assert_eq!(d.dec_at("fields.response_code"), 0);
    assert_eq!(
        d.str_at("issues[0]"),
        "hart_short_response_command_unsupported"
    );
    assert!(d.has("fields.opaque_data_sha256"));
    assert!(!d.has("fields.primary_variable_bits"));
    let identity = token(
        1,
        "06 80 00 18 0080 fe1234 05 07 03 04 0b 00 010203 0504 0102 00 1234 5678 01",
    );
    let f = fields(HartIp, &identity);
    assert_eq!(f.dec_at("protocol_revision"), 7);
    assert_eq!(f.dec_at("device_id"), 0x010203);
}

#[test]
fn hart_dynamic_variables_preserve_float_patterns_and_nonzero_status() {
    let primary = fields(HartIp, &token(1, "86 9234010203 01 07 0000 20 7fc00001"));
    assert_eq!(primary.dec_at("primary_variable_bits"), 0x7fc0_0001);
    let current = fields(
        HartIp,
        &token(1, "86 9234010203 02 0a 0000 40800000 80000000"),
    );
    assert_eq!(current.dec_at("loop_current_bits"), 0x4080_0000);
    assert_eq!(current.dec_at("percent_range_bits"), 0x8000_0000);
    let published = fields(
        HartIp,
        &token(
            2,
            "81 d234010203 03 1a 0000 40800000 20 41200000 21 41300000 22 41400000 23 41500000",
        ),
    );
    assert_eq!(published.dec_at("burst_mode"), 1);
    assert_eq!(published.dec_at("quaternary_variable_units"), 0x23);
    assert_eq!(published.dec_at("quaternary_variable_bits"), 0x4150_0000);
    let error = fields(HartIp, &token(1, "86 9234010203 01 02 0500"));
    assert_eq!(error.dec_at("response_code"), 5);
    assert!(!error.has("primary_variable_bits"));
    malformed(HartIp, &token(1, "86 9234010203 01 08 0000 20 7fc00001"));
    malformed(HartIp, &token(1, "86 9234010203 03 06 0000 40800000"));
}

fn stream_cases() -> [(Protocol, Vec<u8>, &'static str, usize); 4] {
    [
        (FinsTcp, fins_tcp(2, &hex(FINS_READ)), "word_address", 30),
        (
            Ads,
            ads(2, 4, &hex("00400000 78563412 04000000")),
            "index_offset",
            43,
        ),
        (
            HartIp,
            token(1, "86 9234010203 01 07 0000 20 41200000"),
            "primary_variable_bits",
            21,
        ),
        (
            Melsec,
            melsec(false, "1000 0104 0000 563412 a8 0200"),
            "device_number",
            17,
        ),
    ]
}

#[test]
fn incomplete_streams_and_malformed_complete_units_are_distinguished() {
    for (p, valid, _, _) in stream_cases() {
        for end in 0..valid.len() {
            assert_eq!(
                p.decode(&valid[..end]).unwrap_err().code,
                ErrorCode::Truncated,
                "{p:?} at {end}"
            );
        }
        let mut joined = valid.repeat(2);
        assert_eq!(p.decode(&joined).unwrap(), p.decode(&valid).unwrap());
        // Shorten just the first frame. Its final byte and the following
        // frame still exist in the stream and must not complete its body.
        match p {
            FinsTcp => joined[7] -= 1,
            Ads => {
                joined[2] -= 1;
                joined[26] -= 1;
            }
            HartIp => joined[7] -= 1,
            Melsec => joined[7] -= 1,
            _ => unreachable!(),
        }
        malformed(p, &joined);
    }
}

// Resolve event spans in the independent classic PCAP, including each
// 16-byte record header, then compare field ranges with the original bytes.
fn verify_event(source: &[u8], event: &Value, p: Protocol, data: &[u8]) {
    let mut reconstructed = vec![];
    for span in event.array_at("evidence.spans") {
        let start = span.dec_at("start") as usize;
        let end = span.dec_at("end") as usize;
        assert_eq!(start, reconstructed.len());
        let at = (span.dec_at("record_offset") + 16 + span.dec_at("packet_start")) as usize;
        reconstructed.extend_from_slice(&source[at..at + end - start]);
    }
    assert_eq!(reconstructed, data);
    assert_eq!(
        event.str_at("evidence.reconstructed_sha256"),
        sha256::hex(data)
    );
    assert_eq!(event.at("data"), &decode(p, data));
}

#[test]
fn product_events_bind_split_fields_and_coalesced_messages_to_packet_bytes() {
    for (p, b, field, split) in stream_cases() {
        let source = capture(&[
            tcp(false, 100, 0, 2, &[]),
            tcp(false, 101, 0, 0x18, &b[..split]),
            tcp(
                false,
                101 + split as u32,
                0,
                0x18,
                &[&b[split..], &b].concat(),
            ),
        ]);
        let rows = json::lines(analyze(&source, "ics-full", EventFormat::Ndjson));
        assert_eq!(
            rows.last().unwrap().str_at("event.kind"),
            "capture.complete"
        );
        let messages: Vec<_> = json::where_str(&rows, "event.kind", "protocol.message")
            .into_iter()
            .map(|row| row.at("event"))
            .filter(|e| e.str_at("protocol") == p.name())
            .collect();
        assert_eq!(messages.len(), 2, "{p:?}");
        for (i, msg) in messages.iter().enumerate() {
            verify_event(&source, msg, p, &b);
            assert_eq!(msg.dec_at("stream_range.start"), (i * b.len()) as u64);
            assert_eq!(msg.dec_at("stream_range.end"), ((i + 1) * b.len()) as u64);
        }
        let spans = messages[0].array_at("evidence.spans");
        assert_eq!(spans.len(), 2);
        assert_eq!(spans[0].dec_at("end"), split as u64);
        let ranges = messages[0].array_at("data.field_ranges");
        let range = json::where_str(ranges, "name", field)[0];
        assert!(range.dec_at("start") < split as u64 && range.dec_at("end") > split as u64);
        assert_eq!(
            messages[1].dec_at("evidence.spans[0].packet_start"),
            (54 + b.len() - split) as u64
        );
        #[cfg(feature = "binary")]
        {
            let tlv = analyze(&source, "ics-full", EventFormat::Tlv);
            assert!(tlv.starts_with(pcap_evidence_product::tlv::MAGIC));
            assert!(tlv.windows(field.len()).any(|s| s == field.as_bytes()));
        }
    }
}

#[test]
fn fins_datagram_is_a_product_candidate_on_unrelated_ports() {
    let src = [192, 0, 2, 1];
    let dst = [192, 0, 2, 2];
    let data = hex(FINS_READ);
    let udp = Udp::new(1000, 2000).datagram_ipv4(src, dst, &data);
    let packet = Ethernet::new(ETHERTYPE_IPV4).frame(&Ipv4::new(src, dst, 17).packet(&udp));
    let source = capture(&[packet]);
    let rows = json::lines(analyze(&source, "ics-full", EventFormat::Ndjson));
    let msgs = json::where_str(&rows, "event.data.protocol", "fins_udp");
    assert_eq!(msgs.len(), 1);
    let msg = msgs[0].at("event");
    assert!(msg.at("stream_range").is_null());
    assert_eq!(msg.dec_at("evidence.spans[0].packet_start"), 42);
    verify_event(&source, msg, FinsUdp, &data);
}

#[test]
fn melsec_legacy_station_is_the_multidrop_address() {
    let f = fields(Melsec, &melsec(false, "1000 0104 0000 563412 a8 0200"));
    assert_eq!(f.dec_at("station"), f.dec_at("multidrop_station"));
    assert_ne!(f.dec_at("station"), f.dec_at("station_number"));
}
