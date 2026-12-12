//! Synthetic IEEE 802.3 LLC BPDUs. The literal roots, bridge and timer
//! fractions distinguish adjacent fields even when the layout is similar.
use super::bounded_events::analyze;
use pcap_evidence_core::{
    provenance::{EvidenceBytes, PacketId},
    ErrorCode, Result,
};
use pcap_evidence_product::{
    deep::{self, Context, Limits},
    layer,
    output::EventFormat,
    protocols::Protocol::Stp,
};
use pcap_evidence_testkit::{
    hex::decode as hex,
    json::{self, Value},
    packet::Ethernet,
    sha256,
    tiny_capture::capture,
};

fn configuration() -> Vec<u8> {
    hex("0000 00 00 81 8000020000000001 01020304 9000020000000002
         8007 0180 1400 0201 0f00")
}

fn rapid() -> Vec<u8> {
    let mut b = configuration();
    b[2..5].copy_from_slice(&[2, 2, 0x7a]);
    b.push(0);
    b
}

fn multiple(n: u16) -> Vec<u8> {
    let mut b = rapid();
    b[2] = 3;
    b.extend((64 + 16 * n).to_be_bytes());
    b.push(0);
    b.extend(b"zone");
    b.resize(71, 0);
    b.extend(hex(
        "0123 000102030405060708090a0b0c0d0e0f 12345678 a000020000000003 15",
    ));
    assert_eq!(b.len(), 102);
    for i in 0..n {
        b.push(if i == 0 { 0x8f } else { 0x74 });
        b.extend((0xb321 + i).to_be_bytes());
        b.extend(hex("020000000004 11223344 c0 d0 12"));
    }
    b
}

fn decode(b: &[u8]) -> Value {
    let d = Stp.decode(b).unwrap();
    assert_eq!(d.consumed, b.len());
    let v = json::document(d.json().encode());
    assert_eq!(v.str_at("decoder_version"), "product-framing/3");
    assert_eq!(v.str_at("support"), "implemented-partial");
    assert!(!v.bool_at("endpoint_behavior_established"));
    assert!(!v.bool_at("payload_semantics_complete"));
    for field in v.array_at("field_ranges") {
        assert!(v.at("fields").has(field.str_at("name")));
        assert!(field.dec_at("start") < field.dec_at("end"));
        assert!(field.dec_at("end") <= b.len() as u64);
    }
    v
}

fn depth(b: &[u8], limits: &Limits) -> Result<deep::Report> {
    let raw = EvidenceBytes::from_packet(
        b,
        PacketId {
            capture: [1; 32],
            frame: 1,
            record_offset: 24,
        },
        25,
    );
    deep::decode("stp", &raw, &Context::default(), limits)
}

fn check_range(v: &Value, name: &str, start: u64, end: u64) {
    let ranges = json::where_str(v.array_at("field_ranges"), "name", name);
    assert_eq!(ranges.len(), 1, "{name}");
    assert_eq!(
        (ranges[0].dec_at("start"), ranges[0].dec_at("end")),
        (start, end),
        "{name}"
    );
}

#[test]
fn notification_configuration_and_rapid_have_distinct_fields() {
    let tcn = decode(&hex("0000 00 80"));
    assert_eq!(tcn.dec_at("fields.bpdu_type"), 128);
    assert!(!tcn.has("fields.flags"));
    assert_eq!(tcn.array_at("field_ranges").len(), 3);
    let config = decode(&configuration());
    let fields = config.at("fields");
    assert_eq!(fields.dec_at("topology_change_ack"), 1);
    assert_eq!(fields.dec_at("topology_change"), 1);
    assert_eq!(fields.str_at("bridge_id"), "9000020000000002");
    assert!(!fields.has("port_role"));
    assert!(!fields.has("version1_length"));
    let rstp = decode(&rapid());
    let fields = rstp.at("fields");
    assert_eq!(fields.dec_at("port_role"), 2);
    assert_eq!(fields.dec_at("topology_change"), 0);
    for flag in ["proposal", "learning", "forwarding", "agreement"] {
        assert_eq!(fields.dec_at(flag), 1);
        check_range(&rstp, flag, 4, 5);
    }
    assert!(!fields.has("topology_change_ack"));
    assert_eq!(fields.dec_at("version1_length"), 0);
    assert!(!fields.has("version3_length"));
    assert_eq!(fields.dec_at("message_age_ticks_256"), 384);
    assert_eq!(fields.dec_at("hello_time_ticks_256"), 513);
    let r = depth(&rapid(), &Limits::default()).unwrap();
    let age = r.fields.iter().find(|f| f.name == "message_age").unwrap();
    assert_eq!(age.range, 27..29);
    let timer = json::document(age.value.encode());
    assert_eq!(timer.u64_at("ticks"), 384);
    assert_eq!(timer.dec_at("ticks_per_second"), 256);
}

#[test]
fn cist_and_msti_fields_keep_distinct_ids_ranges_and_order() {
    let b = multiple(2);
    let v = decode(&b);
    let f = v.at("fields");
    assert_eq!(f.str_at("root_id"), "8000020000000001");
    assert_eq!(f.dec_at("root_path_cost"), 0x01020304);
    assert_eq!(f.str_at("cist_regional_root_id"), "9000020000000002");
    assert!(!f.has("bridge_id"));
    assert_eq!(f.dec_at("port_id"), 0x8007);
    assert_eq!(f.dec_at("version3_length"), 96);
    assert_eq!(f.dec_at("mst_configuration_format"), 0);
    assert_eq!(
        f.str_at("mst_configuration_name_sha256"),
        sha256::hex(&b[39..71])
    );
    assert!(!f.has("mst_configuration_name"));
    assert_eq!(f.dec_at("mst_revision"), 0x123);
    assert_eq!(f.str_at("mst_digest"), "000102030405060708090a0b0c0d0e0f");
    assert_eq!(f.dec_at("cist_internal_root_path_cost"), 0x12345678);
    assert_eq!(f.str_at("cist_bridge_id"), "a000020000000003");
    assert_eq!(f.dec_at("remaining_hops"), 21);
    assert_eq!(f.dec_at("mst_instance_count"), 2);
    check_range(&v, "cist_regional_root_id", 17, 25);
    check_range(&v, "mst_configuration_name_sha256", 39, 71);
    check_range(&v, "mst_digest", 73, 89);
    check_range(&v, "cist_bridge_id", 93, 101);
    check_range(&v, "mst_instances", 102, 134);

    let r = depth(&b, &Limits::default()).unwrap();
    let count = r
        .fields
        .iter()
        .find(|f| f.name == "mst_instance_count")
        .unwrap();
    assert_eq!(count.basis, "derived_from_version3_length");
    assert_eq!(count.range, 36..38);
    let rows = f.array_at("mst_instances");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].u64_at("port_role"), 3);
    assert!(rows[0].bool_at("master"));
    assert!(rows[0].bool_at("proposal"));
    assert!(!rows[0].bool_at("agreement"));
    assert_eq!(rows[1].u64_at("port_role"), 1);
    assert!(!rows[1].bool_at("master"));
    assert!(rows[1].bool_at("agreement"));
    for (i, item) in rows.iter().enumerate() {
        let at = 102 + i as u64 * 16;
        assert_eq!((item.dec_at("start"), item.dec_at("end")), (at, at + 16));
        assert!(!item.bool_at("device_effect_established"));
        assert_eq!(item.u64_at("mstid"), 0x321 + i as u64);
        assert_eq!(item.u64_at("internal_root_path_cost"), 0x11223344);
        assert_eq!(item.u64_at("bridge_priority"), 0xc0);
        assert_eq!(item.u64_at("port_priority"), 0xd0);
        assert_eq!(item.u64_at("remaining_hops"), 18);
        check_range(item, "flags", at, at + 1);
        check_range(item, "mstid", at + 1, at + 3);
        check_range(item, "regional_root_id", at + 1, at + 9);
        check_range(item, "internal_root_path_cost", at + 9, at + 13);
        check_range(item, "bridge_priority", at + 13, at + 14);
        check_range(item, "port_priority", at + 14, at + 15);
        check_range(item, "remaining_hops", at + 15, at + 16);
        let name = format!("msti[{i}]");
        let field = r.fields.iter().find(|f| f.name == name).unwrap();
        assert_eq!(field.range, at as usize..at as usize + 16);
        assert_eq!(&json::document(field.value.encode()), item);
    }
}

#[test]
fn both_readers_reject_short_and_malformed_advertisements() {
    let limits = Limits::default();
    for b in [
        hex("0000 00 80"),
        configuration(),
        rapid(),
        multiple(0),
        multiple(2),
    ] {
        for end in 0..b.len() {
            let prefix = &b[..end];
            assert_eq!(Stp.decode(prefix).unwrap_err().code, ErrorCode::Truncated);
            assert_eq!(
                depth(prefix, &limits).unwrap_err().code,
                ErrorCode::Truncated
            );
        }
    }
    for (offset, value, field) in [
        (1, 1, "stp_protocol"),
        (35, 1, "rstp_length"),
        (37, 63, "mstp_length"),
        (37, 65, "mstp_length"),
        (38, 1, "mst_configuration_format"),
    ] {
        let mut b = multiple(1);
        b[offset] = value;
        for e in [Stp.decode(&b).unwrap_err(), depth(&b, &limits).unwrap_err()] {
            assert_eq!(e.code, ErrorCode::ProtocolFraming);
            assert_eq!(e.field, field);
        }
    }
    let mut b = rapid();
    b[35] = 1;
    assert_eq!(Stp.decode(&b).unwrap_err().field, "rstp_length");
    b[2] = 4;
    assert!(Stp.decode(&b).is_err());
    let r = depth(&b, &limits).unwrap();
    assert_eq!(r.notes[0].code, "bpdu_version_type");
    assert_eq!(r.fields.len(), 3);
}

#[test]
fn instance_count_is_bounded_by_wire_layout_and_depth_budget() {
    let zero = decode(&multiple(0));
    assert_eq!(zero.dec_at("fields.mst_instance_count"), 0);
    assert!(!zero.has("fields.mst_instances"));
    let full = multiple(64);
    assert_eq!(decode(&full).array_at("fields.mst_instances").len(), 64);
    let limits = Limits {
        elements: 63,
        ..Limits::default()
    };
    let e = depth(&full, &limits).unwrap_err();
    assert_eq!(e.code, ErrorCode::LimitExceeded);
    assert_eq!(e.field, "mstp_instances");
    let extra = multiple(65);
    for e in [
        Stp.decode(&extra).unwrap_err(),
        depth(&extra, &Limits::default()).unwrap_err(),
    ] {
        assert_eq!(e.code, ErrorCode::ProtocolFraming);
        assert_eq!(e.field, "mstp_instances");
    }
}

#[test]
fn reserved_bits_and_age_are_reported_without_inventing_priorities() {
    let mut b = multiple(2);
    b[4] |= 0x80;
    b[27] = 21;
    b[115] |= 3;
    b[132] |= 5;
    let d = Stp.decode(&b).unwrap();
    assert_eq!(d.support, "metadata-only");
    assert_eq!(
        d.issues,
        [
            "message_age_exceeds_max_age",
            "bpdu_reserved_flags",
            "msti_reserved_priority_bits"
        ]
    );
    let v = json::document(d.json().encode());
    assert_eq!(v.u64_at("fields.mst_instances[0].bridge_priority"), 0xc0);
    assert_eq!(v.u64_at("fields.mst_instances[1].port_priority"), 0xd0);
    let r = depth(&b, &Limits::default()).unwrap();
    let ranges: Vec<_> = r
        .notes
        .iter()
        .filter(|n| n.code == "msti_reserved_priority_bits")
        .map(|n| n.range.clone())
        .collect();
    assert_eq!(ranges, [115..117, 131..133]);
}

#[test]
fn vlan_llc_bounds_exclude_surplus_and_never_borrow_padding() {
    let b = multiple(2);
    let mut llc = hex("424203");
    llc.extend(&b);
    llc.extend([0xee; 16]);
    let mut frame = Ethernet::new(llc.len() as u16).vlan(2).vlan(3).frame(&llc);
    frame.extend([0x55; 12]);
    let bytes = capture(std::slice::from_ref(&frame));
    let rows = json::lines(analyze(&bytes, "it-light", EventFormat::Ndjson));
    let candidates = json::where_str(&rows, "event.data.protocol", "stp");
    assert_eq!(candidates.len(), 1);
    let event = candidates[0].at("event");
    assert_eq!(event.str_at("kind"), "network.observed");
    assert_eq!(event.str_at("status"), "candidate");
    assert_eq!(event.dec_at("evidence.spans[0].packet_start"), 25);
    assert_eq!(event.dec_at("evidence.byte_length"), b.len() as u64);
    assert_eq!(
        event.str_at("evidence.reconstructed_sha256"),
        sha256::hex(&b)
    );
    assert_eq!(event.at("data"), &decode(&b));
    let r = depth(&llc[3..], &Limits::default()).unwrap();
    assert!(r
        .notes
        .iter()
        .any(|n| n.code == "trailing_bpdu_bytes" && n.range == (134..150)));
    frame[20..22].copy_from_slice(&136u16.to_be_bytes());
    assert_eq!(
        layer::decode(1, &frame).unwrap_err().code,
        ErrorCode::Truncated
    );
    frame[22] = 0x43;
    assert!(layer::decode(1, &frame).unwrap().is_none());
}
