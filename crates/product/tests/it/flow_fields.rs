//! Independent datagrams. The first examples use RFC 7011 Appendix A
//! field orders and integer values, with synthetic exporter headers.
use pcap_evidence_core::ErrorCode;
use pcap_evidence_product::{
    output::EventFormat,
    protocols::Protocol::{self, Ipfix, Netflow9},
};
use pcap_evidence_protocols::{it::flow_probe, ProbeInput, ProbeResult, ProbeTransport};
use pcap_evidence_testkit::{
    hex::{decode as hex, encode},
    json::{self, Value},
    packet::{Ethernet, Ipv4, Udp, ETHERTYPE_IPV4},
    sha256,
    tiny_capture::capture,
};

fn ipfix(sets: &[u8]) -> Vec<u8> {
    let mut b = hex("000a 0000 65000001 00000021 01020304");
    b[2..4].copy_from_slice(&u16::try_from(16 + sets.len()).unwrap().to_be_bytes());
    b.extend(sets);
    b
}
fn v9(count: u16, sets: &[u8]) -> Vec<u8> {
    let mut b = hex("0009 0000 00000064 65000001 00000021 01020304");
    b[2..4].copy_from_slice(&count.to_be_bytes());
    b.extend(sets);
    b
}
fn set(id: u16, body: &[u8]) -> Vec<u8> {
    let mut b = id.to_be_bytes().to_vec();
    b.extend(u16::try_from(body.len() + 4).unwrap().to_be_bytes());
    b.extend(body);
    b
}

fn appendix_a() -> Vec<u8> {
    // RFC 7011 A.2.1 and A.3. Template 256, then three 20-octet records.
    ipfix(&hex("0002 001c 0100 0005
         0008 0004 000c 0004 000f 0004 0002 0004 0001 0004
         0100 0040
         c000020c c00002fe c0000201 00001391 00518c81
         c000021b c0000217 c0000202 000002ec 0005ef46
         c0000238 c0000241 c0000203 00000005 00001986"))
}
fn options() -> Vec<u8> {
    // Appendix A.4.3 and A.4.4 with a documentation PEN and opaque scope.
    ipfix(&hex("0003 001c 0104 0003 0001
         807b 0004 00007ed9 0029 0002 002a 0002 0000
         0104 0014 00000001 0159 27d9 00000002 02b2 4fb2"))
}

#[track_caller]
fn decoded(p: Protocol, b: &[u8]) -> Value {
    let d = p.decode(b).unwrap();
    assert_eq!(d.consumed, b.len());
    let v = json::document(d.json().encode_bounded(2 * 1024 * 1024).unwrap());
    assert_eq!(v.str_at("decoder_version"), "product-framing/3");
    assert!(!v.bool_at("endpoint_behavior_established"));
    assert!(!v.bool_at("payload_semantics_complete"));
    for range in v.array_at("field_ranges") {
        assert!(range.dec_at("start") < range.dec_at("end"));
        assert!(range.dec_at("end") <= b.len() as u64);
    }
    v
}

#[test]
fn appendix_a_records_retain_wire_order_and_template_witnesses() {
    let b = appendix_a();
    let d = decoded(Ipfix, &b);
    assert_eq!(d.str_at("support"), "implemented-partial");
    let f = d.at("fields");
    assert_eq!(f.dec_at("version"), 10);
    assert_eq!(f.dec_at("message_length"), 108);
    assert_eq!(f.dec_at("sequence"), 33);
    assert_eq!(f.dec_at("observation_domain_id"), 0x01020304);
    assert_eq!(f.dec_at("decoded_record_count"), 3);
    let t = f.at("flow_sets[0].templates[0]");
    let s = f.at("flow_sets[1]");
    assert_eq!(t.u64_at("id"), 256);
    assert_eq!(s.u64_at("id"), 256);
    assert_eq!(t.dec_at("minimum_record_bytes"), 20);
    assert_eq!(
        (s.dec_at("template_start"), s.dec_at("template_end")),
        (20, 44)
    );
    assert_eq!(s.dec_at("start"), 44);
    assert_eq!(s.dec_at("end"), 108);
    let expected = [
        ["192.0.2.12", "192.0.2.254", "192.0.2.1", "5009", "5344385"],
        ["192.0.2.27", "192.0.2.23", "192.0.2.2", "748", "388934"],
        ["192.0.2.56", "192.0.2.65", "192.0.2.3", "5", "6534"],
    ];
    for (i, r) in s.array_at("records").iter().enumerate() {
        assert_eq!(r.dec_at("start"), 48 + 20 * i as u64);
        assert_eq!(r.dec_at("end"), 68 + 20 * i as u64);
        assert_eq!(r.array_at("fields").len(), 5);
        for (j, field) in r.array_at("fields").iter().enumerate() {
            let spec = 24 + j * 4;
            assert_eq!(field.dec_at("specifier_start"), spec as u64);
            assert_eq!(field.u64_at("id"), u64::from(b[spec + 1]));
            let at = 48 + 20 * i + 4 * j;
            assert_eq!(field.dec_at("value_start"), at as u64);
            assert_eq!(field.dec_at("end"), (at + 4) as u64);
            assert_eq!(field.str_at("value"), expected[i][j]);
        }
    }
}

#[test]
fn enterprise_scope_stays_opaque_and_reduced_width_counters_follow_it() {
    let d = decoded(Ipfix, &options());
    let f = d.at("fields");
    assert_eq!(f.dec_at("options_template_count"), 1);
    assert_eq!(f.dec_at("template_count"), 0);
    assert_eq!(f.dec_at("flow_sets[0].padding_bytes"), 2);
    let t = f.at("flow_sets[0].templates[0]");
    assert_eq!(t.dec_at("scope_count"), 1);
    assert_eq!(t.u64_at("fields[0].id"), 123);
    assert_eq!(t.u64_at("fields[0].enterprise"), 32473);
    assert_eq!(
        (t.dec_at("fields[0].start"), t.dec_at("fields[0].end")),
        (26, 34)
    );
    let records = f.array_at("flow_sets[1].records");
    assert_eq!(records.len(), 2);
    for (r, (messages, flows)) in records.iter().zip([(345, 10201), (690, 20402)]) {
        assert_eq!(r.str_at("fields[0].role"), "scope");
        assert!(r.bool_at("fields[0].value_withheld"));
        assert_eq!(r.str_at("fields[1].role"), "option");
        assert_eq!(r.dec_at("fields[1].value"), messages);
        assert_eq!(r.dec_at("fields[2].value"), flows);
    }
}

#[test]
fn v9_uses_scope_bytes_and_a_separate_scope_namespace() {
    let sets = hex("0001 0014 0101 0004 0004 0001 0004 0022 0004 0000
         0101 000c 00000001 00000064
         0000 001c 0100 0005 0004 0001 0007 0002 000b 0002 0016 0004 0015 0004
         0100 0014 11 04d2 01bb 0000000a 00000032 000000");
    let d = decoded(Netflow9, &v9(4, &sets));
    let f = d.at("fields");
    assert!(d.array_at("issues").is_empty());
    assert_eq!(f.dec_at("declared_record_count"), 4);
    assert_eq!(f.dec_at("system_uptime"), 100);
    assert_eq!(f.dec_at("source_id"), 0x01020304);
    assert_eq!(f.dec_at("flowset_count"), 4);
    assert_eq!(f.dec_at("decoded_record_count"), 2);
    let options = f.at("flow_sets[1].records[0]");
    assert_eq!(options.str_at("fields[0].name"), "system");
    assert!(!options.has("fields[0].value"));
    assert_eq!(options.str_at("fields[1].name"), "sampling_interval");
    assert_eq!(options.dec_at("fields[1].value"), 100);
    let fields = f.array_at("flow_sets[3].records[0].fields");
    for (item, n) in fields.iter().zip([17, 1234, 443, 10, 50]) {
        assert_eq!(item.dec_at("value"), n)
    }
    assert_eq!(f.dec_at("flow_sets[3].padding_bytes"), 3);
    assert!(Netflow9
        .decode(&v9(3, &sets))
        .unwrap()
        .issues
        .contains(&"netflow_record_count_mismatch"));
}

#[test]
fn ipfix_variable_fields_do_not_consume_successor_bytes() {
    let template = hex("0002 0010 0123 0002 01ec ffff 000b 0002");
    let mut records = hex("00 01bb 03 414243 0035 ff 00ff");
    records.extend([b'X'; 255]);
    records.extend(hex("0050"));
    let data = ipfix(&[template.clone(), set(291, &records)].concat());
    let f = decoded(Ipfix, &data);
    let rows = f.array_at("fields.flow_sets[1].records");
    assert_eq!(rows.len(), 3);
    for (r, (length, width, port)) in rows.iter().zip([(0, 1, 443), (3, 1, 53), (255, 3, 80)]) {
        let value = r.at("fields[0]");
        assert_eq!(value.dec_at("value_start") - value.dec_at("start"), width);
        assert_eq!(value.dec_at("end") - value.dec_at("value_start"), length);
        assert!(value.bool_at("value_withheld"));
        assert_eq!(r.dec_at("fields[1].value"), port);
    }
    for short in [hex("030102"), hex("ff0010"), hex("01 41 01")] {
        let b = ipfix(&[template.clone(), set(291, &short), set(293, &[1, 2, 3, 4])].concat());
        assert_eq!(Ipfix.decode(&b).unwrap_err().field, "flow_data_field");
    }
}

#[test]
fn missing_late_repeated_and_cross_kind_layouts_never_resolve() {
    let template = hex("0002 000c 0100 0001 0008 0004");
    let data = hex("0100 0008 c0000201");
    let options = hex("0003 0012 0100 0002 0001 0095 0002 0029 0002");
    let before = decoded(Ipfix, &ipfix(&template));
    assert_eq!(before.str_at("support"), "metadata-only");
    for (sets, index, reason) in [
        (data.clone(), 0, "missing_template"),
        ([&data[..], &template].concat(), 0, "later_template"),
        (
            [&template[..], &data, &template].concat(),
            1,
            "duplicate_template",
        ),
        (
            [&template[..], &options, &data].concat(),
            2,
            "duplicate_template",
        ),
    ] {
        let d = decoded(Ipfix, &ipfix(&sets));
        assert_eq!(d.dec_at("fields.opaque_set_count"), 1);
        let s = &d.array_at("fields.flow_sets")[index];
        assert_eq!(s.str_at("status"), reason);
        assert!(!s.has("records"));
        assert_eq!(d.dec_at("fields.decoded_record_count"), 0);
    }
    let unresolved = Netflow9.decode(&v9(500, &data)).unwrap();
    assert!(unresolved
        .issues
        .contains(&"data_records_require_exporter_scoped_template_history"));
    assert!(!unresolved.issues.contains(&"netflow_record_count_mismatch"));
}

#[test]
fn udp_withdrawals_are_reported_but_never_applied() {
    let b = ipfix(&hex("0002 000c 0100 0001 0008 0004
         0002 000c 0100 0000 0002 0000
         0003 000c 0101 0000 0003 0000
         0100 0008 c0000201"));
    let d = decoded(Ipfix, &b);
    assert_eq!(d.str_at("issues[0]"), "ipfix_udp_withdrawal_ignored");
    assert_eq!(d.dec_at("fields.withdrawal_count"), 4);
    assert_eq!(d.dec_at("fields.decoded_record_count"), 1);
    for i in [1, 2] {
        let t = d.array_at("fields.flow_sets")[i].array_at("templates");
        assert_eq!(t[0].str_at("control"), "withdraw");
        assert_eq!(t[1].str_at("control"), "withdraw_all");
        assert!(!t[0].bool_at("applied") && !t[1].bool_at("applied"));
    }
}

#[test]
fn the_probe_only_needs_udp_export_header_and_first_set() {
    for (ip, b, n) in [
        (true, appendix_a(), 20),
        (false, v9(1, &hex("0000 000c 0100 0001 0008 0004")), 24),
    ] {
        let check = |prefix: &[u8], transport| {
            flow_probe(
                &ProbeInput {
                    source_port: 1,
                    destination_port: 2,
                    prefix,
                    transport,
                },
                ip,
            )
        };
        assert_eq!(check(&b, ProbeTransport::Tcp), ProbeResult::NoMatch);
        for i in 0..n {
            assert!(matches!(
                check(&b[..i], ProbeTransport::Udp),
                ProbeResult::NeedMore { .. }
            ));
        }
        assert!(
            matches!(check(&b[..n],ProbeTransport::Udp),ProbeResult::Match{examined_bytes,..} if examined_bytes==n)
        );
        let mut reserved = b.clone();
        reserved[n - 4..n - 2].copy_from_slice(&10u16.to_be_bytes());
        assert_eq!(check(&reserved, ProbeTransport::Udp), ProbeResult::NoMatch);
    }
    let empty = decoded(Ipfix, &ipfix(&[]));
    assert!(empty.array_at("fields.flow_sets").is_empty());
}

#[test]
fn controls_reject_invalid_headers_specifiers_and_inconsistent_lengths() {
    let message = appendix_a();
    for end in 0..message.len() {
        assert!(Ipfix.decode(&message[..end]).is_err(), "{end}")
    }
    let mut longer = message.clone();
    longer.push(0);
    assert_eq!(Ipfix.decode(&longer).unwrap_err().field, "ipfix_length");
    assert!(Netflow9.decode(&message).is_err());
    for (wire, field) in [
        ("0000 0008 0100 0000", "netflow_flowset"),
        ("0002 0004", "netflow_flowset"),
        ("0002 0008 0003 0000", "ipfix_withdrawal"),
        ("0002 000c 0001 0001 0008 0004", "netflow_template"),
        ("0002 000c 0100 0001 0008 0000", "flow_field_length"),
        ("0002 000c 0100 0001 8008 0004", "ipfix_enterprise"),
        ("0002 000c 0100 0002 0008 0004", "flow_specifier"),
        ("0003 000e 0100 0001 0000 0008 0004", "netflow_options"),
        ("0003 000e 0100 0001 0002 0008 0004", "netflow_options"),
        (
            "0002 000c 0100 0001 0008 0004 0100 0007 000000",
            "flow_data_record",
        ),
        (
            "0002 000c 0100 0001 0008 0004 0100 0009 00000000 01",
            "netflow_padding",
        ),
    ] {
        let e = Ipfix.decode(&ipfix(&hex(wire))).unwrap_err();
        assert_eq!(e.code, ErrorCode::ProtocolFraming, "{wire}");
        assert_eq!(e.field, field, "{wire}");
    }
    let b = v9(1, &hex("0001 0014 0101 0003 0004 0001 0004 0022 0004 0000"));
    assert_eq!(Netflow9.decode(&b).unwrap_err().field, "netflow_options");
}

#[test]
fn netflow_ambiguous_padding_stays_opaque_but_ipfix_has_a_minimum_width_rule() {
    let sets = hex("0000 000c 0100 0001 0004 0001 0100 0008 06000000");
    let d = decoded(Netflow9, &v9(2, &sets));
    assert_eq!(d.str_at("fields.flow_sets[1].status"), "ambiguous_padding");
    assert!(!d.has("fields.flow_sets[1].records"));
    let d = decoded(
        Ipfix,
        &ipfix(&hex("0002 000c 0100 0001 0004 0001 0100 0008 06000000")),
    );
    assert_eq!(d.dec_at("fields.decoded_record_count"), 4);
    assert_eq!(d.dec_at("fields.flow_sets[1].padding_bytes"), 0);
}

#[test]
fn unsupported_widths_do_not_authorize_decoding_even_at_a_recognized_id() {
    let fields = hex("0002 0018 0100 0004 0008 0003 0098 0004 0001 0003 0007 0001
                    0100 000f 010203 01020304 010203 50");
    let d = decoded(Ipfix, &ipfix(&fields));
    let f = d.array_at("fields.flow_sets[1].records[0].fields");
    assert_eq!(d.str_at("issues[0]"), "flow_field_width_unsupported");
    assert!(f[0].bool_at("value_withheld") && f[1].bool_at("value_withheld"));
    assert_eq!(f[2].dec_at("value"), 66051);
    assert_eq!(f[3].dec_at("value"), 80);
}

#[test]
fn assignment_of_timestamp_and_address_widths_is_version_specific() {
    let fields = hex(
        "0002 001c 0100 0005 001b 0010 001c 0010 0098 0008 0002 0008 000c 0004
                    0100 0038 20010db8000000000000000000000001 3fff0fff000000000000000000000002
                    0000000100000001 ffffffffffffffff 0a000001",
    );
    let d = decoded(Ipfix, &ipfix(&fields));
    let f = d.array_at("fields.flow_sets[1].records[0].fields");
    assert_eq!(f[0].str_at("value"), "2001:db8::1");
    assert_eq!(f[1].str_at("value"), "3fff:fff::2");
    assert_eq!(f[2].str_at("name"), "flow_start_unix_milliseconds");
    assert_eq!(f[2].dec_at("value"), 4294967297);
    assert_eq!(f[3].dec_at("value"), u64::MAX);
    assert!(!f[4].has("value"));
    let mut changed = fields.clone();
    changed[50] = 0x10;
    changed[51] = 0;
    let d = decoded(Ipfix, &ipfix(&changed));
    assert!(d.bool_at("fields.flow_sets[1].records[0].fields[1].value_withheld"));
    changed[1] = 0;
    let v = decoded(Netflow9, &v9(2, &changed));
    assert!(v.bool_at("fields.flow_sets[1].records[0].fields[2].value_withheld"));
}

#[test]
fn bounded_set_template_field_and_record_work_applies_to_the_whole_datagram() {
    let first = hex("0002 000c 0100 0001 0004 0001");
    let four = hex("0002 0018 0100 0004 0004 0001 0004 0001 0004 0001 0004 0001");
    let full = [four, set(256, &[17; 2048])].concat();
    assert!(Ipfix.decode(&ipfix(&full)).is_ok());
    let fields = hex("0004 0001").repeat(512);
    let large = [hex("0100 0200"), fields].concat();
    let mut too_many = [large.as_slice(), &large].concat();
    too_many.extend(hex("0101 0001 0004 0001"));
    for (sets, field) in [
        (first.repeat(257), "netflow_flowsets"),
        (set(2, &hex("0100 0000").repeat(513)), "flow_templates"),
        (set(2, &too_many), "flow_specifiers"),
        ([first, set(256, &[17; 513])].concat(), "flow_data_records"),
        (
            [set(2, &large), set(256, &[17; 2560])].concat(),
            "flow_data_values",
        ),
    ] {
        let e = Ipfix.decode(&ipfix(&sets)).unwrap_err();
        assert_eq!(e.code, ErrorCode::ProtocolFraming);
        assert_eq!(e.field, field);
    }
}

fn packet(payload: &[u8]) -> Vec<u8> {
    let src = [192, 0, 2, 45];
    let dst = [192, 0, 2, 46];
    let datagram = Udp::new(48888, 48889).datagram_ipv4(src, dst, payload);
    Ethernet::new(ETHERTYPE_IPV4).frame(&Ipv4::new(src, dst, 17).packet(&datagram))
}

fn hidden(bytes: &[u8]) {
    for marker in [
        "opaque-marker".to_owned(),
        encode(b"opaque-marker"),
        sha256::hex(b"opaque-marker"),
    ] {
        assert!(!bytes.windows(marker.len()).any(|s| s == marker.as_bytes()));
    }
}

#[test]
fn every_product_profile_keeps_ranges_opaque_fields_and_datagram_isolation() {
    let record = [&b"opaque-marker"[..], &hex("c0000201")].concat();
    let template = hex("0002 0014 0100 0002 8008 000d 00007ed9 0008 0004");
    let a = ipfix(&[template, set(256, &record)].concat());
    let b = ipfix(&set(256, &record));
    let mut c = b.clone();
    c[15] ^= 1;
    let n = v9(2, &hex("0000 000c 0100 0001 0008 0004 0100 0008 c0000202"));
    let capture = capture(&[packet(&a), packet(&b), packet(&c), packet(&n)]);
    for profile in ["it-light", "it-full", "ics-core", "ics-full"] {
        let output = super::bounded_events::analyze(&capture, profile, EventFormat::Ndjson);
        hidden(&output);
        let rows = json::lines(&output);
        let ip = json::where_str(&rows, "event.data.protocol", "ipfix");
        let netflow = json::where_str(&rows, "event.data.protocol", "netflow9");
        assert_eq!(ip.len(), 3, "{profile}");
        assert_eq!(netflow.len(), 1);
        assert_eq!(netflow[0].at("event.data"), &decoded(Netflow9, &n));
        let e = ip[0].at("event");
        assert_eq!(e.str_at("evidence.reconstructed_sha256"), sha256::hex(&a));
        let span = e.at("evidence.spans[0]");
        let start = (span.dec_at("record_offset") + 16 + span.dec_at("packet_start")) as usize;
        let fields = e.array_at("data.fields.flow_sets[1].records[0].fields");
        assert!(fields[0].bool_at("value_withheld"));
        assert_eq!(fields[1].str_at("value"), "192.0.2.1");
        let range = start + fields[1].dec_at("value_start") as usize
            ..start + fields[1].dec_at("end") as usize;
        assert_eq!(&capture[range], &[192, 0, 2, 1]);
        for row in &ip[1..] {
            assert_eq!(
                row.str_at("event.data.fields.flow_sets[0].status"),
                "missing_template"
            );
            assert!(!row.has("event.data.fields.flow_sets[0].records"));
        }
        #[cfg(feature = "binary")]
        {
            let output = super::bounded_events::analyze(&capture, profile, EventFormat::Tlv);
            hidden(&output);
            assert!(output.windows(9).any(|b| b == b"flow_sets"));
        }
    }
}
