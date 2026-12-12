//! Synthetic IEEE 1588 timing messages shared by the Ethernet and UDP paths.
use super::bounded_events::analyze;
use pcap_evidence_core::ErrorCode;
use pcap_evidence_product::{
    output::EventFormat, protocols::Protocol::Ptp, registry::FramingPlugin,
};
use pcap_evidence_protocols::{ProbeInput, ProbeResult, ProbeTransport};
use pcap_evidence_stream::plugin::ProtocolDetector;
use pcap_evidence_testkit::{
    hex::decode as hex,
    json::{self, Value},
    packet::{Ethernet, Ipv4, Udp, ETHERTYPE_IPV4},
    sha256,
    tiny_capture::capture,
};

fn sync() -> Vec<u8> {
    hex("0002 002c 0700 0000 0000000000018000 00000000
         020000fffe000001 0003 1234 00fe 000100000002 075bcd15")
}

fn announce() -> Vec<u8> {
    hex("0b02 0040 0700 003c 0000000000000000 00000000
         020000fffe000001 0003 1235 0501 000000000000 00000000
         0025 00 80 06 20 1234 81 020000fffe000002 0002 20")
}

fn append(mut b: Vec<u8>, data: &[u8]) -> Vec<u8> {
    b.extend(data);
    let n = u16::try_from(b.len()).unwrap();
    b[2..4].copy_from_slice(&n.to_be_bytes());
    b
}

fn decoded(b: &[u8]) -> Value {
    let d = Ptp.decode_datagram(b).unwrap();
    assert_eq!(d.consumed, b.len());
    assert!(d.fields.iter().all(|f| f.start < f.end && f.end <= b.len()));
    let v = json::document(d.into_json().encode_bounded(64 * 1024).unwrap());
    assert_eq!(v.str_at("decoder_version"), "product-framing/3");
    assert_eq!(v.str_at("support"), "implemented-partial");
    assert!(!v.bool_at("endpoint_behavior_established"));
    assert!(!v.bool_at("payload_semantics_complete"));
    v
}

fn probe(
    prefix: &[u8],
    transport: ProbeTransport,
    source_port: u16,
    destination_port: u16,
) -> ProbeResult {
    FramingPlugin(Ptp).detect(&ProbeInput {
        prefix,
        source_port,
        destination_port,
        transport,
    })
}

#[test]
fn header_and_timestamp_keep_exact_units_and_signed_values() {
    let mut b = sync();
    let d = decoded(&b);
    let f = d.at("fields");
    assert_eq!(f.str_at("source_clock_identity_hex"), "020000fffe000001");
    assert_eq!(f.str_at("log_message_interval"), "-2");
    for (name, value, start, end) in [
        ("version", 2, 1, 2),
        ("domain_number", 7, 4, 5),
        ("correction_scaled_ns", 98304, 8, 16),
        ("source_port_number", 3, 28, 30),
        ("sequence_id", 0x1234, 30, 32),
        ("timestamp_seconds", 0x1_0000_0002, 34, 40),
        ("timestamp_nanoseconds", 123_456_789, 40, 44),
    ] {
        assert_eq!(f.dec_at(name), value);
        let range = json::where_str(d.array_at("field_ranges"), "name", name)[0];
        assert_eq!((range.dec_at("start"), range.dec_at("end")), (start, end));
    }
    b[1] = 0x12;
    b[6] = 2;
    b[8..16].copy_from_slice(&i64::MIN.to_be_bytes());
    b[34..40].fill(0xff);
    b[40..44].copy_from_slice(&999_999_999u32.to_be_bytes());
    let v = decoded(&b);
    let f = v.at("fields");
    assert_eq!(f.dec_at("minor_version"), 1);
    assert_eq!(f.dec_at("two_step"), 1);
    assert_eq!(f.str_at("correction_scaled_ns"), "-9223372036854775808");
    assert_eq!(f.dec_at("timestamp_seconds"), (1 << 48) - 1);
    assert_eq!(f.dec_at("timestamp_nanoseconds"), 999_999_999);
    b[8..16].copy_from_slice(&i64::MAX.to_be_bytes());
    let special = decoded(&b);
    assert_eq!(
        special.str_at("fields.correction_status"),
        "unrepresentable"
    );
    assert!(!special.has("fields.correction_scaled_ns"));
    b[40..44].copy_from_slice(&1_000_000_000u32.to_be_bytes());
    assert_eq!(Ptp.decode(&b).unwrap_err().field, "ptp_timestamp");
}

#[test]
fn the_fixed_body_and_timestamp_role_follow_message_type() {
    use ProbeTransport::{Tcp, Udp};
    for (kind, name, role, port, size) in [
        (0, "sync", "origin", 319, 44),
        (1, "delay_req", "origin", 319, 44),
        (2, "pdelay_req", "origin", 319, 54),
        (3, "pdelay_resp", "request_receipt", 319, 54),
        (8, "follow_up", "precise_origin", 320, 44),
        (9, "delay_resp", "receive", 320, 54),
        (10, "pdelay_resp_follow_up", "response_origin", 320, 54),
        (11, "announce", "origin", 320, 64),
    ] {
        let mut b = match size {
            64 => announce(),
            54 if kind == 2 => append(sync(), &[0; 10]),
            54 => append(sync(), &hex("020000fffe000002 001a")),
            _ => sync(),
        };
        b[0] = kind;
        let d = decoded(&b);
        let f = d.at("fields");
        assert_eq!(f.str_at("message_name"), name);
        assert_eq!(f.str_at("timestamp_kind"), role);
        assert_eq!(f.dec_at("message_length"), size as u64);
        if matches!(kind, 3 | 9 | 10) {
            assert_eq!(
                f.str_at("requesting_clock_identity_hex"),
                "020000fffe000002"
            );
            assert_eq!(f.dec_at("requesting_port_number"), 26);
        } else {
            assert!(!f.has("requesting_port_number"));
        }
        for (source, destination) in [(port, port), (50000, port)] {
            assert_eq!(
                probe(&b, Udp, source, destination),
                ProbeResult::structural("ptp", size)
            );
            assert_eq!(probe(&b, Tcp, source, destination), ProbeResult::NoMatch);
        }
        assert_eq!(f.has("two_step"), matches!(kind, 0 | 3));
        assert_eq!(probe(&b, Udp, port, 50000), ProbeResult::NoMatch);
        let wrong_port = if port == 319 { 320 } else { 319 };
        assert_eq!(probe(&b, Udp, port, wrong_port), ProbeResult::NoMatch);
        assert_eq!(probe(&b, Udp, 50000, wrong_port), ProbeResult::NoMatch);
        assert_eq!(probe(&b, Udp, 50000, 50001), ProbeResult::NoMatch);
        for cut in 0..size {
            assert_eq!(
                Ptp.decode(&b[..cut]).unwrap_err().code,
                ErrorCode::Truncated
            );
            assert!(matches!(probe(&b[..cut], Udp, port, port),
                ProbeResult::NeedMore {minimum_total} if minimum_total > cut));
        }
        b[3] -= 2;
        assert_eq!(Ptp.decode(&b).unwrap_err().field, "ptp_length");
    }
}

#[test]
fn announce_preserves_the_advertised_grandmaster_separately_from_the_sender() {
    let mut b = announce();
    let d = decoded(&b);
    let f = d.at("fields");
    assert_eq!(f.str_at("source_clock_identity_hex"), "020000fffe000001");
    assert_eq!(f.str_at("grandmaster_identity_hex"), "020000fffe000002");
    for (name, value) in [
        ("current_utc_offset", 37),
        ("grandmaster_priority1", 128),
        ("grandmaster_clock_class", 6),
        ("grandmaster_clock_accuracy", 32),
        ("grandmaster_offset_scaled_log_variance", 0x1234),
        ("grandmaster_priority2", 129),
        ("steps_removed", 2),
        ("time_source", 32),
    ] {
        assert_eq!(f.dec_at(name), value);
    }
    b[44..46].copy_from_slice(&(-37i16).to_be_bytes());
    assert_eq!(decoded(&b).str_at("fields.current_utc_offset"), "-37");
}

#[test]
fn suffix_tlvs_cannot_borrow_padding_or_cross_the_item_bound() {
    let b = append(announce(), &hex("4001 0004 61626364 4002 0000"));
    let v = decoded(&b);
    let tlvs = v.array_at("fields.ptp_tlvs");
    assert_eq!(tlvs.len(), 2);
    assert_eq!(tlvs[0].u64_at("type"), 0x4001);
    assert_eq!(tlvs[0].u64_at("length"), 4);
    assert_eq!(tlvs[0].dec_at("start"), 64);
    assert_eq!(tlvs[0].dec_at("value_start"), 68);
    assert_eq!(tlvs[0].dec_at("end"), 72);
    assert_eq!(tlvs[0].str_at("value_sha256"), sha256::hex(b"abcd"));
    assert_eq!(tlvs[1].dec_at("start"), 72);
    assert_eq!(tlvs[1].dec_at("end"), 76);
    assert_eq!(
        probe(&b[..65], ProbeTransport::Udp, 320, 320),
        ProbeResult::structural("ptp", 64)
    );
    for cut in 64..b.len() {
        assert!(Ptp.decode(&b[..cut]).is_err());
    }
    for bad in ["4001", "40010002", "40010001 ab00", "40010000 ff00"] {
        let mut b = append(sync(), &hex(bad));
        b.extend([0; 10]);
        assert_eq!(Ptp.decode(&b).unwrap_err().code, ErrorCode::ProtocolFraming);
    }
    let b = append(sync(), &hex("40010000").repeat(64));
    assert_eq!(decoded(&b).array_at("fields.ptp_tlvs").len(), 64);
    let over = append(b, &hex("40010000"));
    assert_eq!(Ptp.decode(&over).unwrap_err().field, "ptp_tlvs");
}

#[test]
fn unsupported_versions_profiles_and_non_timing_messages_do_not_match() {
    for (index, value) in [
        (0, 4),
        (0, 12),
        (0, 13),
        (0, 16),
        (1, 1),
        (1, 0x22),
        (3, 45),
        (5, 1),
    ] {
        let mut b = sync();
        b[index] = value;
        assert!(Ptp.decode(&b).is_err());
        for port in [319, 320] {
            assert_eq!(
                probe(&b, ProbeTransport::Udp, port, port),
                ProbeResult::NoMatch
            );
        }
    }
}

#[test]
fn vlan_and_udp_events_bind_only_the_declared_message() {
    let mut padded = sync();
    padded.extend([0; 2]);
    assert!(Ptp.decode_datagram(&padded).is_err());
    let tagged = Ethernet::new(0x88f7).vlan(3).vlan(7).frame(&padded);
    let udp = |port, payload: &[u8]| {
        let (src, dst) = ([192, 0, 2, 1], [192, 0, 2, 2]);
        let data = Udp::new(port, port).datagram_ipv4(src, dst, payload);
        Ethernet::new(ETHERTYPE_IPV4).frame(&Ipv4::new(src, dst, 17).packet(&data))
    };
    let udp6 = |port, mut payload: Vec<u8>| {
        use pcap_evidence_testkit::packet::{ipv6_address, Ipv6, ETHERTYPE_IPV6};
        let (src, dst) = (ipv6_address("2001:db8::1"), ipv6_address("2001:db8::2"));
        payload.extend([0x3a, 0xc5]);
        let data = Udp::new(port, port).datagram_ipv6(src, dst, &payload);
        Ethernet::new(ETHERTYPE_IPV6).frame(&Ipv6::new(src, dst, 17).packet(&data))
    };
    let source = capture(&[
        tagged,
        udp(319, &sync()),
        udp(320, &announce()),
        udp(319, &padded),
        udp6(319, sync()),
        udp6(320, announce()),
        udp6(319, padded),
    ]);
    let rows = json::lines(analyze(&source, "it-light", EventFormat::Ndjson));
    let messages = json::where_str(&rows, "event.data.protocol", "ptp");
    assert_eq!(messages.len(), 5);
    for (row, (start, b)) in messages.iter().zip([
        (22, sync()),
        (42, sync()),
        (42, announce()),
        (62, sync()),
        (62, announce()),
    ]) {
        let event = row.at("event");
        assert_eq!(event.at("data"), &decoded(&b));
        assert_eq!(event.dec_at("evidence.spans[0].packet_start"), start);
        assert_eq!(event.dec_at("evidence.byte_length"), b.len() as u64);
        assert_eq!(
            event.str_at("evidence.reconstructed_sha256"),
            sha256::hex(&b)
        );
    }
}

#[test]
fn product_registry_budget_keeps_explicit_caps() {
    use pcap_evidence_product::registry;
    use pcap_evidence_stream::plugin::AnalyzerLimits;
    for profile in ["it-light", "it-full", "ics-core", "ics-full"] {
        let mut config = registry::stream_config();
        let readers = registry::registry(&config, profile)
            .unwrap()
            .transports(&AnalyzerLimits::from_config(&config));
        assert!(readers.iter().any(|(name, _, udp)| *name == "ptp" && *udp));
        config.max_detectors = readers.len();
        assert!(registry::registry(&config, profile).is_ok());
        config.max_detectors -= 1;
        assert_eq!(
            registry::registry(&config, profile).err().unwrap().field,
            "registry"
        );
    }
}
