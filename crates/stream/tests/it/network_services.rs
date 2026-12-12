use pcap_evidence_core::{sha256, ErrorCode};
use pcap_evidence_protocols::{dhcp, ntp, quic, ProbeInput, ProbeResult, ProbeTransport};
use pcap_evidence_stream::protocols;
use pcap_evidence_testkit::{hex, json};

fn bootp() -> Vec<u8> {
    let mut packet = vec![0; 240];
    packet[..8].copy_from_slice(&hex::decode("02 01 06 00 ff112233"));
    packet[16..20].copy_from_slice(&[192, 0, 2, 1]);
    packet[236..].copy_from_slice(&[99, 130, 83, 99]);
    packet
}

#[test]
fn dhcp_fragments_reassemble_in_logical_field_order_with_each_physical_range() {
    let mut packet = bootp();
    packet.extend([53, 1, 5, 52, 1, 3, 6, 2, 192, 0, 51, 4, 0, 0, 14, 16, 255]);
    packet[108..114].copy_from_slice(&[6, 3, 2, 1, 198, 255]);
    packet[44..50].copy_from_slice(&[6, 3, 51, 100, 2, 255]);
    let r = json::document(protocols::dhcp(&packet).unwrap().encode());
    assert_eq!(r.u64_at("transaction_id"), 0xff112233);
    assert_eq!(r.str_at("your_address"), "192.0.2.1");
    assert_eq!(r.str_at("options[0].value.name"), "ack");
    assert_eq!(r.u64_at("options[3].value.lease_seconds"), 3600);
    let servers = r.at("options[2]");
    assert_eq!(servers.str_at("value.addresses[0]"), "192.0.2.1");
    assert_eq!(servers.str_at("value.addresses[1]"), "198.51.100.2");
    let mut raw: Vec<u8> = vec![];
    for part in servers.array_at("value_ranges") {
        raw.extend(&packet[part.dec_at("start") as usize..part.dec_at("end") as usize]);
    }
    assert_eq!(raw, [192u8, 0, 2, 1, 198, 51, 100, 2]);
    for n in 0..240 {
        assert_eq!(
            protocols::dhcp(&packet[..n]).unwrap_err().code,
            ErrorCode::Truncated
        );
    }
    packet[49] = 0;
    assert!(protocols::dhcp(&packet).is_err());
    packet[49] = 255;
    packet[45] = 2;
    assert!(protocols::dhcp(&packet).is_err());
}

#[test]
fn dhcp_option_count_charges_duplicate_parts_and_bounds_each_read() {
    for option in [
        "35",
        "3501",
        "35020102ff",
        "340100ff",
        "3603000000ff",
        "0300",
        "3700",
    ] {
        let mut p = bootp();
        p.extend(hex::decode(option));
        assert!(protocols::dhcp(&p).is_err(), "{option}");
    }
    let mut b = bootp();
    b.extend([224, 1, 5].repeat(256));
    let r = json::document(protocols::dhcp(&b).unwrap().encode());
    assert!(!r.bool_at("end_option_observed"));
    assert_eq!(r.array_at("options[0].value_ranges").len(), 256);
    assert_eq!(
        r.str_at("options[0].value.sha256"),
        sha256::hex(&sha256::digest(&[5; 256]))
    );
    b.extend([224, 1, 6, 255]);
    assert_eq!(protocols::dhcp(&b).unwrap_err().field, "dhcp_options");
}

fn relay(kind: u8, inner: &[u8]) -> Vec<u8> {
    let mut bytes = vec![kind, 0];
    bytes.resize(34, 0);
    bytes.extend([0, 9]);
    bytes.extend((inner.len() as u16).to_be_bytes());
    bytes.extend(inner);
    bytes
}

#[test]
fn relay_reply_keeps_inner_dhcpv6_lease_offsets_relative_to_the_outer_datagram() {
    let reply = hex::decode(
        "07 010203
        0002 000a 0003 0001 021122334455
        0003 0028 00000019 00000005 00000009
            0005 0018 20010db8000000000000000000000077 0000000a 00000014
        0019 0029 00000022 0000000a 00000005
            001a 0019 0000001e 00000014 38 20010db8001200000000000000000000
        0017 0010 20010db8000000000000000000000001",
    );
    let b = relay(13, &relay(13, &reply));
    assert!(dhcp::v6_candidate(&b));
    let r = protocols::dhcpv6(&b).unwrap().encode();
    assert!(!r.contains("021122334455"));
    let r = json::document(r);
    assert_eq!(r.str_at("name"), "relay_reply");
    let msg = r.at("options[0].value.options[0].value");
    assert_eq!(msg.u64_at("transaction_id"), 0x010203);
    assert_eq!(msg.u64_at("options[0].value.duid_type"), 3);
    let ia = msg.at("options[1].value");
    assert!(ia.bool_at("timers_ordered"));
    let lease = ia.at("options[0]");
    assert_eq!(lease.str_at("value.address"), "2001:db8::77");
    assert_eq!(lease.u64_at("value.preferred_seconds"), 10);
    assert_eq!(lease.u64_at("value.valid_seconds"), 20);
    let start = lease.dec_at("value_range.start") as usize;
    let end = lease.dec_at("value_range.end") as usize;
    assert_eq!(start, 114);
    assert_eq!(&b[start..end], &reply[38..62]);
    let pd = msg.at("options[2].value");
    assert!(!pd.bool_at("timers_ordered"));
    assert!(!pd.bool_at("options[0].value.lifetimes_ordered"));
    assert_eq!(pd.u64_at("options[0].value.prefix_length"), 56);
    assert_eq!(msg.str_at("options[3].value.dns_servers[0]"), "2001:db8::1");
    for cut in 0..b.len() {
        assert!(protocols::dhcpv6(&b[..cut]).is_err(), "{cut}");
    }
    let mut invalid = reply;
    invalid[62 + 4 + 12 + 4 + 8] = 129;
    assert!(protocols::dhcpv6(&invalid).is_err());
}

#[test]
fn dhcpv6_relay_structure_and_nesting_limits() {
    let mut b = hex::decode("01 010203 0008 0002 0000");
    let inner = relay(12, &b);
    assert!(protocols::dhcpv6(&relay(13, &inner)).is_err());
    let mut twice = inner.clone();
    twice.extend(&inner[34..]);
    assert!(protocols::dhcpv6(&twice).is_err());
    for _ in 0..12 {
        b = relay(12, &b);
    }
    assert!(protocols::dhcpv6(&b).is_ok());
    assert_eq!(
        protocols::dhcpv6(&relay(12, &b)).unwrap_err().field,
        "dhcpv6_nesting"
    );
    for opt in [
        "00050000",
        "0006000101",
        "00090000",
        "0017000401020304",
        "00000000",
    ] {
        let mut msg = vec![7, 0, 1, 2];
        msg.extend(hex::decode(opt));
        assert!(protocols::dhcpv6(&msg).is_err(), "{opt}");
    }
}

#[test]
fn dhcpv6_service_probe_allows_a_partial_option_but_decode_requires_the_value() {
    let msg = hex::decode("07 010203 0008 0002 0000 0017 0010 20010db8000000000000000000000001");
    for (payload, start) in [(msg.clone(), 4), (relay(13, &msg), 34)] {
        for cut in start..payload.len() {
            let prefix = &payload[..cut];
            let input = ProbeInput {
                transport: ProbeTransport::Udp,
                source_port: 547,
                destination_port: 546,
                prefix,
            };
            assert_eq!(
                matches!(dhcp::probe_v6(&input), ProbeResult::Match { .. }),
                cut >= start + 4,
                "header {start}, cut {cut}"
            );
            let off_port = ProbeInput {
                source_port: 40000,
                destination_port: 41000,
                ..input
            };
            assert_eq!(
                matches!(dhcp::probe_v6(&off_port), ProbeResult::Match { .. }),
                dhcp::v6_candidate(prefix)
            );
        }
        assert!(!dhcp::v6_candidate(&payload[..payload.len() - 1]));
        assert!(protocols::dhcpv6(&payload[..payload.len() - 1]).is_err());
        assert!(protocols::dhcpv6(&payload).is_ok());
    }
}

#[test]
fn ntp_preserves_unsigned_timestamp_bits_and_signed_exponents_without_guessing_an_era() {
    let mut b = hex::decode(
        "e4 00 06 ec fffe8000 00001234 52415445
        0000000000000000 ffffffff80000000 0000000100000000 0000000180000000",
    );
    let packet = ntp::decode(&b).unwrap();
    assert_eq!(packet.exchange_key(), Some(0xffff_ffff_8000_0000));
    let r = json::document(packet.json().encode());
    assert_eq!(r.u64_at("leap_indicator"), 3);
    assert_eq!(r.str_at("precision_exponent"), "-20");
    assert_eq!(r.str_at("root_delay_16_16"), "-98304");
    assert_eq!(r.str_at("kiss_code"), "RATE");
    assert!(!r.bool_at("reference.specified"));
    assert_eq!(r.u64_at("origin.seconds"), 0xffffffff);
    assert_eq!(r.u64_at("origin.fraction"), 0x80000000);
    assert_eq!(r.u64_at("origin.start"), 24);
    for cut in 0..48 {
        assert_eq!(
            ntp::decode(&b[..cut]).unwrap_err().code,
            ErrorCode::Truncated
        );
    }
    b[0] = 0x1b;
    b[40..48].fill(0);
    assert_eq!(ntp::decode(&b).unwrap().exchange_key(), None);
    b.extend([1, 2, 3]);
    assert!(ntp::decode(&b).is_err());
    b.push(4);
    let r = json::document(ntp::decode(&b).unwrap().json().encode());
    assert_eq!(
        r.str_at("trailer_sha256"),
        sha256::hex(&sha256::digest(&[1, 2, 3, 4]))
    );
    for first in [0x13, 0x20, 0x26, 0x27, 0x2b] {
        b[0] = first;
        assert!(ntp::decode(&b).is_err(), "{first}");
    }
}

#[test]
fn quic_visible_long_header_layouts_and_coalescing() {
    for (version, first, handshake, retry) in
        [(1u32, 0xc0, 0xe0, 0xf0), (0x6b3343cfu32, 0xd0, 0xf0, 0xc0)]
    {
        let header = |tag| {
            let mut h = vec![tag];
            h.extend(version.to_be_bytes());
            h.extend([2, 0xaa, 0xbb, 1, 0xcc]);
            h
        };
        let mut b = header(first);
        b.extend([0x40, 3, 101, 102, 103, 20]);
        b.extend([0; 20]);
        for cut in 0..b.len() {
            assert!(protocols::quic(&b[..cut]).is_err(), "{cut}");
        }
        b.extend(header(handshake));
        b.extend([0x80, 0, 0, 21]);
        b.extend([0; 21]);
        b.extend([0x40, 0xa1, 0xb2]);
        let r = json::document(protocols::quic(&b).unwrap().encode());
        assert_eq!(r.str_at("packets[0].packet_type"), "initial");
        assert_eq!(r.dec_at("packets[0].token_length"), 3);
        assert_eq!(r.dec_at("packets[0].protected_start"), 16);
        assert_eq!(r.dec_at("packets[0].end"), 36);
        assert_eq!(r.str_at("packets[1].packet_type"), "handshake");
        assert_eq!(r.dec_at("packets[1].start"), 36);
        assert_eq!(r.dec_at("packets[1].end"), 71);
        assert_eq!(r.dec_at("unclassified_tail_length"), 3);
        assert!(!r.bool_at("packet_protection_removed"));
        b[42] ^= 1;
        assert!(protocols::quic(&b).is_err());
        let mut b = header(retry);
        b.extend([7; 16]);
        assert!(protocols::quic(&b).is_err());
        b.push(8);
        let r = json::document(protocols::quic(&b).unwrap().encode());
        assert_eq!(r.str_at("packets[0].packet_type"), "retry");
        assert!(!r.bool_at("packets[0].integrity_verified"));
    }
}

#[test]
fn quic_negotiation_versions_and_integer_bounds() {
    let mut b = hex::decode("80 00000000 00 00 00000001 6b3343cf");
    let r = json::document(protocols::quic(&b).unwrap().encode());
    assert_eq!(r.u64_at("packets[0].supported_versions[1]"), 0x6b3343cf);
    b.push(1);
    assert!(protocols::quic(&b).is_err());
    for b in [
        "c0 00000001 00 00 ffffffffffffffff",
        "e0 00000001 00 00 c000",
        "80 00000000 00 00 00000000",
    ] {
        assert!(protocols::quic(&hex::decode(b)).is_err());
    }
    let mut one = hex::decode("e0 00000001 00 00 14");
    one.extend([0; 20]);
    assert!(protocols::quic(&one.repeat(64)).is_ok());
    assert!(protocols::quic(&one.repeat(65)).is_err());
}

#[test]
fn quic_sample_must_fit_inside_each_protected_packet() {
    for header in [
        "c0 00000001 00 00 00",
        "d0 00000001 00 00",
        "e0 00000001 00 00",
        "d0 6b3343cf 00 00 00",
        "e0 6b3343cf 00 00",
        "f0 6b3343cf 00 00",
    ] {
        for n in [1u8, 17, 19, 20] {
            let mut packet = hex::decode(header);
            packet.push(n);
            packet.extend(vec![0; usize::from(n)]);
            packet.extend([0x40; 20]); // A sibling cannot supply the missing sample.
            assert_eq!(protocols::quic(&packet).is_ok(), n == 20, "{header} {n}");
        }
    }
}

#[test]
fn quic_probe_checks_the_whole_version_list() {
    for (suffix, valid) in [
        ("00000001", true),
        ("00000001 6b3343cf", true),
        ("00000001 00000000", false),
        ("00000001 01", false),
    ] {
        let mut prefix = hex::decode("80 00000000 00 00");
        prefix.extend(hex::decode(suffix));
        let input = ProbeInput {
            transport: ProbeTransport::Udp,
            source_port: 40000,
            destination_port: 41000,
            prefix: &prefix,
        };
        assert_eq!(
            matches!(quic::probe(&input), ProbeResult::Match { examined_bytes, .. } if examined_bytes == prefix.len()),
            valid
        );
    }
}

#[test]
fn dhcpv6_off_port_requires_an_option_boundary_or_the_complete_relay_option() {
    let answer = hex::decode("07 010203 0008 0002 0000 0017 0010 20010db8000000000000000000000001");
    for (msg, boundaries) in [
        (&answer[..], &[10usize, 30][..]),
        (&relay(13, &answer)[..], &[68usize][..]),
    ] {
        for cut in 0..=msg.len() {
            let input = ProbeInput {
                transport: ProbeTransport::Udp,
                source_port: 40000,
                destination_port: 41000,
                prefix: &msg[..cut],
            };
            let expected = boundaries.contains(&cut);
            assert_eq!(
                dhcp::v6_candidate(input.prefix),
                expected,
                "{} bytes, cut {cut}",
                msg.len()
            );
            assert_eq!(
                matches!(dhcp::probe_v6(&input), ProbeResult::Match { .. }),
                expected,
                "{} bytes, cut {cut}",
                msg.len()
            );
        }
    }
}
