//! Synthetic RTP v2 and compound RTCP datagrams, no negotiated payload mapping.
use pcap_evidence_product::{
    output::EventFormat, protocols::Protocol::Rtp, registry::FramingPlugin,
};
use pcap_evidence_protocols::{ProbeInput, ProbeResult, ProbeTransport};
use pcap_evidence_stream::plugin::ProtocolDetector;
use pcap_evidence_testkit::{
    hex::decode as hex,
    json::{self, Value},
    packet::{Ethernet, Ipv4, Udp, ETHERTYPE_IPV4},
    tiny_capture::capture,
};

fn probe(prefix: &[u8]) -> ProbeResult {
    FramingPlugin(Rtp).detect(&ProbeInput {
        transport: ProbeTransport::Udp,
        source_port: 51001,
        destination_port: 53002,
        prefix,
    })
}

fn decoded(b: &[u8]) -> Value {
    let d = Rtp.decode(b).unwrap();
    assert_eq!(d.consumed, b.len());
    assert!(d
        .fields
        .iter()
        .all(|f| f.start <= f.end && f.end <= b.len()));
    let v = json::document(d.into_json().encode_bounded(256 * 1024).unwrap());
    assert_eq!(v.str_at("protocol"), "rtp");
    assert_eq!(v.str_at("decoder_version"), "product-framing/3");
    assert_eq!(v.str_at("support"), "implemented-partial");
    assert!(!v.bool_at("endpoint_behavior_established"));
    assert!(!v.bool_at("payload_semantics_complete"));
    v
}

fn media() -> Vec<u8> {
    hex("b2e0 ffff ffffffff 12345678 01020304 99887766
         bede 0002 10aa 00 21bbcc 0000 112233 000003")
}

#[test]
fn header_lists_extension_padding_and_payload_are_disjoint() {
    let b = media();
    let d = decoded(&b);
    let f = d.at("fields");
    assert_eq!(f.str_at("packet_kind"), "rtp");
    for (name, n) in [
        ("version", 2),
        ("marker", 1),
        ("extension", 1),
        ("padding", 1),
        ("csrc_count", 2),
        ("payload_type", 96),
        ("sequence", 65535),
        ("rtp_timestamp", 0xffff_ffff),
        ("ssrc", 0x1234_5678),
        ("extension_profile", 0xbede),
        ("extension_length_words", 2),
        ("header_length", 32),
        ("payload_length", 3),
        ("padding_length", 3),
    ] {
        assert_eq!(f.dec_at(name), n, "{name}");
    }
    assert_eq!(f.u64_at("rtp_csrcs[1].source_id"), 0x9988_7766);
    let second = f.at("rtp_extension_elements[1]");
    assert_eq!(second.u64_at("id"), 2);
    assert_eq!(second.u64_at("length"), 2);
    assert_eq!(second.dec_at("start"), 27);
    assert_eq!(second.dec_at("value_start"), 28);
    assert_eq!(second.dec_at("end"), 30);
    for (name, start, end) in [
        ("sequence", 2, 4),
        ("rtp_csrcs", 12, 20),
        ("extension_profile", 20, 22),
        ("rtp_extension_elements", 20, 32),
        ("payload_length", 32, 35),
        ("padding_length", 37, 38),
    ] {
        let range = d
            .array_at("field_ranges")
            .iter()
            .find(|r| r.str_at("name") == name)
            .unwrap();
        assert_eq!((range.dec_at("start"), range.dec_at("end")), (start, end));
    }
    for n in 0..=32 {
        assert!(Rtp.decode(&b[..n]).is_err(), "{n}");
    }
    // The final probed byte is extension padding, not the RTP pad count.
    assert!(matches!(
        probe(&b[..32]),
        ProbeResult::Match {
            examined_bytes: 32,
            ..
        }
    ));
    assert_eq!(Rtp.decode(&b[..35]).unwrap_err().field, "rtp_padding");
    let mut invalid = b;
    *invalid.last_mut().unwrap() = 0;
    assert_eq!(Rtp.decode(&invalid).unwrap_err().field, "rtp_padding");
}

fn extension(profile: u16, body: &[u8]) -> Vec<u8> {
    let mut b = hex("9060 0102 03040506 0708090a");
    b.extend(profile.to_be_bytes());
    b.extend(u16::try_from(body.len() / 4).unwrap().to_be_bytes());
    b.extend(body);
    b
}

#[test]
fn extension_lengths_stay_inside_the_extension() {
    let two = decoded(&extension(0x100f, &hex("00 ff00 1002 aabb 00")));
    let items = two.array_at("fields.rtp_extension_elements");
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].u64_at("id"), 255);
    assert_eq!(items[0].u64_at("length"), 0);
    assert_eq!(items[1].u64_at("length"), 2);
    let stopped = decoded(&extension(0xbede, &hex("10aa ff 1e")));
    assert_eq!(stopped.array_at("fields.rtp_extension_elements").len(), 1);
    assert!(stopped.array_at("issues").len() > 1);
    let zero = decoded(&extension(0xbede, &hex("10aa 01 1e")));
    assert_eq!(zero.array_at("fields.rtp_extension_elements").len(), 1);
    assert_eq!(zero.u64_at("fields.rtp_extension_elements[0].id"), 1);
    assert!(zero.array_at("issues").len() > 1);
    let unknown = decoded(&extension(0x2222, &hex("1f010203")));
    assert!(!unknown.has("fields.rtp_extension_elements"));
    for (profile, raw) in [
        (0xbede, "1f010203"),
        (0x1000, "00000012"),
        (0x1001, "11030000"),
    ] {
        let mut b = extension(profile, &hex(raw));
        b.extend([0; 16]);
        assert_eq!(Rtp.decode(&b).unwrap_err().field, "rtp_extension_element");
    }
    let full = hex("1000").repeat(64);
    assert_eq!(
        decoded(&extension(0xbede, &full))
            .array_at("fields.rtp_extension_elements")
            .len(),
        64
    );
    let over = [full, hex("10000000")].concat();
    assert_eq!(
        Rtp.decode(&extension(0xbede, &over)).unwrap_err().field,
        "rtp_extension_elements"
    );
}

fn reports() -> Vec<u8> {
    // SR with one block, RR with another, SDES with a CNAME for reporter 7.
    hex(
        "81c8 000c 00000007 01020304 80000000 feff0102 00000040 00000080
         12345678 81fffffe 0001ffff 00000042 03048000 00054000
         81c9 0007 00000007 87654321 007fffff ffffffff 00000006 00000000 00000000
         81ca 0003 00000007 0104 74657374 0000",
    )
}

#[test]
fn control_keeps_reporter_and_reported_sources_distinct() {
    let mut b = reports();
    let d = decoded(&b);
    let f = d.at("fields");
    assert_eq!(f.str_at("packet_kind"), "rtcp");
    assert!(!f.has("sequence") && !f.has("payload_type"));
    assert_eq!(f.dec_at("ssrc"), 7);
    assert_eq!(f.dec_at("rtcp_packet_count"), 3);
    assert_eq!(f.dec_at("rtcp_report_block_count"), 2);
    let sr = f.at("rtcp_packets[0]");
    assert_eq!(sr.str_at("kind"), "sr");
    assert_eq!(sr.u64_at("ntp_seconds"), 0x0102_0304);
    assert_eq!(sr.u64_at("ntp_fraction"), 0x8000_0000);
    assert_eq!(sr.u64_at("rtp_timestamp"), 0xfeff_0102);
    assert_eq!(sr.u64_at("sender_packet_count"), 64);
    assert_eq!(sr.u64_at("sender_octet_count"), 128);
    let r = sr.at("report_blocks[0]");
    assert_eq!((r.dec_at("start"), r.dec_at("end")), (28, 52));
    assert_eq!(r.u64_at("source_ssrc"), 0x1234_5678);
    assert_eq!(r.u64_at("fraction_lost"), 129);
    assert_eq!(r.str_at("cumulative_packets_lost"), "-2");
    assert_eq!(r.u64_at("extended_highest_sequence"), 0x1ffff);
    assert_eq!(r.u64_at("interarrival_jitter"), 66);
    assert_eq!(r.u64_at("last_sr"), 0x0304_8000);
    assert_eq!(r.u64_at("delay_since_last_sr"), 0x0005_4000);
    let rr = f.at("rtcp_packets[1]");
    assert_eq!(rr.str_at("kind"), "rr");
    assert!(!rr.has("ntp_seconds"));
    assert_eq!(
        rr.str_at("report_blocks[0].cumulative_packets_lost"),
        "8388607"
    );
    assert!(f.bool_at("rtcp_packets[2].chunks[0].cname_present"));
    b[33..36].copy_from_slice(&[128, 0, 0]);
    assert_eq!(
        decoded(&b).str_at("fields.rtcp_packets[0].report_blocks[0].cumulative_packets_lost"),
        "-8388608"
    );
}

#[test]
fn control_needs_complete_reports_and_same_source_sdes() {
    let b = reports();
    for i in 0..b.len() {
        assert!(Rtp.decode(&b[..i]).is_err(), "{i}");
        assert!(!matches!(probe(&b[..i]), ProbeResult::Match { .. }), "{i}");
    }
    assert!(matches!(
        probe(&b),
        ProbeResult::Match {
            protocol: "rtp",
            examined_bytes: 100,
            ..
        }
    ));
    for (i, value) in [
        (0, 0x82),
        (0, 0xa1),
        (1, 204),
        (3, 11),
        (3, 13),
        (52, 0x41),
        (53, 207),
        (55, 6),
        (84, 0x82),
        (91, 8),
        (92, 2),
        (93, 6),
        (99, 1),
    ] {
        let mut invalid = b.clone();
        invalid[i] = value;
        assert!(Rtp.decode(&invalid).is_err(), "byte {i}");
        assert!(
            !matches!(probe(&invalid), ProbeResult::Match { .. }),
            "byte {i}"
        );
    }
    for octet in 192..=223 {
        let mut invalid = [0; 12];
        invalid[0] = 0x80;
        invalid[1] = octet;
        assert!(Rtp.decode(&invalid).is_err());
        assert!(!matches!(probe(&invalid), ProbeResult::Match { .. }));
    }
}

#[test]
fn final_padding_is_independent_of_bye_reason_alignment() {
    let mut b = reports();
    b.extend(hex(
        "83cc 0003 00000007 54455354 736b6970 a1cb 0003 00000007 02616200 00000004",
    ));
    let d = decoded(&b);
    let app = d.at("fields.rtcp_packets[3]");
    assert_eq!(app.u64_at("subtype"), 3);
    assert_eq!(app.dec_at("data_length"), 4);
    let bye = d.at("fields.rtcp_packets[4]");
    assert_eq!(bye.u64_at("sources[0].source_id"), 7);
    assert_eq!(bye.u64_at("reason_length"), 2);
    assert_eq!(bye.dec_at("padding_bytes"), 4);
    assert_eq!((bye.dec_at("body_end"), bye.dec_at("end")), (128, 132));
    for (i, value) in [
        (108, 255),
        (127, 1),
        (124, 4),
        (131, 0),
        (131, 1),
        (131, 16),
    ] {
        let mut invalid = b.clone();
        invalid[i] = value;
        assert!(Rtp.decode(&invalid).is_err(), "byte {i}");
    }
    b.extend(hex("80cb 0000"));
    assert_eq!(Rtp.decode(&b).unwrap_err().field, "rtcp_padding");
}

#[test]
fn compound_limits_apply_across_all_packets() {
    let mut packets = reports();
    packets.extend(hex("80c9 0001 00000007").repeat(29));
    assert_eq!(decoded(&packets).dec_at("fields.rtcp_packet_count"), 32);
    packets.extend(hex("80c9 0001 00000007"));
    assert_eq!(Rtp.decode(&packets).unwrap_err().field, "rtcp_packets");

    let mut blocks = reports();
    let mut rr = hex("9fc9 00bb 00000007");
    rr.extend([0; 31 * 24]);
    blocks.extend(rr.repeat(4));
    blocks.extend(hex("82c9 000d 00000007"));
    blocks.extend([0; 48]);
    assert_eq!(
        decoded(&blocks).dec_at("fields.rtcp_report_block_count"),
        128
    );
    blocks.extend(hex("81c9 0007 00000007"));
    blocks.extend([0; 24]);
    assert_eq!(Rtp.decode(&blocks).unwrap_err().field, "rtcp_report_blocks");

    let mut sources = reports();
    let mut bye = hex("9fcb 001f");
    bye.extend([0; 31 * 4]);
    sources.extend(bye.repeat(8));
    sources.extend(hex("86cb 0006"));
    sources.extend([0; 6 * 4]);
    assert!(Rtp.decode(&sources).is_ok());
    sources.extend(hex("81cb 0001 00000007"));
    assert_eq!(
        Rtp.decode(&sources).unwrap_err().field,
        "rtcp_source_entries"
    );
}

fn packet(data: &[u8]) -> Vec<u8> {
    let src = [192, 0, 2, 1];
    let dst = [192, 0, 2, 2];
    let datagram = Udp::new(51001, 53002).datagram_ipv4(src, dst, data);
    Ethernet::new(ETHERTYPE_IPV4).frame(&Ipv4::new(src, dst, 17).packet(&datagram))
}

#[test]
fn product_keeps_one_registry_identity_without_emitting_private_values() {
    let mut m = hex("a060 00ff 88888888 12345678");
    m.extend(b"opaque-media");
    m.resize(4100, 0);
    m.push(1);
    let mut c = reports();
    c.extend(hex("80cc 0005 00000007 54455354"));
    c.extend(b"opaque-value");
    let data = capture(&[packet(&m), packet(&c)]);
    for profile in ["it-full", "ics-full"] {
        let output = super::bounded_events::analyze(&data, profile, EventFormat::Ndjson);
        assert!(!output.windows(7).any(|s| s == b"opaque-"));
        let rows = json::lines(&output);
        let events = json::where_str(&rows, "event.data.protocol", "rtp");
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].at("event.data"), &decoded(&m));
        assert_eq!(events[1].at("event.data"), &decoded(&c));
        let span = events[1].at("event.evidence.spans[0]");
        let offset = (span.dec_at("record_offset") + 16 + span.dec_at("packet_start")) as usize;
        let block = events[1].at("event.data.fields.rtcp_packets[0].report_blocks[0]");
        let p = offset + block.dec_at("start") as usize;
        assert_eq!(&data[p + 5..p + 8], &[0xff, 0xff, 0xfe]);
        #[cfg(feature = "binary")]
        {
            let tlv = super::bounded_events::analyze(&data, profile, EventFormat::Tlv);
            assert!(tlv.windows(12).any(|s| s == b"rtcp_packets"));
            assert!(!tlv.windows(7).any(|s| s == b"opaque-"));
        }
    }
}
