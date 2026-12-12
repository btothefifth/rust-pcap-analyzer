//! Hand-encoded wire examples. No production emitter supplies expected DNS bytes.
use pcap_evidence_core::sha256;
use pcap_evidence_protocols::dns::{self, Rdata, Section};
use pcap_evidence_stream::{
    analyze_reader, protocols, Event, EventKind, EventSink, EvidenceStatus, Registry, Result,
    StreamConfig,
};
use pcap_evidence_testkit::{
    hex,
    json::{self, Value},
    packet::{Ethernet, Ipv4, Udp, ETHERTYPE_IPV4},
    tiny_capture::{capture, tcp},
};

// RFC 1035 §§3.3, 4.1, RFC 3596 §2, RFC 6891 §6. Question at 12,
// CNAME RDATA at 46, SOA MNAME at 81. OPT extends the wire's four-bit RCODE.
fn response() -> Vec<u8> {
    hex::decode(
        "1234 85b3 0001 0002 0001 0002
         03 575757 07 4578616d706c65 04 74657374 00 0001 0001
         c00c 0005 0001 0000012c 0007 04 65646765 c010
         c02e 0001 0001 0000001e 0004 c0000207
         c010 0006 0001 0000012c 0026
           02 6e73 c010 0a 686f73746d6173746572 c010
           12345678 00000e10 00000258 00015180 0000012c
         c051 001c 0001 0000001e 0010 20010db8 00000000 00000000 00000035
         00 0029 04d0 01008001 000b 000c 0000 fde9 0003 616263",
    )
}

fn rr(b: &mut Vec<u8>, kind: u16, class: u16, data: &[u8]) {
    b.extend([0xc0, 12]);
    b.extend(kind.to_be_bytes());
    b.extend(class.to_be_bytes());
    b.extend(30u32.to_be_bytes());
    b.extend(u16::try_from(data.len()).unwrap().to_be_bytes());
    b.extend(data);
}

fn answers(items: &[(u16, u16, &[u8])]) -> Vec<u8> {
    let mut b = hex::decode("1234 8180 0001 0000 0000 0000 01 61 00 0001 0001");
    b[6..8].copy_from_slice(&u16::try_from(items.len()).unwrap().to_be_bytes());
    for &(kind, class, data) in items {
        rr(&mut b, kind, class, data);
    }
    b
}

fn report(b: &[u8]) -> Value {
    json::document(protocols::dns(b).unwrap().metadata.encode())
}

#[test]
fn flags_sections_and_compression_have_independent_wire_witnesses() {
    let b = response();
    assert_eq!(b.len(), 169);
    let d = dns::decode(&b).unwrap();
    assert_eq!(d.id(), 0x1234);
    assert_eq!(d.flags(), 0x85b3);
    assert_eq!(d.opcode(), 0);
    assert_eq!(d.rcode(), 19);
    assert!(d.response() && !d.truncated());
    let records = d.records();
    assert_eq!(records[1].section, Section::Answer);
    assert_eq!(records[1].owner.text(), "edge.Example.test");
    assert_eq!(records[1].owner.ranges(), &[53..55, 46..53, 16..30]);
    assert_eq!(&b[records[1].rdata.clone()], &[192, 0, 2, 7]);
    assert!(matches!(records[1].value, Rdata::A(ip) if ip.octets() == [192, 0, 2, 7]));
    assert_eq!(records[2].section, Section::Authority);
    assert_eq!(records[3].section, Section::Additional);
    assert_eq!(records[3].owner.ranges(), &[119..121, 81..86, 16..30]);

    let r = report(&b);
    for field in [
        "response",
        "authoritative_answer",
        "recursion_desired",
        "recursion_available",
        "authentic_data",
        "checking_disabled",
    ] {
        assert!(r.bool_at(field), "{field}");
    }
    assert_eq!(r.str_at("dnssec_validation"), "not_performed");
    assert_eq!(r.u64_at("rcode"), 3);
    assert_eq!(r.u64_at("full_rcode"), 19);
    assert_eq!(r.u64_at("qdcount"), 1);
    assert_eq!(r.u64_at("ancount"), 2);
    assert_eq!(r.u64_at("nscount"), 1);
    assert_eq!(r.u64_at("arcount"), 2);
    assert_eq!(r.str_at("questions[0].name"), "WWW.Example.test");
    assert_eq!(r.str_at("records[0].value.name"), "edge.Example.test");
    assert_eq!(r.u64_at("records[0].ttl"), 300);
    assert_eq!(r.u64_at("records[0].rdlength"), 7);
    assert_eq!(r.str_at("records[1].value.address"), "192.0.2.7");
    assert_eq!(r.str_at("records[2].section"), "authority");
    let soa = r.at("records[2].value");
    assert_eq!(soa.str_at("mname"), "ns.Example.test");
    assert_eq!(soa.str_at("rname"), "hostmaster.Example.test");
    assert_eq!(soa.u64_at("serial"), 0x12345678);
    assert_eq!(soa.u64_at("refresh"), 3600);
    assert_eq!(soa.u64_at("retry"), 600);
    assert_eq!(soa.u64_at("expire"), 86400);
    assert_eq!(soa.u64_at("minimum"), 300);
    assert_eq!(r.str_at("records[3].value.address"), "2001:db8::35");
    let opt = r.at("records[4].value");
    assert_eq!(opt.u64_at("udp_payload_size"), 1232);
    assert_eq!(opt.u64_at("extended_rcode"), 1);
    assert_eq!(opt.u64_at("version"), 0);
    assert!(opt.bool_at("dnssec_ok"));
    assert_eq!(opt.u64_at("flags"), 0x8001);
    assert_eq!(opt.u64_at("options[0].length"), 0);
    assert_eq!(opt.u64_at("options[1].code"), 65001);
    assert_eq!(opt.dec_at("options[1].wire_range.start"), 162);
    assert_eq!(opt.dec_at("options[1].wire_range.end"), 169);
    assert_eq!(
        opt.str_at("options[1].opaque_sha256"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn class_dependent_addresses_opaque_types_and_character_strings() {
    let b = answers(&[
        (2, 1, b"\x02ns\xc0\x0c"),
        (12, 1, b"\xc0\x0c"),
        (15, 1, b"\0\x0a\x04mail\xc0\x0c"),
        (16, 1, b"\x02hi\0\x03a\0\xff"),
        (33, 1, b"\0\x02\0\x05\x01\xbb\x03web\0"),
        (1, 3, b"abcd"),
        (28, 3, &[1; 16]),
        (65000, 1, b"abc"),
    ]);
    let r = report(&b);
    assert_eq!(r.str_at("records[0].value.name"), "ns.a");
    assert_eq!(r.str_at("records[1].value.name"), "a");
    assert_eq!(r.u64_at("records[2].value.preference"), 10);
    assert_eq!(r.str_at("records[2].value.exchange"), "mail.a");
    let txt = r.at("records[3].value");
    assert_eq!(txt.str_at("strings[0].text"), "hi");
    assert_eq!(txt.str_at("strings[1].text"), "");
    assert_eq!(txt.str_at("strings[2].hex"), "6100ff");
    let srv = r.at("records[4].value");
    assert_eq!(srv.u64_at("priority"), 2);
    assert_eq!(srv.u64_at("weight"), 5);
    assert_eq!(srv.u64_at("port"), 443);
    assert_eq!(srv.str_at("target"), "web");
    for index in 5..=7 {
        let value = r.at(&format!("records[{index}].value"));
        assert!(!value.has("address"));
        assert!(value.has("opaque_sha256"));
    }
    assert_eq!(r.u64_at("records[7].value.length"), 3);
    assert_eq!(
        r.str_at("records[7].value.opaque_sha256"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn rfc1035_section_4_1_4_suffix_example_and_exact_name_limits() {
    let mut b = vec![0; 93];
    b[20..32].copy_from_slice(b"\x01F\x03ISI\x04ARPA\0");
    b[40..46].copy_from_slice(b"\x03FOO\xc0\x14");
    b[64..66].copy_from_slice(b"\xc0\x1a");
    for (p, text, end) in [
        (20, "F.ISI.ARPA", 32),
        (40, "FOO.F.ISI.ARPA", 46),
        (64, "ARPA", 66),
        (92, ".", 93),
    ] {
        assert_eq!(protocols::dns_name(&b, p).unwrap(), (text.to_string(), end));
    }
    let mut longest = [1, b'a'].repeat(127);
    longest.push(0);
    assert_eq!(protocols::dns_name(&longest, 0).unwrap().1, 255);
    let mut too_long = longest.clone();
    too_long[0] = 2;
    too_long.insert(1, b'b');
    assert!(protocols::dns_name(&too_long, 0).is_err());
    let mut chain = vec![0];
    for _ in 0..128 {
        let target = chain.len().saturating_sub(2) as u16;
        chain.extend((0xc000 | target).to_be_bytes());
    }
    assert_eq!(
        protocols::dns_name(&chain, 255).unwrap_err().field,
        "dns_name_steps"
    );
    let binary = b"\x04a.\\\xff\0";
    assert_eq!(protocols::dns_name(binary, 0).unwrap().0, r"a\046\092\255");
}

#[test]
fn only_previous_name_boundaries_may_supply_a_compressed_suffix() {
    // Zeroes at these offsets could decode as a root, but they are in the
    // header, the question's label data, QTYPE, TTL or opaque RDATA.
    for target in [4, 13, 15, 25, 31] {
        let mut b = answers(&[(65000, 1, &[0]), (5, 1, &[0xc0, target])]);
        b[13] = 0;
        assert_eq!(
            dns::decode(&b).unwrap_err().field,
            "dns_pointer",
            "{target}"
        );
    }
    for data in [
        "c01f",
        "c020",
        "0161 c01f",
        "40",
        "80",
        "c0",
        "0361",
        "0000",
    ] {
        let b = answers(&[(5, 1, &hex::decode(data)), (1, 1, &[0; 4])]);
        assert!(dns::decode(&b).is_err(), "{data}");
    }
}

#[test]
fn known_lengths_end_exactly_at_rdlength_even_before_another_record() {
    for (kind, data) in [
        (1, "000000"),
        (1, "0000000000"),
        (28, "0000"),
        (15, "0001"),
        (15, "0001 c00c 00"),
        (16, ""),
        (16, "0261"),
        (33, "0001 0001 0001 c00c"),
        (33, "0001 0001 0001 0000"),
        (6, "c00c c00c 00000000"),
    ] {
        let b = answers(&[(kind, 1, &hex::decode(data)), (1, 1, &[0; 4])]);
        assert!(dns::decode(&b).is_err(), "type {kind}, data {data}");
    }
    let b = response();
    for n in 0..b.len() {
        assert!(dns::decode(&b[..n]).is_err(), "prefix of {n} bytes");
    }
}

#[test]
fn opt_requires_one_literal_root_in_additional_and_checked_tlvs() {
    let opt = hex::decode("00 0029 04d0 00008000 0000");
    let mut duplicate = response();
    duplicate[11] = 3;
    duplicate.extend(&opt);
    let mut wrong_section = response();
    wrong_section[9] = 3;
    wrong_section[11] = 0;
    let mut pointer = response();
    pointer.splice(147..148, [0xc0, 29]);
    for b in [duplicate, wrong_section, pointer] {
        assert_eq!(dns::decode(&b).unwrap_err().field, "dns_opt");
    }
    for data in ["000100", "00010002ff"] {
        let mut b = response()[..156].to_vec();
        let data = hex::decode(data);
        b.extend((data.len() as u16).to_be_bytes());
        b.extend(data);
        assert_eq!(dns::decode(&b).unwrap_err().field, "dns_option");
        b[153] = 1; // Unknown EDNS version. No v0 option semantics.
        assert!(report(&b).at("records[4].value.options").is_null());
    }
}

#[test]
fn bounds_apply_across_all_sections_and_character_strings() {
    let b = answers(&[(16, 1, &[0; 1024])]);
    assert!(dns::decode(&b).is_ok());
    let mut b = b;
    b[11] = 1;
    b.extend(hex::decode("00 0029 04d0 00000000 0004 000c 0000"));
    assert_eq!(dns::decode(&b).unwrap_err().field, "dns_components");
    let mut b = response();
    b[3] |= 0x40;
    assert_eq!(dns::decode(&b).unwrap_err().field, "dns_flags");
    b[3] &= !0x40;
    b[6..8].copy_from_slice(&509u16.to_be_bytes());
    assert_eq!(dns::decode(&b).unwrap_err().field, "dns_records");
    assert_eq!(
        dns::decode(&vec![0; 65536]).unwrap_err().field,
        "dns_message_bytes"
    );
}

#[derive(Default)]
struct Collect(Vec<Event>);
impl EventSink for Collect {
    fn run_id(&self) -> &str {
        "dns-wire"
    }
    fn emit(&mut self, e: &Event) -> Result<u64> {
        self.0.push(e.clone());
        Ok(self.0.len() as u64)
    }
}

fn run(packets: &[Vec<u8>], probe: usize) -> Vec<Event> {
    let config = StreamConfig {
        max_probe_bytes: probe,
        max_source_bytes: 65536,
        max_plugin_events: 64,
        max_event_bytes: 131072,
        window_packets: 256,
        ..Default::default()
    };
    let registry = Registry::builtins(&config).unwrap();
    let mut out = Collect::default();
    analyze_reader(capture(packets).as_slice(), config, &registry, &mut out).unwrap();
    assert_eq!(out.0.last().unwrap().kind(), EventKind::CaptureComplete);
    out.0
        .into_iter()
        .filter(|e| e.protocol.as_deref() == Some("dns"))
        .collect()
}

fn udp(reverse: bool, data: &[u8]) -> Vec<u8> {
    let (a, b, s, d) = if reverse {
        (2, 1, 2000, 1000)
    } else {
        (1, 2, 1000, 2000)
    };
    let (src, dst) = ([192, 0, 2, a], [192, 0, 2, b]);
    let payload = Udp::new(s, d).datagram_ipv4(src, dst, data);
    Ethernet::new(ETHERTYPE_IPV4).frame(&Ipv4::new(src, dst, 17).packet(&payload))
}

fn frame(b: &[u8]) -> Vec<u8> {
    let mut v = u16::try_from(b.len()).unwrap().to_be_bytes().to_vec();
    v.extend(b);
    v
}

fn verify_source(e: &Event, packets: &[Vec<u8>], expected: &[u8]) {
    let mut selected = vec![];
    for s in &e.evidence.spans {
        assert_eq!(s.start, selected.len());
        let source = &packets[s.packet.frame as usize - 1];
        selected.extend_from_slice(&source[s.packet_start..s.packet_start + s.end - s.start]);
    }
    assert_eq!(selected, expected);
    assert_eq!(
        e.evidence.reconstructed_sha256,
        Some(sha256::digest(expected))
    );
}

#[test]
fn same_dns_fields_for_udp_and_every_tcp_cut_including_the_length_and_pointers() {
    let b = response();
    let expected = report(&b);
    let packets = [udp(true, &b)];
    let events = run(&packets, 34);
    let event = events
        .iter()
        .find(|e| e.kind() == EventKind::Message)
        .unwrap();
    verify_source(event, &packets, &b);
    assert_eq!(json::document(event.data_json().encode()), expected);
    assert!(event.stream_range.is_none());
    let framed = frame(&b);
    for cut in 1..framed.len() {
        let packets = [
            tcp(false, 100, 0, 2, &[]),
            tcp(false, 101, 0, 0x18, &framed[..cut]),
            tcp(false, 101 + cut as u32, 0, 0x18, &framed[cut..]),
        ];
        let events = run(&packets, 36);
        let event = events
            .iter()
            .find(|e| e.kind() == EventKind::Message)
            .unwrap();
        assert_eq!(event.stream_range, Some((2, 171)));
        assert_eq!(
            json::document(event.data_json().encode()),
            expected,
            "cut {cut}"
        );
        verify_source(event, &packets, &b);
    }
}

#[test]
fn malformed_frame_is_local_and_coalesced_successor_remains_visible() {
    let bad = answers(&[(1, 1, &[1, 2, 3])]);
    let good = response();
    let packets = [udp(true, &bad)];
    let issue = run(&packets, 4096);
    assert_eq!(issue.len(), 1);
    assert_eq!(issue[0].kind(), EventKind::ProtocolIssue);
    verify_source(&issue[0], &packets, &bad);

    let mut data = frame(&bad);
    let next = data.len() as i64 + 2;
    data.extend(frame(&good));
    data.extend([0, 64, 1, 2, 3]);
    let packets = [tcp(false, 100, 0, 2, &[]), tcp(false, 101, 0, 0x18, &data)];
    let events = run(&packets, 4096);
    let messages: Vec<_> = events
        .iter()
        .filter(|e| e.kind() == EventKind::Message)
        .collect();
    assert_eq!(messages.len(), 1);
    let message = messages[0];
    assert_eq!(message.stream_range, Some((next, next + good.len() as i64)));
    verify_source(message, &packets, &good);
    let issues: Vec<_> = events
        .iter()
        .filter(|e| e.kind() == EventKind::ProtocolIssue)
        .collect();
    assert_eq!(issues.len(), 2);
    assert_eq!(
        json::document(issues[0].data_json().encode()).str_at("error.field"),
        "dns_a"
    );
    verify_source(issues[0], &packets, &bad);
    verify_source(issues[1], &packets, &[0, 64, 1, 2, 3]);
}

#[test]
fn case_folded_udp_pair_requires_complete_query_and_response() {
    let query = hex::decode("1234 0100 0001 0000 0000 0000 01 41 00 0001 0001");
    let mut reply = answers(&[(1, 1, &[192, 0, 2, 7])]);
    let events = run(&[udp(false, &query), udp(true, &reply)], 4096);
    let tx = events
        .iter()
        .find(|e| e.kind() == EventKind::Transaction)
        .unwrap();
    assert_eq!(tx.status, EvidenceStatus::Candidate);
    assert_eq!(tx.related_events.len(), 2);
    assert_eq!(
        json::document(tx.data_json().encode()).str_at("correlation_key"),
        "4660|a:1:1"
    );
    reply[2] |= 0x02;
    let events = run(&[udp(false, &query), udp(true, &reply)], 4096);
    assert!(events
        .iter()
        .any(|e| e.kind() == EventKind::Message && e.status == EvidenceStatus::Incomplete));
    assert!(!events
        .iter()
        .any(|e| e.kind() == EventKind::Transaction && e.status == EvidenceStatus::Candidate));
    let mut multi = query;
    multi[5] = 2;
    multi.extend([0xc0, 12, 0, 1, 0, 1]);
    let events = run(&[udp(false, &multi)], 4096);
    let message = events
        .iter()
        .find(|e| e.kind() == EventKind::Message)
        .unwrap();
    assert_eq!(message.status, EvidenceStatus::Incomplete);
    assert!(json::document(message.data_json().encode()).bool_at("invalid_question_count"));
}

#[test]
fn pointer_space_includes_the_last_fourteen_bit_offset() {
    let b = answers(&[
        (65000, 1, &[0; 16340]),
        (5, 1, &[1, b'x', 0]),
        (2, 1, &[0xff, 0xff]),
    ]);
    let message = dns::decode(&b).unwrap();
    assert_eq!(message.records()[1].rdata.start, 16383);
    assert!(matches!(&message.records()[2].value, Rdata::Ns(name) if name.text() == "x"));
}

#[test]
fn repeated_pointer_chains_have_a_message_wide_work_bound() {
    let mut b = answers(&[]);
    let mut previous = 12u16;
    // Each owner refers directly to the question. Each new CNAME adds a
    // pointer to the preceding RDATA. For 89 answers, 89 + (89 * 90)/2
    // follows are needed. The next answer takes the total over 4096.
    for _ in 0..89 {
        let next = b.len() as u16 + 12;
        rr(&mut b, 5, 1, &(0xc000 | previous).to_be_bytes());
        previous = next;
    }
    b[7] = 89;
    assert!(dns::decode(&b).is_ok());
    rr(&mut b, 5, 1, &(0xc000 | previous).to_be_bytes());
    b[7] = 90;
    assert_eq!(dns::decode(&b).unwrap_err().field, "dns_pointer_follows");
}

#[test]
fn update_empty_prerequisite_stays_opaque_and_never_uses_query_pairing() {
    // RFC 2136 §2.4.1, CLASS=ANY and empty RDATA for a CNAME RRset.
    let b =
        hex::decode("1234 2800 0001 0001 0000 0000 0161 00 0006 0001 c00c 0005 00ff 00000000 0000");
    let message = dns::decode(&b).unwrap();
    assert_eq!(message.opcode(), 5);
    assert!(matches!(message.records()[0].value, Rdata::Opaque([])));
    let events = run(&[udp(false, &b)], 4096);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind(), EventKind::Message);
}

#[test]
fn short_tcp_length_stops_at_the_undecidable_tail() {
    let good = response();
    let mut data = frame(&good);
    let tail = [0, 1, 0];
    data.extend(tail);
    let packets = [tcp(false, 100, 0, 2, &[]), tcp(false, 101, 0, 0x18, &data)];
    let events = run(&packets, 4096);
    let issue = events
        .iter()
        .find(|e| e.kind() == EventKind::ProtocolIssue)
        .unwrap();
    assert_eq!(
        json::document(issue.data_json().encode()).str_at("error.field"),
        "dns_tcp"
    );
    verify_source(issue, &packets, &tail);
}

#[test]
fn oversized_key_is_an_issue_for_one_tcp_frame_only() {
    let mut bad = hex::decode("1234 0100 0010 0000 0000 0000");
    for _ in 0..3 {
        bad.push(60);
        bad.extend([b'a'; 60]);
    }
    bad.extend([0, 0, 1, 0, 1]);
    for _ in 1..16 {
        bad.extend([0xc0, 12, 0, 1, 0, 1]);
    }
    let good = response();
    let mut data = frame(&bad);
    data.extend(frame(&good));
    let packets = [tcp(false, 100, 0, 2, &[]), tcp(false, 101, 0, 0x18, &data)];
    let events = run(&packets, 4096);
    let issue = events
        .iter()
        .find(|e| e.kind() == EventKind::ProtocolIssue)
        .unwrap();
    assert_eq!(
        json::document(issue.data_json().encode()).str_at("error.field"),
        "correlation_hint"
    );
    verify_source(issue, &packets, &bad);
    let event = events
        .iter()
        .find(|e| e.kind() == EventKind::Message)
        .unwrap();
    verify_source(event, &packets, &good);
}
