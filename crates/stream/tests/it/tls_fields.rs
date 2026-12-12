//! Independent TLS record, handshake and extension boundaries. All data,
//! including the opaque marker bytes, is synthetic.
use pcap_evidence_protocols::tls::{self, HelloKind};
use pcap_evidence_stream::{
    analyze_reader, protocols, Event, EventKind, EventSink, EvidenceStatus, Registry, Result,
    StreamConfig,
};
use pcap_evidence_testkit::{
    hex,
    json::{self, Value},
    sha256,
    tiny_capture::{capture, tcp},
};

fn vector(data: &[u8]) -> Vec<u8> {
    let mut out = u16::try_from(data.len()).unwrap().to_be_bytes().to_vec();
    out.extend(data);
    out
}

fn client(extensions: &[u8]) -> Vec<u8> {
    let mut b = vec![3, 3];
    b.extend([b'R'; 32]);
    b.extend(b"\x04SID!");
    b.extend(hex::decode("0006 0a0a 1301 c02b 01 00"));
    b.extend(vector(extensions));
    b
}

// RFC 8446 §§4.1.2, 4.2, RFC 6066 §3, RFC 7301 §3 and RFC 8701 §2.
fn offer() -> Vec<u8> {
    let mut extensions = hex::decode(
        "1a1a 0000
         0000 0011 000f 00 000c 6578616d706c652e74657374
         0010 000e 000c 02 6832 08 687474702f312e31
         002b 0007 06 2a2a 0304 0303
         000a 0008 0006 1a1a 001d 0017
         000b 0002 01 00
         000d 0006 0004 0403 0804
         0032 0006 0004 0401 0805
         0033 0026 0024 001d 0020",
    );
    extensions.extend([b'K'; 32]);
    extensions.extend(b"\0\x23\0\x06TICKET");
    client(&extensions)
}

fn server(extensions: &[u8]) -> Vec<u8> {
    let mut b = vec![3, 3];
    b.extend([b'R'; 32]);
    b.extend(b"\x04SID!");
    b.extend(hex::decode("1301 00"));
    b.extend(vector(extensions));
    b
}

fn selection() -> Vec<u8> {
    // Put the version last to test extension-order independence.
    let mut extensions = hex::decode("0033 0024 001d 0020");
    extensions.extend([b'K'; 32]);
    extensions.extend(hex::decode("002b 0002 0304"));
    server(&extensions)
}

fn retry() -> Vec<u8> {
    let mut body = server(&hex::decode(
        "002b 0002 0304 0033 0002 0017 002c 0006 0004 48494445",
    ));
    // RFC 8446 §4.1.3. Calculate the sentinel independently of the decoder.
    body[2..34].copy_from_slice(&sha256::digest(b"HelloRetryRequest"));
    body
}

fn handshake(kind: u8, b: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend(&u32::try_from(b.len()).unwrap().to_be_bytes()[1..]);
    out.extend(b);
    out
}

fn record(kind: u8, b: &[u8]) -> Vec<u8> {
    let mut out = vec![kind, 3, 3];
    out.extend(vector(b));
    out
}

fn numbers(data: &Value, path: &str) -> Vec<u64> {
    data.array_at(path)
        .iter()
        .map(|v| v.as_u64().unwrap())
        .collect()
}

fn redacted(encoded: &str) {
    for marker in ["RRRRRRRR", "SID!", "TICKET", "KKKKKKKK", "HIDE"] {
        assert!(!encoded.contains(marker));
        assert!(!encoded.contains(&hex::encode(marker.as_bytes())));
    }
}

#[test]
fn offers_preserve_order_and_grease_without_exporting_opaque_bytes() {
    let b = offer();
    assert_eq!(b.len(), 195);
    let hello = tls::client_hello(&b).unwrap();
    assert_eq!(hello.kind(), HelloKind::Client);
    assert_eq!(hello.selected_version(), None);
    assert_eq!(hello.legacy_version(), 0x0303);
    assert_eq!(hello.cipher_suites(), [0x0a0a, 0x1301, 0xc02b]);
    assert_eq!(hello.extensions().items[1].body_range, 55..76);
    assert_eq!(hello.extensions().items[2].body_range, 76..94);
    let encoded = protocols::tls_client_hello(&b).unwrap().encode();
    redacted(&encoded);
    let r = json::document(encoded);
    assert_eq!(r.str_at("handshake"), "client_hello");
    assert_eq!(r.u64_at("session_id_length"), 4);
    assert_eq!(numbers(&r, "cipher_suites"), [0x0a0a, 0x1301, 0xc02b]);
    assert_eq!(r.str_at("sni[0].text"), "example.test");
    assert_eq!(r.str_at("alpn[0].text"), "h2");
    assert_eq!(r.str_at("alpn[1].text"), "http/1.1");
    assert_eq!(numbers(&r, "supported_versions"), [0x2a2a, 0x0304, 0x0303]);
    assert_eq!(numbers(&r, "supported_groups"), [0x1a1a, 29, 23]);
    assert_eq!(numbers(&r, "ec_point_formats"), [0]);
    assert_eq!(numbers(&r, "signature_algorithms"), [0x0403, 0x0804]);
    assert_eq!(numbers(&r, "signature_algorithms_cert"), [0x0401, 0x0805]);
    assert_eq!(numbers(&r, "key_share_groups"), [29]);
    assert_eq!(
        numbers(&r, "extension_types"),
        [0x1a1a, 0, 16, 43, 10, 11, 13, 50, 51, 35]
    );
    assert!(r.bool_at("extensions[0].grease"));
    assert!(!r.bool_at("extensions[1].grease"));
    assert!(!r.bool_at("decrypted"));
    assert!(!r.has("selected_version"));
}

#[test]
fn selected_versions_are_distinct_from_legacy_fields_and_retry_requests() {
    let mut legacy = server(&hex::decode("0000 0000 0010 0005 0003 02 6832"));
    legacy[39..41].copy_from_slice(&[0xc0, 0x2f]);
    let r = json::document(protocols::tls_server_hello(&legacy).unwrap().encode());
    assert_eq!(r.str_at("handshake"), "server_hello");
    assert_eq!(r.u64_at("selected_version"), 0x0303);
    assert_eq!(r.str_at("selected_version_source"), "legacy_version");
    assert_eq!(r.u64_at("cipher_suite"), 0xc02f);
    assert_eq!(r.str_at("alpn[0].text"), "h2");
    assert!(r.bool_at("server_name_acknowledged"));
    assert!(!r.has("sni"));
    assert!(tls::server_hello(&legacy[..42]).is_ok()); // No extensions in legacy TLS.

    let b = selection();
    let hello = tls::server_hello(&b).unwrap();
    assert_eq!(hello.kind(), HelloKind::Server);
    assert!(hello.ends_cleartext());
    assert_eq!(hello.legacy_version(), 0x0303);
    assert_eq!(hello.selected_version(), Some(0x0304));
    let encoded = hello.json().encode();
    redacted(&encoded);
    let r = json::document(encoded);
    assert_eq!(r.u64_at("selected_version"), 0x0304);
    assert_eq!(r.str_at("selected_version_source"), "supported_versions");
    assert_eq!(r.u64_at("cipher_suite"), 0x1301);
    assert_eq!(r.u64_at("selected_group"), 29);
    assert!(r.at("server_name_acknowledged").is_null());
    assert!(r.array_at("alpn").is_empty());

    let b = retry();
    let hrr = tls::server_hello(&b).unwrap();
    assert_eq!(hrr.kind(), HelloKind::Retry);
    assert!(!hrr.ends_cleartext());
    let encoded = hrr.json().encode();
    redacted(&encoded);
    let r = json::document(encoded);
    assert_eq!(r.str_at("handshake"), "hello_retry_request");
    assert_eq!(r.u64_at("requested_group"), 23);
    assert!(r.at("server_name_acknowledged").is_null());
    assert!(!r.has("selected_group"));
}

#[test]
fn binary_alpn_and_empty_share_list_are_lossless() {
    let b = client(&hex::decode(
        "0010 0005 0003 02 00ff 000a 0004 0002 001d 0033 0002 0000",
    ));
    let r = json::document(protocols::tls_client_hello(&b).unwrap().encode());
    assert_eq!(r.str_at("alpn[0].hex"), "00ff");
    assert!(r.array_at("key_share_groups").is_empty());
}

#[test]
fn nested_lengths_extension_positions_and_server_selections_are_role_sensitive() {
    for ext in [
        "0010 0003 0001 00",                                                 // empty name
        "0010 0004 0002 02 68",                                              // truncated name
        "0000 0005 0003 00 0000",                                            // empty server name
        "0000 000a 0008 00 0001 61 00 0001 62",                              // repeated host_name
        "000a 0005 0003 001d 00",                                            // incomplete group
        "000b 0001 00",                                                      // empty point formats
        "000d 0004 0003 0403",            // truncated signature scheme list
        "0032 0002 0000",                 // empty signature scheme list
        "002b 0002 0304",                 // server encoding on a client
        "002b 0004 02 0304 00",           // trailing extension octet
        "1a1a 0000 1a1a 0000",            // duplicate unknown extension
        "0029 0001 00 002b 0003 02 0304", // PSK is not last
        "0033 0007 0005 001d 0001 00",    // share without a matching group
        "000a 0006 0004 0017 001d 0033 000c 000a 001d 0001 00 0017 0001 00", // wrong order
        "000a 0004 0002 001d 0033 000c 000a 001d 0001 00 001d 0001 00", // duplicate
    ] {
        assert!(
            tls::client_hello(&client(&hex::decode(ext))).is_err(),
            "{ext}"
        );
    }
    for ext in [
        "0000 0001 00",                          // server SNI acknowledgement must be empty
        "0010 0008 0006 02 6832 02 6833",        // two ALPN selections
        "002b 0002 0303",                        // pre-1.3 version in supported_versions
        "002b 0003 02 0304",                     // client encoding on a server
        "002b 0002 0304 0010 0005 0003 02 6832", // ALPN is encrypted in 1.3
        "002b 0002 0304 0033 0002 001d",         // HRR encoding on a server
        "002b 0002 0304 0033 0004 001d 0000",    // empty server share
    ] {
        assert!(
            tls::server_hello(&server(&hex::decode(ext))).is_err(),
            "{ext}"
        );
    }
    let mut b = retry();
    b[2] ^= 1; // without the HRR random the selected-group encoding is invalid
    assert!(tls::server_hello(&b).is_err());
    let mut b = selection();
    b[41] = 1;
    assert!(tls::server_hello(&b).is_err());
    let mut b = offer();
    b[1] = 2;
    assert!(tls::client_hello(&b).is_err());
    for b in [
        handshake(1, &offer()),
        handshake(2, &selection()),
        handshake(2, &retry()),
    ] {
        for i in 0..b.len() {
            assert!(tls::handshake_hello(&b[..i]).is_err(), "prefix {i}");
        }
    }
}

#[test]
fn body_bounds_are_explicit_instead_of_silent_list_truncation() {
    let mut names = hex::decode("0010");
    names.extend(vector(&vector(&[1, b'x'].repeat(257))));
    assert_eq!(
        tls::client_hello(&client(&names)).unwrap_err().field,
        "tls_alpn"
    );
    let mut groups = hex::decode("000a");
    groups.extend(vector(&vector(&[0, 29].repeat(2049))));
    assert_eq!(
        tls::client_hello(&client(&groups)).unwrap_err().field,
        "tls_groups"
    );
}

#[derive(Default)]
struct Collect(Vec<Event>);
impl EventSink for Collect {
    fn run_id(&self) -> &str {
        "tls-records"
    }
    fn emit(&mut self, e: &Event) -> Result<u64> {
        self.0.push(e.clone());
        Ok(self.0.len() as u64)
    }
}

fn packets(data: &[u8], cut: usize) -> Vec<Vec<u8>> {
    let mut packets = vec![tcp(false, 100, 0, 2, &[])];
    if cut > 0 {
        packets.push(tcp(false, 101, 0, 0x18, &data[..cut]));
    }
    if cut < data.len() {
        packets.push(tcp(false, 101 + cut as u32, 0, 0x18, &data[cut..]));
    }
    packets
}

fn run(packets: &[Vec<u8>]) -> Vec<Event> {
    let config = StreamConfig {
        max_source_bytes: 65536,
        max_plugin_events: 64,
        max_event_bytes: 131072,
        window_packets: 64,
        ..Default::default()
    };
    let registry = Registry::builtins(&config).unwrap();
    let mut out = Collect::default();
    analyze_reader(capture(packets).as_slice(), config, &registry, &mut out).unwrap();
    assert_eq!(out.0.last().unwrap().kind(), EventKind::CaptureComplete);
    out.0
        .into_iter()
        .filter(|e| e.protocol.as_deref() == Some("tls"))
        .collect()
}

fn witness(e: &Event, packets: &[Vec<u8>]) -> Vec<u8> {
    let mut selected = vec![];
    for span in &e.evidence.spans {
        assert_eq!(span.start, selected.len());
        let packet = &packets[span.packet.frame as usize - 1];
        selected.extend_from_slice(
            &packet[span.packet_start..span.packet_start + span.end - span.start],
        );
    }
    assert_eq!(
        e.evidence.reconstructed_sha256,
        Some(sha256::digest(&selected))
    );
    selected
}

fn body(e: &Event) -> Value {
    json::document(e.data_json().encode())
}

fn hellos(events: &[Event]) -> Vec<&Event> {
    events
        .iter()
        .filter(|e| e.kind() == EventKind::Message && body(e).has("handshake"))
        .collect()
}

#[test]
fn every_tcp_cut_recovers_the_hello_across_three_record_payloads() {
    for (kind, hello, expected) in [
        (1, offer(), "client_hello"),
        (2, selection(), "server_hello"),
    ] {
        let message = handshake(kind, &hello);
        let records = [
            record(22, &message[..2]),
            record(22, &message[2..65]),
            record(22, &message[65..]),
        ];
        let data = records.concat();
        for cut in 1..data.len() {
            let packets = packets(&data, cut);
            let events = run(&packets);
            assert_eq!(events.len(), 4, "cut {cut}");
            let messages = hellos(&events);
            assert_eq!(messages.len(), 1);
            let e = messages[0];
            assert_eq!(e.status, EvidenceStatus::Candidate);
            assert!(e.stream_range.is_none());
            assert_eq!(witness(e, &packets), message);
            let fields = body(e);
            assert_eq!(fields.str_at("handshake"), expected);
            assert_eq!(fields.dec_at("legacy_version_range.start"), 4);
            if kind == 1 {
                assert_eq!(fields.dec_at("extensions[1].wire_range.start"), 59);
                assert_eq!(fields.dec_at("extensions[1].wire_range.end"), 80);
                assert_eq!(fields.str_at("sni[0].text"), "example.test");
            } else {
                assert_eq!(fields.dec_at("cipher_suite_range.start"), 43);
                assert_eq!(fields.u64_at("selected_version"), 0x0304);
            }
            let mut at = 0;
            for (e, raw) in events
                .iter()
                .filter(|e| e.stream_range.is_some())
                .zip(&records)
            {
                assert_eq!(e.stream_range, Some((at, at + raw.len() as i64)));
                assert_eq!(witness(e, &packets), *raw);
                at += raw.len() as i64;
            }
            assert_eq!(at, data.len() as i64);
        }
    }
}

#[test]
fn coalesced_handshake_errors_keep_their_own_bytes_and_leave_the_next_message_intact() {
    let bad = handshake(1, &client(&hex::decode("000a 0003 0001 00")));
    let unknown = handshake(11, b"HIDE");
    let good = handshake(1, &offer());
    let data = record(22, &[unknown, bad.clone(), good.clone()].concat());
    let packets = packets(&data, 17);
    let events = run(&packets);
    let issue = events
        .iter()
        .find(|e| e.kind() == EventKind::ProtocolIssue)
        .unwrap();
    assert_eq!(body(issue).str_at("error.field"), "tls_groups");
    assert_eq!(witness(issue, &packets), bad);
    let messages = hellos(&events);
    assert_eq!(messages.len(), 1);
    assert_eq!(witness(messages[0], &packets), good);
}

#[test]
fn protected_handshake_like_bytes_are_never_parsed_after_a_visible_cut() {
    let apparent = record(22, &handshake(1, &offer()));
    for cut in [record(20, &[1]), record(23, b"HIDE")] {
        let events = run(&packets(&[cut, apparent.clone()].concat(), 0));
        assert_eq!(events.len(), 2);
        assert!(hellos(&events).is_empty());
        assert!(events.iter().all(|e| !body(e).bool_at("decrypted")));
    }
    let data = [
        record(22, &handshake(2, &retry())),
        record(22, &handshake(2, &selection())),
        apparent,
    ]
    .concat();
    let events = run(&packets(&data, 0));
    let messages = hellos(&events);
    assert_eq!(messages.len(), 2);
    assert_eq!(body(messages[0]).str_at("handshake"), "hello_retry_request");
    assert_eq!(body(messages[1]).str_at("handshake"), "server_hello");
}

#[test]
fn interrupted_or_unfinished_handshakes_are_visible_without_splicing() {
    let message = handshake(1, &offer());
    let fragment = record(22, &message[..25]);
    for (tail, reason) in [
        (vec![], "incomplete_handshake_at_gap_or_window_end"),
        (
            [record(21, &[1, 0]), record(22, &message[25..])].concat(),
            "non_handshake_record_interrupts_incomplete_handshake",
        ),
    ] {
        let packets = packets(&[fragment.clone(), tail].concat(), 0);
        let events = run(&packets);
        assert!(hellos(&events).is_empty());
        let issue = events
            .iter()
            .find(|e| e.kind() == EventKind::ProtocolIssue)
            .unwrap();
        assert_eq!(body(issue).str_at("reason"), reason);
        assert_eq!(witness(issue, &packets), message[..25]);
    }
}

#[test]
fn record_and_handshake_size_failures_stay_local_to_the_observed_bytes() {
    for data in [vec![], vec![0; 16385]] {
        let raw = record(22, &data);
        let events = run(&packets(&raw, 0));
        let issue = events
            .iter()
            .find(|e| e.kind() == EventKind::ProtocolIssue)
            .unwrap();
        assert_eq!(body(issue).str_at("error.field"), "tls_plaintext_length");
        assert!(hellos(&events).is_empty());
    }
    let oversized = [1, 0xff, 0xff, 0xff];
    let mut data = handshake(11, b"HIDE");
    data.extend(oversized);
    let packets = packets(&record(22, &data), 0);
    let events = run(&packets);
    let issue = events
        .iter()
        .find(|e| e.kind() == EventKind::ProtocolIssue)
        .unwrap();
    assert_eq!(
        body(issue).str_at("reason"),
        "handshake_exceeds_plugin_bytes"
    );
    assert_eq!(witness(issue, &packets), oversized);
}
