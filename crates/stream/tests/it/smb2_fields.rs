//! Independent MS-SMB2 wire witnesses, including the stream event boundary.
use pcap_evidence_core::{sha256, ErrorCode};
use pcap_evidence_protocols::{smb2, Framer, Framing, ProbeInput, ProbeResult, ProbeTransport};
use pcap_evidence_stream::{
    analyze_reader, protocols, Event, EventKind, EventSink, Registry, Result, StreamConfig,
};
use pcap_evidence_testkit::{
    hex,
    json::{self, Value},
    tiny_capture::{capture, tcp},
};

fn header(command: u16, flags: u32, next: u32) -> Vec<u8> {
    let mut b = vec![0; 64];
    b[..6].copy_from_slice(b"\xfeSMB\x40\0");
    b[12..14].copy_from_slice(&command.to_le_bytes());
    b[16..20].copy_from_slice(&flags.to_le_bytes());
    b[20..24].copy_from_slice(&next.to_le_bytes());
    b
}

fn frame(b: &[u8]) -> Vec<u8> {
    let mut data = u32::try_from(b.len()).unwrap().to_be_bytes().to_vec();
    data.extend(b);
    data
}

fn report(b: &[u8]) -> Value {
    json::document(protocols::smb2(b).unwrap().encode())
}

#[test]
fn direct_tcp_framing_is_independent_of_port_and_coalescing() {
    let mut b = frame(&header(0, 0, 0));
    b.extend(frame(&header(5, 0, 0)));
    let probe = |prefix: &[u8], transport| {
        smb2::probe(&ProbeInput {
            transport,
            source_port: 1000,
            destination_port: 2000,
            prefix,
        })
    };
    assert_eq!(
        probe(&b[..8], ProbeTransport::Tcp),
        ProbeResult::structural("smb2", 8)
    );
    assert_eq!(probe(&b, ProbeTransport::Udp), ProbeResult::NoMatch);
    for cut in 0..68 {
        assert_eq!(
            smb2::TcpFramer.frame(&b[..cut]),
            Framing::NeedMore {
                minimum_total: if cut < 4 { 4 } else { 68 },
            }
        );
    }
    assert_eq!(smb2::TcpFramer.frame(&b), Framing::Unit { length: 68 });
    b[..4].copy_from_slice(&[0, 1, 2, 3]);
    assert_eq!(
        smb2::TcpFramer.frame(&b),
        Framing::NeedMore {
            minimum_total: 0x010203 + 4
        }
    );
    for invalid in [[1, 0, 0, 64], [0, 0, 0, 3]] {
        b[..4].copy_from_slice(&invalid);
        assert!(matches!(smb2::TcpFramer.frame(&b), Framing::Invalid(_)));
        assert_eq!(probe(&b, ProbeTransport::Tcp), ProbeResult::NoMatch);
    }
}

#[test]
fn legacy_header_only_and_opaque_transforms() {
    let b = header(0, 0, 0);
    let m = report(&b);
    assert_eq!(m.str_at("scope"), "first_smb2_header_only");
    assert_eq!(m.str_at("message_id"), "0");
    assert_eq!(m.str_at("session_id"), "0");
    assert!(!m.bool_at("compound_tail_decoded"));
    assert!(!m.has("commands[0].negotiate"));
    for end in 0..64 {
        assert!(smb2::decode(&b[..end]).is_err());
    }
    for (id, size, kind) in [(0xfd, 52, "encrypted"), (0xfc, 16, "compressed")] {
        let mut opaque = vec![id, b'S', b'M', b'B'];
        opaque.resize(size, 0);
        assert!(smb2::decode(&opaque[..size - 1]).is_err());
        opaque.extend(&b);
        let r = report(&opaque);
        assert_eq!(r.str_at("transform"), kind);
        assert!(!r.bool_at("decrypted_or_decompressed"));
        assert!(!r.has("command"));
        assert!(smb2::decode(&opaque).unwrap().commands().is_empty());
    }
}

#[test]
fn headers_distinguish_requests_responses_and_async_targets() {
    let mut b = header(5, 8, 72);
    b[8..12].copy_from_slice(&[255; 4]);
    b[14] = 4;
    b[24..32].copy_from_slice(&u64::MAX.to_le_bytes());
    b[36..40].copy_from_slice(&42u32.to_le_bytes());
    b[40..48].copy_from_slice(&(1u64 << 60).to_le_bytes());
    b.extend(b"private!");
    b.extend(header(8, 4, 64));
    b.extend(header(0xbeef, 0, 0));
    let message = smb2::decode(&b).unwrap();
    assert_eq!(message.commands()[1].wire(), 72..136);
    let r = report(&b);
    assert!(r.bool_at("compound_tail_decoded"));
    assert!(r.bool_at("signed_flag"));
    assert!(!r.bool_at("response"));
    assert!(!r.has("status"));
    assert_eq!(r.str_at("message_id"), u64::MAX.to_string());
    assert_eq!(r.str_at("session_id"), "1152921504606846976");
    assert_eq!(r.u64_at("tree_id"), 42);
    assert_eq!(r.u64_at("credit_request"), 4);
    assert_eq!(r.str_at("commands[1].command_name"), "read");
    assert!(r.bool_at("commands[1].related_operations"));
    assert_eq!(r.dec_at("commands[2].start"), 136);
    assert_eq!(r.dec_at("commands[2].header_end"), 200);
    assert_eq!(r.str_at("commands[2].command_name"), "unknown");
    assert!(!message.json().encode().contains("private!"));

    let mut reply = header(8, 3, 0);
    reply[8..12].copy_from_slice(&0x103u32.to_le_bytes());
    reply[14] = 7;
    reply[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
    let r = report(&reply);
    assert!(r.bool_at("response"));
    assert_eq!(r.u64_at("status"), 0x103);
    assert_eq!(r.u64_at("credit_response"), 7);
    assert_eq!(r.str_at("async_id"), u64::MAX.to_string());
    assert!(!r.has("tree_id"));
}

#[test]
fn server_notifications_use_the_async_header() {
    let msg = report(&header(0x13, 3, 0));
    assert_eq!(msg.str_at("command_name"), "server_to_client_notification");
    assert_eq!(
        report(&header(0x13, 2, 0)).str_at("command_name"),
        "unknown"
    );
    assert_eq!(
        report(&header(0x13, 1, 0)).str_at("command_name"),
        "unknown"
    );
    assert_eq!(
        report(&header(0x14, 3, 0)).str_at("command_name"),
        "unknown"
    );
}

fn request() -> Vec<u8> {
    let mut b = header(0, 0, 0);
    b.extend(hex::decode("2400 0200 0300 0000 44000000"));
    b.extend([0; 16]);
    b.extend(hex::decode(
        "68000000 0200 0000 0202 1103
         feff 0100 00000000 aa 00000000000000
         fdff 0200 00000000 bbcc",
    ));
    b
}

#[test]
fn negotiate_contexts_and_dialects_keep_offsets_from_the_first_smb_byte() {
    let mut b = header(13, 0, 64);
    b.extend(request());
    let r = report(&b);
    let n = r.at("commands[1].negotiate");
    assert!(n.bool_at("signing_required"));
    assert_eq!(n.u64_at("capabilities"), 0x44);
    assert_eq!(n.u64_at("dialects[0]"), 0x0202);
    assert_eq!(n.u64_at("dialects[1]"), 0x0311);
    assert_eq!(n.dec_at("dialects_start"), 164);
    assert_eq!(n.dec_at("dialects_end"), 168);
    assert_eq!(n.u64_at("contexts[0].type"), 0xfffe);
    assert_eq!(n.dec_at("contexts[1].start"), 184);
    assert_eq!(n.dec_at("contexts[1].end"), 194);

    let mut b = request();
    for cut in 65..b.len() {
        assert!(smb2::decode(&b[..cut]).is_err(), "cut {cut}");
    }
    for offset in [96u32, 105, u32::MAX] {
        b[92..96].copy_from_slice(&offset.to_le_bytes());
        assert_eq!(smb2::decode(&b).unwrap_err().field, "smb2_contexts");
    }
    // The union is a client timestamp when 3.1.1 was not offered.
    b[102..104].copy_from_slice(&0x0210u16.to_le_bytes());
    assert!(smb2::decode(&b[..104]).is_ok());
}

#[test]
fn successful_reply_has_dialect_and_sizes_but_no_security_bytes() {
    let mut b = header(0, 1, 0);
    b.resize(128, 0);
    b[64..70].copy_from_slice(&hex::decode("4100 0100 1103"));
    b[70] = 1;
    b[88..104].copy_from_slice(&hex::decode("44000000 00000100 00000200 00000300"));
    b[120..128].copy_from_slice(&hex::decode("8000 0800 88000000"));
    b.extend(b"private!");
    b.extend(hex::decode("02ff 0000 00000000"));
    let encoded = protocols::smb2(&b).unwrap().encode();
    assert!(!encoded.contains("private!"));
    let value = json::document(encoded);
    let n = value.at("commands[0].negotiate");
    assert_eq!(n.u64_at("dialect_revision"), 0x0311);
    assert_eq!(n.u64_at("max_transact_size"), 65536);
    assert_eq!(n.u64_at("max_read_size"), 131072);
    assert_eq!(n.u64_at("max_write_size"), 196608);
    assert_eq!(n.u64_at("security_buffer_length"), 8);
    assert_eq!(n.dec_at("contexts[0].start"), 136);
    b[124] = 128;
    assert_eq!(smb2::decode(&b).unwrap_err().field, "smb2_contexts");
    b[68..70].copy_from_slice(&0x02ffu16.to_le_bytes());
    assert!(report(&b).bool_at("commands[0].negotiate.wildcard_revision"));
    for offset in [64, 137] {
        b[120] = offset;
        assert_eq!(smb2::decode(&b).unwrap_err().field, "smb2_security_buffer");
    }
    b[8..12].copy_from_slice(&0xc000_00bbu32.to_le_bytes());
    let error = report(&b);
    assert_eq!(error.u64_at("status"), 0xc000_00bb);
    assert!(!error.has("commands[0].negotiate"));
}

#[test]
fn invalid_chain_links_and_excessive_lists_cannot_yield_partial_results() {
    for next in [8, 63, 65, 72, 128, u32::MAX] {
        let mut b = header(13, 0, next);
        b.extend(header(13, 0, 0));
        assert_eq!(smb2::decode(&b).unwrap_err().field, "smb2_next_command");
    }
    let mut b = header(13, 0, 64).repeat(63);
    b.extend(header(13, 0, 0));
    assert_eq!(smb2::decode(&b).unwrap().commands().len(), 64);
    b[63 * 64 + 20] = 64;
    b.extend(header(13, 0, 0));
    let error = smb2::decode(&b).unwrap_err();
    assert_eq!(error.field, "smb2_commands");
    assert_eq!(error.code, ErrorCode::ProtocolFraming);

    let mut b = request();
    b[96] = 65;
    assert_eq!(smb2::decode(&b).unwrap_err().field, "smb2_contexts");
    for count in [0, 129] {
        b[66] = count;
        assert_eq!(smb2::decode(&b).unwrap_err().field, "smb2_dialects");
    }
    // The third dialect would consume the start of the next header.
    b[66] = 3;
    b[20] = 104;
    b.truncate(104);
    b.extend(header(13, 0, 0));
    assert_eq!(smb2::decode(&b).unwrap_err().field, "smb2_dialects");
}

#[derive(Default)]
struct Collect(Vec<Event>);
impl EventSink for Collect {
    fn run_id(&self) -> &str {
        "smb2-wire"
    }
    fn emit(&mut self, e: &Event) -> Result<u64> {
        self.0.push(e.clone());
        Ok(self.0.len() as u64)
    }
}

#[test]
fn malformed_compound_is_local_to_its_frame_across_a_split_tcp_prefix() {
    let mut bad = header(13, 0, 64);
    bad.extend([0; 64]);
    let good = request();
    let mut data = frame(&bad);
    data.extend(frame(&good));
    let packets = [
        tcp(false, 100, 0, 2, &[]),
        tcp(false, 101, 0, 0x18, &data[..2]),
        tcp(false, 103, 0, 0x18, &data[2..181]),
        tcp(false, 282, 0, 0x18, &data[181..]),
    ];
    let config = StreamConfig {
        max_probe_bytes: 8,
        max_source_bytes: 65536,
        max_plugin_events: 64,
        max_event_bytes: 131072,
        window_packets: 256,
        ..Default::default()
    };
    let registry = Registry::builtins(&config).unwrap();
    let mut out = Collect::default();
    analyze_reader(capture(&packets).as_slice(), config, &registry, &mut out).unwrap();
    assert_eq!(out.0.last().unwrap().kind(), EventKind::CaptureComplete);
    let events: Vec<_> = out
        .0
        .iter()
        .filter(|e| e.protocol.as_deref() == Some("smb2"))
        .collect();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].kind(), EventKind::ProtocolIssue);
    assert_eq!(
        events[0].evidence.reconstructed_sha256,
        Some(sha256::digest(&bad))
    );
    assert_eq!(events[1].kind(), EventKind::Message);
    assert_eq!(events[1].stream_range, Some((136, 266)));
    assert_eq!(
        events[1].evidence.reconstructed_sha256,
        Some(sha256::digest(&good))
    );
    assert_eq!(
        json::document(events[1].data_json().encode()),
        report(&good)
    );
}
