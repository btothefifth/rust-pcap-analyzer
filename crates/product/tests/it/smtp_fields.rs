//! In-memory witnesses for the greeting-only client and status-only server.
use super::bounded_events::analyze;
use pcap_evidence_core::ErrorCode;
use pcap_evidence_product::{
    output::EventFormat,
    protocols::{
        Protocol::{Ftp, Smtp},
        MAX_FRAME,
    },
    registry::FramingPlugin,
};
use pcap_evidence_protocols::{smtp::Direction, ProbeInput, ProbeResult, ProbeTransport};
use pcap_evidence_stream::ProtocolDetector;
use pcap_evidence_testkit::{
    hex, json,
    packet::{Ethernet, Ipv4, Tcp, ETHERTYPE_IPV4},
    sha256,
    tiny_capture::capture,
};

const BANNER: &[u8] = b"220 relay.invalid ESMTP private-marker\r\n";
const HELLO: &[u8] = b"eHlO client.invalid\r\n";
const REPLY: &[u8] = b"250-relay.invalid\r\n250-SIZE 1024\r\n250 private-marker\r\n";

fn omitted(bytes: &[u8]) {
    for marker in ["client.invalid", "relay.invalid", "private-marker"] {
        for needle in [marker.as_bytes(), hex::encode(marker.as_bytes()).as_bytes()] {
            assert!(!bytes.windows(needle.len()).any(|v| v == needle));
        }
    }
}

#[test]
fn only_selected_scalars_survive_with_their_wire_ranges() {
    let client = Smtp.decode(HELLO).unwrap();
    assert_eq!(client.fields.len(), 1);
    let command = &client.fields[0];
    assert_eq!(&HELLO[command.start..command.end], b"eHlO");
    let document = json::document(client.json().encode());
    assert_eq!(document.str_at("fields.command"), "EHLO");
    assert_eq!(document.str_at("support"), "metadata-only");
    assert_eq!(document.str_at("decoder_version"), "product-framing/2");
    assert!(!document.bool_at("endpoint_behavior_established"));
    assert!(!document.bool_at("payload_semantics_complete"));
    let server = Smtp.decode(&[REPLY, b"221\r\n"].concat()).unwrap();
    assert_eq!(server.consumed, REPLY.len());
    assert_eq!(server.fields.len(), 3);
    let document = json::document(server.json().encode());
    assert_eq!(document.str_at("fields.reply_code"), "250");
    assert_eq!(document.str_at("fields.reply_class"), "2");
    assert_eq!(document.dec_at("fields.reply_line_count"), 3);
    for (name, wire) in [
        ("reply_code", &REPLY[..3]),
        ("reply_class", &REPLY[..1]),
        ("reply_line_count", REPLY),
    ] {
        let f = server.fields.iter().find(|f| f.name == name).unwrap();
        assert_eq!(&REPLY[f.start..f.end], wire);
    }
    for wire in [HELLO, BANNER, REPLY, b"220-relay.invalid SMTP\r\n220\r\n"] {
        omitted(Smtp.decode(wire).unwrap().json().encode().as_bytes());
        for end in 0..wire.len() {
            assert_eq!(
                Smtp.decode(&wire[..end]).unwrap_err().code,
                ErrorCode::Truncated
            );
        }
    }
}

#[test]
fn detection_needs_direction_service_and_a_complete_opening() {
    let detect = |source_port, destination_port, transport, prefix: &[u8]| {
        FramingPlugin(Smtp).detect(&ProbeInput {
            source_port,
            destination_port,
            transport,
            prefix,
        })
    };
    use ProbeTransport::{Tcp, Udp};
    for port in [25, 587] {
        for (source, destination, wire) in [(port, 40000, BANNER), (40000, port, HELLO)] {
            for end in 0..wire.len() {
                assert!(matches!(detect(source, destination, Tcp, &wire[..end]),
                    ProbeResult::NeedMore {minimum_total} if minimum_total > end));
            }
            assert!(matches!(detect(source, destination, Tcp, wire),
                ProbeResult::Match { examined_bytes, .. } if examined_bytes == wire.len()));
            assert_eq!(detect(destination, source, Tcp, wire), ProbeResult::NoMatch);
            assert_eq!(detect(source, destination, Udp, wire), ProbeResult::NoMatch);
        }
        assert!(matches!(
            FramingPlugin(Ftp).detect(&ProbeInput {
                source_port: port,
                destination_port: 40000,
                transport: Tcp,
                prefix: BANNER,
            }),
            ProbeResult::Match { .. }
        ));
    }
    let ftp_only = ProbeInput {
        source_port: 25,
        destination_port: 40000,
        transport: Tcp,
        prefix: b"215 UNIX Type: L8\r\n",
    };
    assert_eq!(FramingPlugin(Smtp).detect(&ftp_only), ProbeResult::NoMatch);
    assert!(matches!(
        FramingPlugin(Ftp).detect(&ftp_only),
        ProbeResult::Match { .. }
    ));
    for port in [21, 465, 41000, 2525] {
        assert_eq!(detect(port, 40000, Tcp, BANNER), ProbeResult::NoMatch);
        assert_eq!(detect(40000, port, Tcp, HELLO), ProbeResult::NoMatch);
    }
    assert_eq!(detect(25, 587, Tcp, BANNER), ProbeResult::NoMatch);
    for wire in [
        REPLY,
        b"220 ftp.invalid FTP\r\n",
        b"220 relay.invalid\r\n",
        b"220 ready\r\n",
        b"220 relay.invalid ESMTPextra\r\n",
    ] {
        assert_eq!(detect(25, 40000, Tcp, wire), ProbeResult::NoMatch);
    }
}

#[test]
fn line_and_multiline_bounds_apply_before_resynchronization() {
    for wire in [
        "HELO \r\n",
        "EHLO extra words\r\n",
        "EHLO one..two\r\n",
        "HELO -bad\r\n",
        "EHLO client.invalid\n",
        "250 bad\0text\r\n",
        "250Xbad\r\n",
        "250 \r\n",
        "250-continued\r\n550 mixed\r\n",
        "250-continued\r\n bad\r\n",
    ] {
        assert_eq!(
            Smtp.decode(wire.as_bytes()).unwrap_err().code,
            ErrorCode::ProtocolFraming
        );
    }
    for n in [506, 507] {
        let wire = format!("250 {}\r\n", "x".repeat(n));
        assert_eq!(Smtp.decode(wire.as_bytes()).is_ok(), n == 506);
    }
    for n in [31, 32] {
        let wire = format!("{}250\r\n", "250-\r\n".repeat(n));
        assert_eq!(Smtp.decode(wire.as_bytes()).is_ok(), n == 31);
    }
    assert_eq!(
        Smtp.decode(&vec![b'x'; MAX_FRAME + 1]).unwrap_err().code,
        ErrorCode::LimitExceeded
    );
}

#[test]
fn a_direction_never_restarts_after_opaque_input() {
    for cut in ["DATA\r\n", "STARTTLS\r\n", "BDAT\r\n", "250\r\n", "x"] {
        let mut client = Direction::default();
        client.decode(HELLO).unwrap();
        assert!(client.decode(cut.as_bytes()).is_err());
        assert!(client.decode(HELLO).is_err());
    }
    for cut in [BANNER, HELLO, b"354\r\n", b"\x16\x03\x03"] {
        let mut server = Direction::default();
        server.decode(BANNER).unwrap();
        for end in 0..REPLY.len() {
            assert_eq!(
                server.decode(&REPLY[..end]).unwrap_err().code,
                ErrorCode::Truncated
            );
        }
        server.decode(REPLY).unwrap();
        assert!(server.decode(cut).is_err());
        assert!(server.decode(REPLY).is_err());
    }
}

fn segment(
    reverse: bool,
    sequence: u32,
    acknowledgment: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let client = [192, 0, 2, 1];
    let server = [192, 0, 2, 2];
    let (src, dst, ports) = if reverse {
        (server, client, Tcp::new(25, 40000))
    } else {
        (client, server, Tcp::new(40000, 25))
    };
    let tcp = Tcp {
        sequence,
        acknowledgment,
        flags,
        ..ports
    }
    .segment_ipv4(src, dst, payload);
    Ethernet::new(ETHERTYPE_IPV4).frame(&Ipv4::new(src, dst, 6).packet(&tcp))
}

#[test]
fn stream_reassembles_split_replies_and_stops_at_opaque_input() {
    let client = [HELLO, b"DATA\r\n", HELLO].concat();
    let server = [REPLY, b"354\r\n", REPLY].concat();
    let ack = 501 + BANNER.len() as u32;
    let sent = 101 + client.len() as u32;
    let source = capture(&[
        segment(false, 100, 0, 2, &[]),
        segment(true, 500, 101, 0x12, &[]),
        segment(false, 101, 501, 0x10, &[]),
        segment(true, 501, 101, 0x18, BANNER),
        segment(false, 101, ack, 0x18, &client),
        segment(true, ack, sent, 0x18, &server[..2]),
        segment(true, ack + 2, sent, 0x18, &server[2..]),
    ]);
    for profile in ["it-full", "ics-full"] {
        let output = analyze(&source, profile, EventFormat::Ndjson);
        omitted(&output);
        let rows = json::lines(output);
        let ftp = json::where_str(&rows, "event.data.protocol", "ftp");
        assert_eq!(
            ftp[0].str_at("event.evidence.reconstructed_sha256"),
            sha256::hex(BANNER)
        );
        assert_eq!(ftp[0].str_at("event.data.fields.reply_code"), "220");
        let messages = json::where_str(&rows, "event.data.protocol", "smtp");
        assert_eq!(messages.len(), 3);
        for (message, wire) in messages.iter().zip([BANNER, HELLO, REPLY]) {
            assert_eq!(
                message.str_at("event.evidence.reconstructed_sha256"),
                sha256::hex(wire)
            );
            assert_eq!(
                message.at("event.data"),
                &json::document(Smtp.decode(wire).unwrap().json().encode())
            );
        }
        let reply = messages[2].at("event");
        assert_eq!(reply.dec_at("stream_range.start"), BANNER.len() as u64);
        assert_eq!(reply.array_at("evidence.spans").len(), 2);
        assert_eq!(reply.dec_at("evidence.spans[0].end"), 2);
        #[cfg(feature = "binary")]
        omitted(&analyze(&source, profile, EventFormat::Tlv));
    }
}

#[test]
fn no_messages_from_midstream_or_after_a_gap() {
    for packets in [
        vec![segment(false, 101, 501, 0x18, HELLO)],
        vec![
            segment(false, 100, 0, 2, &[]),
            segment(false, 110, 0, 0x18, HELLO),
        ],
    ] {
        let rows = json::lines(analyze(&capture(&packets), "it-full", EventFormat::Ndjson));
        assert!(json::where_str(&rows, "event.data.protocol", "smtp").is_empty());
    }
}
