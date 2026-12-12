//! Independent, in-memory SIP messages. The application fields omit private text.
use super::bounded_events::analyze;
use pcap_evidence_core::ErrorCode;
use pcap_evidence_product::{
    output::EventFormat,
    protocols::{Protocol::Sip, MAX_FRAME},
    registry::{signature, FramingPlugin},
};
use pcap_evidence_protocols::{it::sip_datagram, ProbeInput, ProbeResult, ProbeTransport};
use pcap_evidence_stream::ProtocolDetector;
use pcap_evidence_testkit::{
    hex, json,
    packet::{Ethernet, Ipv4, Udp, ETHERTYPE_IPV4},
    sha256,
    tiny_capture::{capture, tcp},
};

const REQUEST: &str = concat!(
    "INVITE sip:private-target@example.test SIP/2.0\r\n",
    "V \t: sip / 2.0 / tCp\tprivate-peer;branch=private-branch, SIP/2.0/TLS other\r\n",
    "Via: SIP/2.0/UDP next\r\n",
    "CsEq\t: 00042\t INVITE\t\r\n",
    "I :\tprivate-id@site\t \r\n",
    "From: private-origin\r\n",
    "Subject: private-subject\r\n",
    "L : 011 \r\n\r\n",
    "hidden-body",
);
const RESPONSE: &str = concat!(
    "SIP/2.0 180 private-phrase\r\n",
    "Call-ID: private-id@site\r\n",
    "CSeq: 2147483647 INVITE\r\n",
    "Content-Length: 0\r\n\r\n",
);
const START: &str = "OPTIONS sip:a SIP/2.0\r\n";

fn assert_omitted(bytes: &[u8]) {
    for marker in [
        "private-target",
        "private-peer",
        "private-branch",
        "private-id@site",
        "private-origin",
        "private-subject",
        "hidden-body",
        "private-phrase",
    ] {
        for text in [marker.as_bytes(), hex::encode(marker.as_bytes()).as_bytes()] {
            assert!(!bytes.windows(text.len()).any(|s| s == text), "{marker}");
        }
    }
}

#[test]
fn compact_and_full_headers_preserve_wire_ranges_without_cleartext_identifiers() {
    let d = Sip.decode(REQUEST.as_bytes()).unwrap();
    assert_eq!(d.consumed, REQUEST.len());
    let raw = d.json().encode();
    assert_omitted(raw.as_bytes());
    let v = json::document(raw);
    assert_eq!(v.str_at("decoder_version"), "product-framing/3");
    assert_eq!(v.str_at("support"), "implemented-partial");
    assert_eq!(v.str_at("fields.method"), "INVITE");
    assert_eq!(v.str_at("fields.via_transport"), "TCP");
    assert_eq!(v.dec_at("fields.cseq_number"), 42);
    assert_eq!(v.str_at("fields.cseq_method"), "INVITE");
    assert_eq!(v.dec_at("fields.header_count"), 7);
    assert_eq!(v.dec_at("fields.content_length"), 11);
    assert_eq!(v.dec_at("fields.body_length"), 11);
    assert_eq!(
        v.str_at("fields.call_id_sha256"),
        sha256::hex(b"private-id@site")
    );
    assert!(!v.bool_at("endpoint_behavior_established"));
    assert!(!v.bool_at("payload_semantics_complete"));
    for (name, wire) in [
        ("method", "INVITE"),
        ("via_transport", "tCp"),
        ("cseq_number", "00042"),
        ("cseq_method", "INVITE"),
        ("call_id_sha256", "private-id@site"),
        ("content_length", "011"),
        ("body_length", "hidden-body"),
    ] {
        let field = d.fields.iter().find(|f| f.name == name).unwrap();
        assert_eq!(&REQUEST[field.start..field.end], wire);
        if name == "cseq_method" {
            assert_eq!(field.start, REQUEST.rfind("INVITE").unwrap());
        }
    }
    let changed = REQUEST
        .replace("private-target", "another-target")
        .replace("hidden-body", "opaque-data");
    assert_eq!(Sip.decode(changed.as_bytes()).unwrap(), d);
    let response = Sip.decode(RESPONSE.as_bytes()).unwrap();
    let r = json::document(response.json().encode());
    assert_eq!(r.str_at("fields.status"), "180");
    assert!(!r.has("fields.method"));
    assert_eq!(r.dec_at("fields.cseq_number"), 2_147_483_647);
    assert_eq!(r.at("fields.call_id_sha256"), v.at("fields.call_id_sha256"));
    let status = response.fields.iter().find(|f| f.name == "status").unwrap();
    assert_eq!(&RESPONSE[status.start..status.end], "180");
    let body = response
        .fields
        .iter()
        .find(|f| f.name == "body_length")
        .unwrap();
    assert_eq!(body.start..body.end, RESPONSE.len()..RESPONSE.len());
}

#[test]
fn declared_and_implicit_lengths_respect_the_transport_boundary() {
    let unframed = format!("{START}CSeq: 0 OPTIONS\r\n\r\n{REQUEST}");
    assert_eq!(
        Sip.decode(unframed.as_bytes()).unwrap_err().code,
        ErrorCode::ProtocolFraming
    );
    let frame = sip_datagram(unframed.as_bytes()).unwrap();
    assert_eq!(frame.consumed, unframed.len());
    assert!(!frame.fields.iter().any(|f| f.name == "content_length"));
    let body = frame
        .fields
        .iter()
        .find(|f| f.name == "body_length")
        .unwrap();
    assert_eq!(&unframed[body.start..body.end], REQUEST);
    let joined = [REQUEST, RESPONSE].concat();
    assert_eq!(
        Sip.decode(joined.as_bytes()).unwrap(),
        Sip.decode(REQUEST.as_bytes()).unwrap()
    );
    assert_eq!(
        sip_datagram(joined.as_bytes()).unwrap(),
        sip_datagram(REQUEST.as_bytes()).unwrap()
    );
    for end in 0..REQUEST.len() {
        let prefix = &REQUEST.as_bytes()[..end];
        assert_eq!(Sip.decode(prefix).unwrap_err().code, ErrorCode::Truncated);
        assert_eq!(sip_datagram(prefix).unwrap_err().code, ErrorCode::Truncated);
    }
    let repeated = format!("{START}l: 00\r\nContent-Length: 0\r\n\r\n");
    let d = Sip.decode(repeated.as_bytes()).unwrap();
    assert!(d.issues.contains(&"sip_repeated_content_length"));
    let digits = d
        .fields
        .iter()
        .find(|f| f.name == "content_length")
        .unwrap();
    assert_eq!(&repeated[digits.start..digits.end], "00");
}

#[test]
fn reject_malformed_start_lines_and_selected_headers() {
    for line in [
        "OPTIONS  SIP/2.0",
        "OPTIONS sip:a b SIP/2.0",
        "OPTIONS sip:a\tb SIP/2.0",
        "OPTIONS sip: SIP/2.0",
        "OPTIONS <sip:a> SIP/2.0",
        "OPTIONS * HTTP/1.1",
        "SIP/2.0 099 no",
        "SIP/2.0 700 no",
        "SIP/2.0 2x0 no",
        "SIP/2.0 200",
    ] {
        let b = format!("{line}\r\nl: 0\r\n\r\n");
        assert!(!signature(Sip, b.as_bytes()));
        assert_eq!(
            Sip.decode(b.as_bytes()).unwrap_err().code,
            ErrorCode::ProtocolFraming
        );
    }
    for header in [
        "CSeq: -1 OPTIONS",
        "CSeq: +1 OPTIONS",
        "CSeq: 2147483648 OPTIONS",
        "CSeq: 1",
        "CSeq: 1 options",
        "CSeq: 1 INVITE",
        "CSeq: 1 OPTIONS extra",
        "CSeq: 1 OPTIONS\r\nCSeq: 1 OPTIONS",
        "Call-ID: ",
        "i: x@y@z",
        "i: x@",
        "Call-ID: private-id@site\r\ni: second",
        "i: private-id@site bad",
        "Via: SIP/2.0/UDP",
        "v: SIP/2.0/UDP ;x",
        "Via: HTTP/1.1/TCP host",
        "Content-Length: 1",
        "l: +0",
        "l: -0",
        "l: 0 0",
        "l: 0,0",
        "l: 9999999999999999999999999",
        "l: 65536",
        "X: \0",
        " folded: x",
    ] {
        let b = format!("{START}{header}\r\nl: 0\r\n\r\n");
        let error = Sip.decode(b.as_bytes()).unwrap_err();
        assert_eq!(error.code, ErrorCode::ProtocolFraming, "{header}");
        assert_omitted(error.to_string().as_bytes());
        assert_eq!(
            sip_datagram(b.as_bytes()).unwrap_err().code,
            ErrorCode::ProtocolFraming
        );
    }
}

#[test]
fn row_line_header_and_frame_limits_are_separate() {
    for n in [128, 129] {
        let b = format!("{START}{}l: 0\r\n\r\n", "X:\r\n".repeat(n - 1));
        assert_eq!(Sip.decode(b.as_bytes()).is_ok(), n == 128);
    }
    for n in [8192, 8193] {
        let b = format!("{START}X:{}\r\nl: 0\r\n\r\n", "a".repeat(n - 2));
        assert_eq!(Sip.decode(b.as_bytes()).is_ok(), n == 8192);
    }
    for n in [16_384, 16_385] {
        let prefix = format!("{START}l: 0\r\nX:{}\r\nY:", "x".repeat(8190));
        let b = format!("{prefix}{}\r\n\r\n", "y".repeat(n - prefix.len() - 4));
        assert_eq!(b.len(), n);
        assert_eq!(Sip.decode(b.as_bytes()).is_ok(), n == 16_384);
    }
    let length = MAX_FRAME - START.len() - "l: 00000\r\n\r\n".len();
    let mut wire = format!("{START}l: {length}\r\n\r\n").into_bytes();
    wire.extend(vec![0xff; length]);
    assert_eq!(Sip.decode(&wire).unwrap().consumed, MAX_FRAME);
    wire.push(0);
    assert_eq!(
        sip_datagram(&wire).unwrap_err().code,
        ErrorCode::LimitExceeded
    );
}

#[test]
fn detection_requires_a_start_line_and_checks_available_complete_headers() {
    use ProbeTransport::*;
    let detect = |transport, prefix: &[u8]| {
        FramingPlugin(Sip).detect(&ProbeInput {
            source_port: 5060,
            destination_port: 8000,
            transport,
            prefix,
        })
    };
    for t in [Tcp, Udp] {
        assert!(matches!(detect(t, b"OPT"), ProbeResult::NeedMore { .. }));
        assert_eq!(
            detect(t, b"OPTIONS * HTTP/1.1\r\n\r\n"),
            ProbeResult::NoMatch
        );
        assert_eq!(detect(t, b"\0\0\0\0"), ProbeResult::NoMatch);
        let wrong_method = format!("{START}CSeq: 42 BYE\r\nl: 0\r\n\r\n");
        assert_eq!(detect(t, wrong_method.as_bytes()), ProbeResult::NoMatch);
        let header = format!("{START}l: 5000\r\n\r\n");
        assert!(
            matches!(detect(t, header.as_bytes()), ProbeResult::Match { examined_bytes, .. } if examined_bytes == header.len())
        );
        let partial = format!("{START}X: {}", "x".repeat(4096));
        assert!(matches!(
            detect(t, &partial.as_bytes()[..4096]),
            ProbeResult::Match {
                examined_bytes: 4096,
                ..
            }
        ));
    }
    let no_length = format!("{START}CSeq: 0 OPTIONS\r\n\r\n");
    assert_eq!(detect(Tcp, no_length.as_bytes()), ProbeResult::NoMatch);
    assert!(matches!(
        detect(Udp, no_length.as_bytes()),
        ProbeResult::Match { .. }
    ));
}

#[test]
fn tcp_events_trace_a_split_header_and_a_coalesced_successor() {
    let split = REQUEST.find("00042").unwrap() + 2;
    let source = capture(&[
        tcp(false, 100, 0, 2, &[]),
        tcp(false, 101, 0, 0x18, &REQUEST.as_bytes()[..split]),
        tcp(
            false,
            101 + split as u32,
            0,
            0x18,
            &[&REQUEST.as_bytes()[split..], RESPONSE.as_bytes()].concat(),
        ),
    ]);
    for profile in ["it-full", "ics-full"] {
        let output = analyze(&source, profile, EventFormat::Ndjson);
        assert_omitted(&output);
        let rows = json::lines(output);
        let messages = json::where_str(&rows, "event.data.protocol", "sip");
        assert_eq!(messages.len(), 2);
        for (i, wire) in [REQUEST, RESPONSE].into_iter().enumerate() {
            let event = messages[i].at("event");
            let start = if i == 0 { 0 } else { REQUEST.len() };
            assert_eq!(event.dec_at("stream_range.start"), start as u64);
            assert_eq!(
                event.dec_at("stream_range.end"),
                (start + wire.len()) as u64
            );
            assert_eq!(
                event.str_at("evidence.reconstructed_sha256"),
                sha256::hex(wire.as_bytes())
            );
            assert_eq!(
                event.at("data"),
                &json::document(Sip.decode(wire.as_bytes()).unwrap().json().encode())
            );
        }
        let first = messages[0].at("event");
        let spans = first.array_at("evidence.spans");
        assert_eq!(spans.len(), 2);
        assert_eq!(spans[0].dec_at("end"), split as u64);
        let digits = json::where_str(first.array_at("data.field_ranges"), "name", "cseq_number")[0];
        assert_eq!(digits.dec_at("start"), (split - 2) as u64);
        assert_eq!(digits.dec_at("end"), (split + 3) as u64);
        assert_eq!(
            messages[1].dec_at("event.evidence.spans[0].packet_start"),
            (54 + REQUEST.len() - split) as u64
        );
        #[cfg(feature = "binary")]
        {
            let tlv = analyze(&source, profile, EventFormat::Tlv);
            assert_omitted(&tlv);
            assert!(tlv.windows(14).any(|s| s == b"call_id_sha256"));
        }
    }
}

fn packet(payload: &[u8]) -> Vec<u8> {
    let (src, dst) = ([192, 0, 2, 1], [192, 0, 2, 2]);
    let udp = Udp::new(12000, 12001).datagram_ipv4(src, dst, payload);
    Ethernet::new(ETHERTYPE_IPV4).frame(&Ipv4::new(src, dst, 17).packet(&udp))
}

#[test]
fn udp_events_distinguish_an_implicit_body_a_trailer_and_a_short_datagram() {
    let mut implicit = format!("{START}CSeq: 0 OPTIONS\r\n\r\n").into_bytes();
    implicit.extend([0xff; 4500]);
    let joined = [REQUEST, RESPONSE].concat();
    let source = capture(&[
        packet(&implicit),
        packet(joined.as_bytes()),
        packet(&REQUEST.as_bytes()[..REQUEST.len() - 1]),
    ]);
    let output = analyze(&source, "it-full", EventFormat::Ndjson);
    assert_omitted(&output);
    let rows = json::lines(output);
    let messages = json::where_str(&rows, "event.data.protocol", "sip");
    assert_eq!(messages.len(), 2);
    let first = messages[0].at("event");
    assert!(first.at("stream_range").is_null());
    assert_eq!(first.dec_at("data.fields.body_length"), 4500);
    assert!(!first.has("data.fields.content_length"));
    assert_eq!(
        first.str_at("evidence.reconstructed_sha256"),
        sha256::hex(&implicit)
    );
    assert_eq!(
        messages[1].str_at("event.evidence.reconstructed_sha256"),
        sha256::hex(REQUEST.as_bytes())
    );
    let trailers = json::where_str(
        &rows,
        "event.data.reason",
        "trailing_datagram_bytes_not_interpreted",
    );
    assert_eq!(trailers.len(), 1);
    assert_eq!(
        trailers[0].dec_at("event.evidence.spans[0].packet_start"),
        42 + REQUEST.len() as u64
    );
    assert_eq!(
        trailers[0].str_at("event.evidence.reconstructed_sha256"),
        sha256::hex(RESPONSE.as_bytes())
    );
    let rejected = json::where_str(&rows, "event.data.reason", "analyzer_rejected");
    assert!(rejected.iter().any(|r| r.str_at("event.protocol") == "sip"));
}

#[test]
fn leading_and_between_message_crlf_preserve_the_header_witnesses() {
    let prefix = "\r\n\r\n";
    let a = format!("{prefix}{REQUEST}");
    let b = format!("\r\n{RESPONSE}");
    let joined = format!("{a}{b}");
    let d = Sip.decode(joined.as_bytes()).unwrap();
    let method = d.fields.iter().find(|f| f.name == "method").unwrap();
    assert_eq!(&joined[method.start..method.end], "INVITE");
    assert_eq!(d.consumed, a.len());
    assert!(signature(Sip, joined.as_bytes()));
    assert!(sip_datagram(a.as_bytes()).is_err());
    let source = capture(&[
        tcp(false, 100, 0, 2, &[]),
        tcp(false, 101, 0, 0x18, joined.as_bytes()),
    ]);
    let rows = json::lines(analyze(&source, "it-full", EventFormat::Ndjson));
    let messages = json::where_str(&rows, "event.data.protocol", "sip");
    assert_eq!(messages.len(), 2);
    for (row, wire) in messages.iter().zip([&a, &b]) {
        assert_eq!(
            row.str_at("event.evidence.reconstructed_sha256"),
            sha256::hex(wire.as_bytes())
        );
    }
}
