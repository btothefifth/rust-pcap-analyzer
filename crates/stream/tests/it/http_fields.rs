//! Small independent RFC 9112 wire examples. CRLF and octet counts are literal.
use pcap_evidence_protocols::http::{self, Body, ResponseTo};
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

const FIXED: &[u8] = b"POST /up?key=QUERY HTTP/1.1\r\nHost: example.test\r\nContent-Length: 22, 022\r\nAuthorization: Bearer SECRET\r\n\r\nGET /FAKE HTTP/1.1\r\n\r\n";
const CHUNKED: &[u8] = b"PUT /next HTTP/1.1\r\nTransfer-Encoding: chunked\r\nCookie: SECRET\r\n\r\n4;key=\"HIDE\\\"\"\r\nBODY\r\n5\r\nTEST!\r\n00;last\r\nX-A: TAIL\r\nX-B: OK\r\n\r\n";
const LAST: &[u8] = b"GET /done HTTP/1.1\r\n\r\n";

fn read(b: &[u8]) -> http::Message<'_> {
    http::frame(b, ResponseTo::Unknown).unwrap().unwrap()
}
fn metadata(e: &Event) -> Value {
    json::document(e.data_json().encode())
}
fn omit(encoded: &str) {
    for marker in ["SECRET", "QUERY", "FAKE", "HIDE", "BODY", "TEST!", "TAIL"] {
        assert!(!encoded.contains(marker), "exported {marker}");
        assert!(!encoded.contains(&hex::encode(marker.as_bytes())));
    }
}

#[test]
fn length_fields_are_decimal_with_only_http_whitespace() {
    for value in ["5", "5, 05", "5\r\ncontent-length:\t5"] {
        let b = format!("POST / HTTP/1.1\r\nContent-Length: {value}\r\n\r\nABCDEA");
        let m = read(b.as_bytes());
        assert_eq!(m.body(), Body::Fixed(5));
        assert_eq!(m.wire_size(), b.len() - 1);
    }
    for bad in [
        "",
        ",",
        "5,",
        "+5",
        "-5",
        "5 5",
        "\u{a0}5",
        "18446744073709551616",
    ] {
        let b = format!("POST / HTTP/1.1\r\nContent-Length: {bad}\r\n\r\nABCDE");
        assert_eq!(http::header(b.as_bytes()).unwrap_err().field, "http");
    }
    let b = b"POST / HTTP/1.1\r\nContent-Length: 18446744073709551615\r\n\r\n";
    if usize::BITS == 64 {
        assert_eq!(read(b).body(), Body::Incomplete);
    }
}

#[test]
fn status_reason_and_field_syntax_are_checked_without_exporting_reason() {
    for b in [
        &b"HTTP/1.1 099 X\r\n\r\n"[..],
        b"HTTP/1.1 600 X\r\n\r\n",
        b"HTTP/1.1 200\r\n\r\n",
        b"HTTP/1.1 200 bad\nline\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost : a\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\n b\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\x7f\r\n\r\n",
    ] {
        assert!(http::header(b).is_err());
    }
    let response = read(b"HTTP/1.1 304 SECRET\xff\r\nContent-Length: 16\r\n\r\n");
    assert_eq!(response.body(), Body::None);
    omit(&response.json().encode());
}

#[test]
fn only_allowlisted_header_metadata_is_retained() {
    for target in [
        "http://user:SECRET@example.test/",
        "/path?key=SECRET",
        "/path;id=SECRET",
        "/path#SECRET",
    ] {
        let b = format!("GET {target} HTTP/1.1\r\nHost: user:SECRET@example.test\r\nProxy-Authorization: SECRET\r\nSet-Cookie: SECRET\r\nX-Private: SECRET\r\n\r\n");
        let (data, _) = protocols::http_header(b.as_bytes()).unwrap();
        omit(&data.encode());
        let data = json::document(data.encode());
        assert!(data.bool_at("start_line.target_redacted"));
        assert!(data.array_at("headers").is_empty());
    }
}

#[test]
fn every_incomplete_chunk_prefix_awaits_the_missing_octets() {
    for n in 0..CHUNKED.len() {
        let partial = http::frame(&CHUNKED[..n], ResponseTo::Unknown).unwrap();
        if n < 66 {
            assert!(partial.is_none());
        } else {
            assert_eq!(partial.unwrap().body(), Body::Incomplete);
        }
    }
    let Body::Chunked(info) = read(CHUNKED).body() else {
        panic!()
    };
    assert_eq!((info.wire_size, info.data_size, info.count), (63, 9, 2));
    assert_eq!((info.trailers_start, info.trailer_count), (41, 2));
    let chained = b"POST / HTTP/1.1\r\nTransfer-Encoding: gZip\r\nTransfer-Encoding: Chunked\r\n\r\nA ; tag = \"a;b\" ; more\r\n0123456789\r\n0\r\n\r\n";
    let Body::Chunked(info) = read(chained).body() else {
        panic!()
    };
    assert_eq!((info.data_size, info.trailer_count), (10, 0));
    assert_eq!(read(chained).wire_size(), chained.len());
}

fn chunks(b: &[u8]) -> Vec<u8> {
    [
        &b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
        b,
    ]
    .concat()
}

#[test]
fn chunk_numbers_extensions_terminators_and_framing_trailers_are_checked() {
    for b in [
        &b"\r\n"[..],
        b"0x0\r\n\r\n",
        b"-1\r\n",
        b"10000000000000000\r\n",
        b"ffffffffffffffff\r\n",
        b"1;\r\n",
        b"1;name=\r\n",
        b"1;name=\"x\\\"\r\n",
        b"1;k=\"x\x00\"\r\n",
        b"1\r\nxZZ",
        b"0\r\nContent-Length: 0\r\n\r\n",
        b"0\r\ntransfer-encoding: gzip\r\n\r\n",
        b"0\r\n bad: X\r\n\r\n",
        b"0\r\nHost: a\r\n\r\n",
    ] {
        assert!(
            http::frame(&chunks(b), ResponseTo::Unknown).is_err(),
            "{b:?}"
        );
    }
}

#[test]
fn the_count_and_line_caps_are_inclusive() {
    let many = b"1\r\nx\r\n".repeat(4096);
    assert!(matches!(
        read(&chunks(&[many.as_slice(), b"0\r\n\r\n"].concat())).body(),
        Body::Chunked(_)
    ));
    let fields = b"X: a\r\n".repeat(256);
    assert!(matches!(
        read(&chunks(&[&b"0\r\n"[..], &fields, b"\r\n"].concat())).body(),
        Body::Chunked(_)
    ));
    for (raw, field) in [
        ([many.as_slice(), b"1\r\nx\r\n"].concat(), "http_chunks"),
        (vec![b'0'; 8192], "http_chunk_line"),
        (
            b"1;long=abcdefghij\r\nx\r\n".repeat(3600),
            "http_chunk_lines",
        ),
        (
            [&b"0\r\n"[..], &fields, b"X: a\r\n\r\n"].concat(),
            "http_trailer_fields",
        ),
        (
            [&b"0\r\n"[..], &vec![b'A'; 65536]].concat(),
            "http_trailers",
        ),
    ] {
        assert_eq!(
            http::frame(&chunks(&raw), ResponseTo::Unknown)
                .unwrap_err()
                .field,
            field
        );
    }
}

#[test]
fn request_context_changes_response_framing() {
    // RFC 9112 §6.3. A response to HEAD can describe a length with no actual content.
    let header = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n";
    let data = [header.as_slice(), b"BODY", LAST].concat();
    for (context, body, stop) in [
        (ResponseTo::Unknown, Body::MissingMethod, true),
        (ResponseTo::Other, Body::Fixed(4), false),
        (ResponseTo::Head, Body::None, false),
        (ResponseTo::Connect, Body::None, true),
    ] {
        let m = http::frame(&data, context).unwrap().unwrap();
        assert_eq!(m.body(), body);
        assert_eq!(m.terminal(), stop);
        assert_eq!(
            m.wire_size(),
            header.len() + if body == Body::Fixed(4) { 4 } else { 0 }
        );
        omit(&m.json().encode());
    }
    let close = http::frame(b"HTTP/1.0 200 OK\r\n\r\nBODY", ResponseTo::Other)
        .unwrap()
        .unwrap();
    assert_eq!(close.body(), Body::CloseDelimited);
    let chunked = http::frame(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nBODY\r\n0\r\n\r\n",
        ResponseTo::Other,
    )
    .unwrap()
    .unwrap();
    assert!(matches!(chunked.body(), Body::Chunked(_)));
    omit(&chunked.json().encode());
}

#[derive(Default)]
struct Collect(Vec<Event>);
impl EventSink for Collect {
    fn run_id(&self) -> &str {
        "http-framing"
    }
    fn emit(&mut self, event: &Event) -> Result<u64> {
        self.0.push(event.clone());
        Ok(self.0.len() as u64)
    }
}

fn analyze(packets: &[Vec<u8>]) -> Vec<Event> {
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
        .filter(|e| e.protocol.as_deref() == Some("http1"))
        .collect()
}

fn run(b: &[u8]) -> Vec<Event> {
    analyze(&[tcp(false, 100, 0, 2, &[]), tcp(false, 101, 0, 0x18, b)])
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

#[test]
fn every_tcp_split_preserves_each_pipeline_message_and_its_exact_provenance() {
    let data = [FIXED, CHUNKED, LAST].concat();
    assert_eq!(data.len(), 279);
    for cut in 1..data.len() {
        let packets = [
            tcp(false, 100, 0, 2, &[]),
            tcp(false, 101, 0, 0x18, &data[..cut]),
            tcp(false, 101 + cut as u32, 0, 0x18, &data[cut..]),
        ];
        let events = analyze(&packets);
        assert_eq!(events.len(), 3, "cut {cut}");
        for (e, (bytes, range, kind, n)) in events.iter().zip([
            (FIXED, (0, 128), "content_length", 22),
            (CHUNKED, (128, 257), "chunked", 9),
            (LAST, (257, 279), "none", 0),
        ]) {
            assert_eq!(e.kind(), EventKind::Message);
            assert_eq!(e.status, EvidenceStatus::Candidate);
            assert_eq!(e.stream_range, Some(range));
            assert_eq!(witness(e, &packets), bytes);
            omit(&e.data_json().encode());
            let data = metadata(e);
            assert_eq!(data.str_at("body_framing"), kind);
            assert_eq!(data.dec_at("body_octets"), n);
            assert!(!data.bool_at("body_decoded"));
            assert_eq!(data.dec_at("body_wire_range.end"), bytes.len() as u64);
        }
        let first = metadata(&events[0]);
        assert_eq!(first.str_at("start_line.target"), "/up");
        assert_eq!(first.dec_at("header_range.end"), 106);
        assert_eq!(first.dec_at("headers[0].wire_range.start"), 29);
        let second = metadata(&events[1]);
        assert_eq!(second.dec_at("header_range.end"), 66);
        assert_eq!(second.dec_at("body_wire_range.start"), 66);
        assert_eq!(second.dec_at("chunk_count"), 2);
        assert_eq!(second.dec_at("trailer_count"), 2);
        assert_eq!(second.dec_at("trailer_range.start"), 107);
        assert_eq!(second.dec_at("trailer_range.end"), 129);
    }
}

fn check_terminal(b: &[u8], reason: &str, kind: &str) {
    let events = run(b);
    assert_eq!(events.len(), 2);
    let issue = events
        .iter()
        .find(|e| e.kind() == EventKind::ProtocolIssue)
        .unwrap();
    assert_eq!(metadata(issue).str_at("reason"), reason);
    let observation = events
        .iter()
        .find(|e| e.kind() == EventKind::Message)
        .unwrap();
    assert_eq!(observation.status, EvidenceStatus::Incomplete);
    let head = metadata(observation);
    assert_eq!(head.str_at("scope"), "header_only");
    assert_eq!(head.str_at("body_framing"), kind);
    assert_eq!(
        observation.stream_range,
        Some((0, head.dec_at("header_range.end") as i64))
    );
}

#[test]
fn conflicts_and_unhandled_codings_do_not_resynchronize() {
    for fields in [
        "Content-Length: 0,1",
        "Content-Length: 0\r\nContent-Length: 1",
        "Transfer-Encoding: chunked\r\nContent-Length: 0",
        "Transfer-Encoding: chunked,chunked",
        "Transfer-Encoding: chunked,gzip",
        "Transfer-Encoding: gzip",
        "Transfer-Encoding: unknown, chunked",
    ] {
        let header = format!("POST / HTTP/1.1\r\n{fields}\r\n\r\n");
        check_terminal(
            &[header.as_bytes(), LAST].concat(),
            "ambiguous_http_message_framing",
            "ambiguous",
        );
    }
    assert_eq!(
        read(b"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n").body(),
        Body::Ambiguous
    );
    assert_eq!(
        read(b"HTTP/1.1 204 Empty\r\nContent-Length: 4\r\n\r\n").body(),
        Body::Ambiguous
    );
}

#[test]
fn incomplete_and_invalid_bodies_stop_at_the_current_message() {
    for bytes in [&FIXED[..FIXED.len() - 1], &CHUNKED[..CHUNKED.len() - 1]] {
        check_terminal(
            bytes,
            "incomplete_http_body_at_gap_or_window_end",
            "incomplete",
        );
    }
    let bad = chunks(b"4\r\nBODYX\r\n");
    let events = run(&[LAST, &bad, LAST].concat());
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].kind(), EventKind::Message);
    assert_eq!(events[1].kind(), EventKind::ProtocolIssue);
    assert_eq!(
        metadata(&events[1]).str_at("error.field"),
        "http_chunk_data"
    );
    assert_eq!(
        events[1].evidence.reconstructed_sha256,
        Some(sha256::digest(&[bad.as_slice(), LAST].concat()))
    );
}

#[test]
fn direction_local_responses_stop_when_the_request_method_is_needed() {
    let first = b"HTTP/1.1 100 Continue\r\n\r\n";
    let second = b"HTTP/1.1 304 Cached\r\nContent-Length: 100\r\n\r\n";
    let third = b"HTTP/1.1 404 X\r\nContent-Length: 0\r\n\r\n";
    let events = run(&[first.as_slice(), second, third].concat());
    assert_eq!(events.len(), 3);
    for (e, status) in events.iter().zip(["100", "304", "404"]) {
        assert_eq!(metadata(e).str_at("start_line.status"), status);
        assert_eq!(e.status, EvidenceStatus::Candidate);
    }
    check_terminal(
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nBODYHTTP/1.1 200 OK\r\n\r\n",
        "http_response_method_unknown",
        "method_unknown",
    );
}

#[test]
fn switching_protocols_closing_and_connect_end_the_http_run() {
    for head in [
        &b"CONNECT example.test:443 HTTP/1.1\r\n\r\n"[..],
        b"GET / HTTP/1.1\r\nConnection: keep-alive, Close\r\n\r\n",
        b"GET / HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n",
        b"GET / HTTP/1.0\r\n\r\n",
        b"HTTP/1.1 101 Switching Protocols\r\n\r\n",
    ] {
        let events = run(&[head, LAST].concat());
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].stream_range, Some((0, head.len() as i64)));
        assert!(metadata(&events[0]).bool_at("terminal"));
    }
    let events = run(&[LAST, &b"HTTP/1.1 304 Cached\r\n\r\n"[..]].concat());
    assert_eq!(events.len(), 2);
    assert_eq!(
        metadata(&events[1]).str_at("reason"),
        "http_direction_changed"
    );
}
