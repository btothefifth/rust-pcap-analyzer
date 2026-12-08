//! A packet that claims more than a decoder's fixed bound is a protocol issue
//! about that message. It never aborts the run: configured run budgets are the
//! only limits that end a capture.
use pcap_evidence_stream::{analyze_reader, Event, EventKind, EventSink, Registry, Result};
use pcap_evidence_stream::{EvidenceStatus, StreamConfig};
use pcap_evidence_testkit::capture::{Pcap, LINKTYPE_ETHERNET};
use pcap_evidence_testkit::json::{self, Value};
use pcap_evidence_testkit::packet::{Ethernet, Ipv4, Tcp, Udp, ETHERTYPE_IPV4};

const CLIENT: [u8; 4] = [10, 0, 0, 1];
const SERVER: [u8; 4] = [10, 0, 0, 2];

#[derive(Default)]
struct Collect {
    events: Vec<Event>,
}
impl EventSink for Collect {
    fn run_id(&self) -> &str {
        "decoder-bounds"
    }
    fn emit(&mut self, e: &Event) -> Result<u64> {
        self.events.push(e.clone());
        Ok(self.events.len() as u64)
    }
}

fn frame(transport: u8, segment: &[u8]) -> Vec<u8> {
    Ethernet::new(ETHERTYPE_IPV4).frame(&Ipv4::new(CLIENT, SERVER, transport).packet(segment))
}

/// A client-to-server TCP stream: the opening SYN, then each payload as one
/// segment.
fn tcp_stream(port: u16, payloads: &[&[u8]]) -> Vec<Vec<u8>> {
    let mut tcp = Tcp::new(40000, port);
    tcp.sequence = 1000;
    tcp.flags = 0x02;
    let mut frames = vec![frame(6, &tcp.segment_ipv4(CLIENT, SERVER, &[]))];
    tcp.sequence += 1;
    tcp.flags = 0x18;
    for payload in payloads {
        frames.push(frame(6, &tcp.segment_ipv4(CLIENT, SERVER, payload)));
        tcp.sequence += u32::try_from(payload.len()).unwrap();
    }
    frames
}

fn udp_datagram(port: u16, payload: &[u8]) -> Vec<u8> {
    frame(
        17,
        &Udp::new(40000, port).datagram_ipv4(CLIENT, SERVER, payload),
    )
}

/// Runs the stream engine and requires a complete run: an analyzer error that
/// aborts the capture fails the test here.
fn complete_run(frames: &[Vec<u8>]) -> Vec<Event> {
    let capture = Pcap::new(LINKTYPE_ETHERNET)
        .packets(frames, |index| (1, u32::try_from(index).unwrap()))
        .bytes();
    let config = StreamConfig::default();
    let registry = Registry::builtins(&config).unwrap();
    let mut out = Collect::default();
    let result = analyze_reader(capture.as_slice(), config, &registry, &mut out);
    let kinds: Vec<_> = out.events.iter().map(|e| e.kind().as_str()).collect();
    assert!(
        result.is_ok(),
        "the run aborted with {:?}; events: {kinds:?}",
        result.err()
    );
    assert!(!kinds.contains(&EventKind::CaptureAborted.as_str()));
    assert_eq!(
        out.events.last().unwrap().kind(),
        EventKind::CaptureComplete
    );
    out.events
}

/// The data of the one issue `protocol` reported for an analyzer error on
/// `field`.
fn analyzer_issue(events: &[Event], protocol: &str, field: &str) -> Value {
    let issues: Vec<Value> = events
        .iter()
        .filter(|e| e.kind() == EventKind::ProtocolIssue && e.protocol.as_deref() == Some(protocol))
        .map(|e| json::document(e.data_json().encode()))
        .filter(|data| data.get("error.field").and_then(Value::as_str) == Some(field))
        .collect();
    assert_eq!(issues.len(), 1, "{protocol} issues on {field}: {issues:?}");
    let issue = issues.into_iter().next().unwrap();
    assert_eq!(issue.str_at("error.code"), "protocol_framing");
    issue
}

fn http_request(fields: usize, field_bytes: usize) -> Vec<u8> {
    let mut request = b"GET / HTTP/1.1\r\nHost: x\r\n".to_vec();
    for index in 0..fields {
        request.extend_from_slice(format!("X-{index}: ").as_bytes());
        request.extend(std::iter::repeat_n(b'v', field_bytes));
        request.extend_from_slice(b"\r\n");
    }
    request.extend_from_slice(b"\r\n");
    request
}

#[test]
fn an_http_request_over_the_field_bound_is_an_issue() {
    let events = complete_run(&tcp_stream(80, &[&http_request(300, 1)]));
    analyzer_issue(&events, "http1", "http_fields");
}

#[test]
fn an_http_header_over_the_byte_bound_is_an_issue() {
    let request = http_request(8, 9000);
    assert!(request.len() > 64 * 1024);
    let (first, rest) = request.split_at(request.len() / 2);
    let events = complete_run(&tcp_stream(80, &[first, rest]));
    analyzer_issue(&events, "http1", "http_header");
}

fn tls_client_hello(extensions: usize) -> Vec<u8> {
    let mut hello = vec![3, 3];
    hello.extend_from_slice(&[7; 32]);
    hello.push(0);
    hello.extend_from_slice(&[0, 2, 0x13, 0x01, 1, 0]);
    let vector: Vec<u8> = (0..extensions)
        .flat_map(|index| {
            let [high, low] = (0x1000 + u16::try_from(index).unwrap()).to_be_bytes();
            [high, low, 0, 0]
        })
        .collect();
    hello.extend_from_slice(&u16::try_from(vector.len()).unwrap().to_be_bytes());
    hello.extend_from_slice(&vector);
    let mut handshake = vec![1];
    handshake.extend_from_slice(&u32::try_from(hello.len()).unwrap().to_be_bytes()[1..]);
    handshake.extend_from_slice(&hello);
    let mut record = vec![22, 3, 1];
    record.extend_from_slice(&u16::try_from(handshake.len()).unwrap().to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

#[test]
fn a_tls_client_hello_over_the_extension_bound_is_an_issue() {
    let events = complete_run(&tcp_stream(443, &[&tls_client_hello(300)]));
    analyzer_issue(&events, "tls", "tls_extensions");
}

#[test]
fn an_smb_frame_longer_than_the_plugin_buffer_is_an_issue() {
    let mut segment = vec![0, 0xff, 0xff, 0xfe];
    segment.extend_from_slice(b"\xfeSMB");
    segment.resize(64, 0);
    let events = complete_run(&tcp_stream(445, &[&segment]));
    let issue = events
        .iter()
        .find(|e| e.kind() == EventKind::ProtocolIssue && e.protocol.as_deref() == Some("smb2"))
        .expect("an smb2 issue");
    // Only part of a frame too long to hold was seen.
    assert_eq!(issue.status, EvidenceStatus::Incomplete);
    assert_eq!(
        json::document(issue.data_json().encode()).str_at("reason"),
        "application_frame_exceeds_plugin_bytes"
    );
}

fn dns_query(id: u16, questions: u16) -> Vec<u8> {
    let mut message = id.to_be_bytes().to_vec();
    message.extend_from_slice(&[1, 0]);
    message.extend_from_slice(&questions.to_be_bytes());
    message.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for index in 0..questions {
        if index == 0 {
            for _ in 0..4 {
                message.push(49);
                message.extend(std::iter::repeat_n(b'a', 49));
            }
            message.push(0);
        } else {
            message.extend_from_slice(&[0xc0, 12]);
        }
        message.extend_from_slice(&[0, 1, 0, 1]);
    }
    message
}

#[test]
fn a_dns_query_whose_correlation_key_is_over_its_bound_is_an_issue() {
    let events = complete_run(&[udp_datagram(53, &dns_query(7, 12))]);
    analyzer_issue(&events, "dns", "correlation_hint");
}

#[test]
fn a_dns_message_over_the_record_bound_is_an_issue() {
    let valid = dns_query(1, 1);
    let mut oversized = dns_query(2, 1);
    oversized[4..6].copy_from_slice(&600u16.to_be_bytes());
    let framed = |message: &[u8]| {
        let mut framed = u16::try_from(message.len()).unwrap().to_be_bytes().to_vec();
        framed.extend_from_slice(message);
        framed
    };
    let events = complete_run(&tcp_stream(53, &[&framed(&valid), &framed(&oversized)]));
    analyzer_issue(&events, "dns", "dns_records");
}
