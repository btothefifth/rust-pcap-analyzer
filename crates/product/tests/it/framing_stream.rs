#![cfg(feature = "extensions")]
use pcap_evidence::protocol::{ProbeInput, ProbeResult, ProbeTransport};
use pcap_evidence_core::{
    provenance::{EvidenceBytes, PacketId},
    tcp::{StreamChunk, StreamResult},
    wire::Endpoint,
    Result,
};
use pcap_evidence_product::{
    protocols::Protocol,
    registry::{self, FramingPlugin},
};
use pcap_evidence_stream::{
    plugin::{
        AnalyzerLimits, AnalyzerPlugin, Context, Output, ProtocolDetector, RegistryOutput,
        StreamAnalyzer, StreamInput,
    },
    Event, EventKind, EventSink, Registry, StreamConfig,
};
use pcap_evidence_testkit::bgp::keepalive;
use pcap_evidence_testkit::json;
#[derive(Default)]
struct Events(Vec<Event>);
impl EventSink for Events {
    fn run_id(&self) -> &str {
        "framing-regression"
    }
    fn emit(&mut self, event: &Event) -> Result<u64> {
        self.0.push(event.clone());
        Ok(self.0.len() as u64)
    }
}
struct SplitPlugin {
    protocol: Protocol,
    width: usize,
}
impl ProtocolDetector for SplitPlugin {
    fn protocol(&self) -> &'static str {
        self.protocol.name()
    }
    fn detect(&self, input: &ProbeInput<'_>) -> ProbeResult {
        FramingPlugin(self.protocol).detect(input)
    }
}
impl AnalyzerPlugin for SplitPlugin {
    fn datagram(
        &self,
        _: AnalyzerLimits,
    ) -> Option<Box<dyn pcap_evidence_stream::plugin::DatagramAnalyzer>> {
        None
    }

    fn stream(&self, limits: AnalyzerLimits) -> Option<Box<dyn StreamAnalyzer>> {
        Some(Box::new(SplitAnalyzer {
            inner: FramingPlugin(self.protocol).stream(limits)?,
            width: self.width,
        }))
    }
}
struct SplitAnalyzer {
    inner: Box<dyn StreamAnalyzer>,
    width: usize,
}
impl StreamAnalyzer for SplitAnalyzer {
    fn push(&mut self, input: &StreamInput<'_>, output: &mut Output<'_>) -> Result<()> {
        for start in (0..input.bytes.len()).step_by(self.width) {
            let bytes = input
                .bytes
                .slice(start..(start + self.width).min(input.bytes.len()))?;
            self.inner.push(
                &StreamInput {
                    offset: input.offset + start as i64,
                    bytes: &bytes,
                    boundary_verified: input.boundary_verified,
                    start_anchored: input.start_anchored && start == 0,
                },
                output,
            )?;
        }
        Ok(())
    }
    fn gap(&mut self, reason: &str, output: &mut Output<'_>) -> Result<()> {
        self.inner.gap(reason, output)
    }
    fn finish(&mut self, output: &mut Output<'_>) -> Result<()> {
        self.inner.finish(output)
    }
    fn retained_bytes(&self) -> usize {
        self.inner.retained_bytes()
    }
}
fn run(raw: &[u8], piece: usize, profile: bool, buffer: usize, p: Protocol) -> Vec<Event> {
    try_run(raw, piece, profile, buffer, p).unwrap()
}
fn try_run(
    raw: &[u8],
    piece: usize,
    profile: bool,
    buffer: usize,
    p: Protocol,
) -> pcap_evidence_core::Result<Vec<Event>> {
    let config = StreamConfig {
        max_plugin_bytes: buffer,
        max_detectors: 64,
        ..StreamConfig::default()
    };
    let mut bytes = EvidenceBytes::default();
    for (i, part) in raw.chunks(piece).enumerate() {
        bytes
            .append(
                &EvidenceBytes::from_packet(
                    part,
                    PacketId {
                        capture: [9; 32],
                        frame: i as u64 + 1,
                        record_offset: i as u64 * 100,
                    },
                    54,
                ),
                raw.len(),
            )
            .unwrap();
    }
    let stream = StreamResult {
        base_sequence: Some(1),
        anchored: true,
        chunks: vec![StreamChunk { offset: 100, bytes }],
        gaps: vec![],
        conflicts: vec![],
        duplicate_observed_bytes: 0,
    };
    let context = Context {
        session: 7,
        window: 0,
        generation: Some(0),
        direction: 0,
        source: Endpoint {
            address: "192.0.2.1".parse().unwrap(),
            port: 40000,
        },
        destination: Endpoint {
            address: "192.0.2.2".parse().unwrap(),
            port: 179,
        },
        transport: ProbeTransport::Tcp,
        ambiguous: false,
        ambiguous_beyond_loss: false,
        competing_analyzers: false,
        untimed: false,
        acknowledgements: Default::default(),
        missing: None,
        transport_loss: false,
        goes_on: [false; 2],
        boundary_verified: true,
        anchored: true,
    };
    let registry = if profile {
        registry::registry(&config, "it-full").unwrap()
    } else {
        let mut r = Registry::new(1).unwrap();
        r.register(Box::new(SplitPlugin {
            protocol: p,
            width: piece,
        }))
        .unwrap();
        r
    };
    let mut events = Events::default();
    registry.stream(
        &context,
        &stream,
        &config,
        &mut RegistryOutput {
            sink: &mut events,
            records: &mut vec![],
            retained: &mut vec![],
            remaining: &mut 10000,
        },
    )?;
    Ok(events.0)
}
#[test]
fn coalesced_bgp_frames_preserve_offsets_and_packet_witnesses() {
    let raw = keepalive().repeat(2000);
    for (piece, profile) in [(raw.len(), false), (7, false), (raw.len(), true)] {
        let events = run(&raw, piece, profile, 1024 * 1024, Protocol::Bgp);
        let messages: Vec<_> = events
            .iter()
            .filter(|e| e.kind() == EventKind::Message && e.protocol.as_deref() == Some("bgp"))
            .collect();
        assert_eq!(messages.len(), 2000);
        for (i, e) in messages.iter().enumerate() {
            assert_eq!(
                e.stream_range,
                Some((100 + i as i64 * 19, 119 + i as i64 * 19))
            );
            let mut count = 0;
            for span in &e.evidence.spans {
                let start = (span.packet.frame as usize - 1) * piece + span.packet_start - 54;
                assert_eq!(start, i * 19 + span.start);
                count += span.end - span.start;
            }
            assert_eq!(count, 19);
        }
        assert!(!events
            .iter()
            .any(|e| e.data_json().encode().contains("plugin_work")));
    }
    // An exhausted plugin work budget fails the stream call; it is not an
    // issue event.
    assert_eq!(
        try_run(&raw, raw.len(), false, 1024, Protocol::Bgp)
            .unwrap_err()
            .field,
        "plugin_work"
    );
}
#[test]
fn coalesced_imap_numeric_reply_keeps_tagged_completion() {
    let events = run(
        b"* OK ready\r\n* 23 EXISTS\r\na047 OK done\r\n",
        4096,
        false,
        65536,
        Protocol::Imap,
    );
    let messages: Vec<_> = events
        .iter()
        .filter(|e| e.kind() == EventKind::Message)
        .collect();
    assert_eq!(messages.len(), 3);
    assert_eq!(messages[1].stream_range, Some((112, 125)));
    assert_eq!(messages[2].stream_range, Some((125, 139)));
}
#[test]
fn initial_telnet_detection_requires_command_evidence() {
    let probe = |bytes| ProbeInput {
        transport: ProbeTransport::Tcp,
        source_port: 23,
        destination_port: 179,
        prefix: bytes,
    };
    let bgp = keepalive();
    assert!(!matches!(
        FramingPlugin(Protocol::Telnet).detect(&probe(&bgp)),
        ProbeResult::Match { .. }
    ));
    assert!(matches!(
        FramingPlugin(Protocol::Telnet).detect(&probe(&[255, 251, 1])),
        ProbeResult::Match { .. }
    ));
    assert!(Protocol::Telnet.decode(&[255, 255]).is_ok());
}

#[test]
fn coalesced_frame_keeps_partial_and_malformed_tail_diagnostics() {
    let valid = keepalive();
    for tail in [vec![255; 18], vec![0; 19]] {
        let raw = [valid.clone(), tail.clone()].concat();
        let events = run(&raw, raw.len(), false, 65536, Protocol::Bgp);
        assert_eq!(
            events
                .iter()
                .filter(|e| e.kind() == EventKind::Message)
                .count(),
            1
        );
        let issues: Vec<_> = events
            .iter()
            .filter(|e| e.kind() == EventKind::ProtocolIssue)
            .collect();
        assert_eq!(issues.len(), 1);
        let spans = &issues[0].evidence.spans;
        assert_eq!(
            spans.iter().map(|s| s.end - s.start).sum::<usize>(),
            tail.len()
        );
        assert_eq!(spans[0].packet_start, 54 + 19);
    }
}

/// The one `analyzer_rejected` issue whose error names `field`, which must be
/// a framing finding about the message rather than an exhausted run budget.
fn framing_issue(events: &[Event], field: &str) -> json::Value {
    let issues: Vec<_> = events
        .iter()
        .filter(|e| e.kind() == EventKind::ProtocolIssue)
        .map(|e| json::document(e.data_json().encode()))
        .filter(|data| data.get("error.field").and_then(json::Value::as_str) == Some(field))
        .collect();
    assert_eq!(issues.len(), 1, "issues on {field}: {issues:?}");
    assert_eq!(issues[0].str_at("error.code"), "protocol_framing");
    issues.into_iter().next().unwrap()
}

#[test]
#[cfg(feature = "industrial")]
fn a_frame_over_a_decoder_bound_is_an_issue() {
    // An EtherNet/IP SendRRData header (command 0x6f, eight data bytes)
    // whose common packet format declares `items` items.
    let enip = |items: u16| {
        let mut frame = vec![0u8; 32];
        frame[0] = 0x6f;
        frame[2] = 8;
        frame[30..32].copy_from_slice(&items.to_le_bytes());
        frame
    };
    // Zero items decode; 65 exceed the decoder's bound of 64.
    let raw = [enip(0), enip(65)].concat();
    let events = run(&raw, raw.len(), false, 65536, Protocol::Enip);
    assert!(events.iter().any(|e| e.kind() == EventKind::Message));
    framing_issue(&events, "cpf_items");
}

#[test]
#[cfg(feature = "industrial-full")]
fn an_opcua_chunk_longer_than_a_frame_is_an_issue() {
    // A valid acknowledge, then a message header declaring a 65,537-byte chunk.
    let mut raw = b"ACKF".to_vec();
    for word in [28u32, 0, 65536, 65536, 0, 0] {
        raw.extend_from_slice(&word.to_le_bytes());
    }
    raw.extend_from_slice(b"MSGF");
    raw.extend_from_slice(&65_537u32.to_le_bytes());
    let events = run(&raw, raw.len(), false, 65536, Protocol::OpcUa);
    assert!(events.iter().any(|e| e.kind() == EventKind::Message));
    framing_issue(&events, "protocol_frame");
}

#[test]
fn a_text_line_that_never_ends_within_a_frame_is_an_issue() {
    let mut raw = b"220 ready\r\n".to_vec();
    raw.resize(raw.len() + 70_000, b'a');
    let events = run(&raw, 1400, false, 1024 * 1024, Protocol::Ftp);
    assert!(events.iter().any(|e| e.kind() == EventKind::Message));
    let issue = events
        .iter()
        .find(|e| e.kind() == EventKind::ProtocolIssue)
        .expect("an ftp issue");
    assert_eq!(
        json::document(issue.data_json().encode()).str_at("reason"),
        "application_frame_exceeds_plugin_bytes"
    );
}

#[test]
fn mqtt_frame_state_follows_connect_and_ranges_through_tcp_segmentation() {
    let mut wire = include_bytes!("../fixtures/mqtt.bin").to_vec();
    wire.extend(pcap_evidence_testkit::hex::decode(
        "32 09 0003 612f62 0001 7a7a 82 0a 0002 0005 612f2b2f23 01 c000",
    ));
    for piece in 1..=wire.len() {
        let events = run(&wire, piece, false, 65536, Protocol::Mqtt);
        let messages: Vec<_> = events
            .iter()
            .filter(|e| e.kind() == EventKind::Message)
            .collect();
        assert_eq!(messages.len(), 4, "{piece}");
        for (event, (start, end)) in messages.iter().zip([(0, 18), (18, 29), (29, 41), (41, 43)]) {
            assert_eq!(event.stream_range, Some((start + 100, end + 100)));
            let mut reconstructed = Vec::new();
            for span in &event.evidence.spans {
                let at = (span.packet.frame as usize - 1) * piece + span.packet_start - 54;
                reconstructed.extend_from_slice(&wire[at..at + span.end - span.start]);
            }
            assert_eq!(&reconstructed, &wire[start as usize..end as usize]);
        }
        let publish = json::document(messages[1].data_json().encode());
        assert_eq!(publish.str_at("fields.payload_bytes"), "2");
        let sub = json::document(messages[2].data_json().encode());
        assert_eq!(sub.u64_at("fields.topic_filters[0].options"), 1);
    }
    let mut malformed = wire.clone();
    malformed[36] = b'+';
    malformed[37] = b'+';
    assert!(run(&malformed, 3, true, 65536, Protocol::Mqtt)
        .iter()
        .any(|e| e.kind() == EventKind::ProtocolIssue && e.protocol.as_deref() == Some("mqtt")));
}

#[test]
#[cfg(feature = "industrial-full")]
fn generic_routing_bits_do_not_turn_a_quic_initial_into_a_fins_observation() {
    let wire = include_bytes!("../../research/fixtures/quic.valid.bin");
    let detect = |port| {
        FramingPlugin(Protocol::FinsUdp).detect(&ProbeInput {
            prefix: wire,
            source_port: 53324,
            destination_port: port,
            transport: ProbeTransport::Udp,
        })
    };
    assert_eq!(detect(443), ProbeResult::NoMatch);
    assert!(matches!(detect(9600), ProbeResult::Match { .. }));
}

#[test]
fn delimited_control_issue_preserves_the_next_message_and_witness() {
    use pcap_evidence_testkit::hex::decode as hex;
    for (protocol, first, next, key, value) in [
        (
            Protocol::Telnet,
            "fffa1f 003012 fff0",
            "fffa1f 00ffff 00ffff fff0",
            "fields.window_height",
            "255",
        ),
        (
            Protocol::Pptp,
            "000c0001 1a2b3c4d 00050000",
            "0010 0001 1a2b3c4d 0005 0000 80000003",
            "fields.echo_identifier",
            "2147483651",
        ),
    ] {
        let split = hex(first).len();
        let wire = [hex(first), hex(next)].concat();
        for piece in [1, wire.len()] {
            let events = run(&wire, piece, false, 65536, protocol);
            let rows: Vec<_> = events
                .iter()
                .filter(|e| e.kind() == EventKind::Message)
                .collect();
            assert_eq!(rows.len(), 2);
            for (event, (start, end)) in rows.iter().zip([(0, split), (split, wire.len())]) {
                assert_eq!(
                    event.stream_range,
                    Some((100 + start as i64, 100 + end as i64))
                );
                let mut reconstructed = Vec::new();
                for span in &event.evidence.spans {
                    let at = (span.packet.frame as usize - 1) * piece + span.packet_start - 54;
                    reconstructed.extend_from_slice(&wire[at..at + span.end - span.start]);
                }
                assert_eq!(reconstructed, wire[start..end]);
            }
            let first = json::document(rows[0].data_json().encode());
            assert_eq!(first.str_at("support"), "metadata-only");
            assert!(!first.has(key));
            let successor = json::document(rows[1].data_json().encode());
            assert_eq!(successor.str_at(key), value);
        }
    }
}
