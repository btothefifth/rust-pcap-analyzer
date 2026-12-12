//! Product link decoders run on the bytes each packet event carries; the
//! product sink has no source handle and never reads the capture again.
#![cfg(feature = "industrial")]
use pcap_evidence_core::{json::Json, sha256, ErrorCode, Result};
use pcap_evidence_product::{output::ProductSink, registry};
use pcap_evidence_stream::{
    analyze_reader, CapturedPacket, Event, EventKind, EventSink, EvidenceStatus, StreamConfig,
};
use std::collections::BTreeMap;

/// Keeps every event and, per packet event id, the bytes it carried.
#[derive(Default)]
struct Tap {
    events: Vec<Event>,
    bytes: BTreeMap<u64, Vec<u8>>,
}
impl EventSink for Tap {
    fn run_id(&self) -> &str {
        "link-hook"
    }
    fn emit(&mut self, e: &Event) -> Result<u64> {
        self.events.push(e.clone());
        Ok(self.events.len() as u64)
    }
    fn emit_packet(&mut self, e: &Event, p: &CapturedPacket<'_>) -> Result<u64> {
        let id = self.emit(e)?;
        assert_eq!(*p.sha256(), sha256::digest(p.data()));
        p.check(e).unwrap();
        self.bytes.insert(id, p.data().to_vec());
        Ok(id)
    }
}

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name),
    )
    .unwrap()
}

fn product(source: &[u8]) -> Tap {
    let config = StreamConfig {
        max_detectors: 64,
        ..StreamConfig::default()
    };
    let registry = registry::registry(&config, "ics-full").unwrap();
    let mut tap = Tap::default();
    {
        let mut sink = ProductSink {
            inner: &mut tap,
            packets: 0,
            maximum: u64::MAX,
            profile: "ics-full".into(),
            emitted: 0,
        };
        // An in-memory reader: there is no file the sink could re-read.
        analyze_reader(source, config, &registry, &mut sink).unwrap();
    }
    tap
}

#[test]
fn link_decoders_see_the_packet_bytes_the_stream_read() {
    for (name, protocol) in [
        ("goose.pcap", "goose"),
        #[cfg(feature = "standard")]
        ("lldp.pcap", "lldp"),
        ("bacnet_mstp.pcap", "bacnet_mstp"),
        ("sampled_values.pcap", "sampled_values"),
    ] {
        let source = fixture(name);
        let tap = product(&source);
        let mut seen = 0;
        for (index, event) in tap.events.iter().enumerate() {
            if event.protocol.as_deref() != Some(protocol) || event.related_events.is_empty() {
                continue;
            }
            seen += 1;
            let packet = event.related_events[0];
            // The supplementary event directly follows the packet event it decodes.
            assert_eq!(packet, index as u64, "{name}");
            assert_eq!(tap.events[index - 1].kind(), EventKind::Packet, "{name}");
            let bytes = &tap.bytes[&packet];
            assert_eq!(event.evidence.spans.len(), 1, "{name}");
            let span = &event.evidence.spans[0];
            assert_eq!(span.packet, tap.events[index - 1].evidence.packets[0]);
            let decoded = &bytes[span.packet_start..span.packet_start + span.end - span.start];
            assert_eq!(
                event.evidence.reconstructed_sha256,
                Some(sha256::digest(decoded)),
                "{name}"
            );
            // The decoded bytes are the capture's own bytes.
            assert!(source.windows(bytes.len()).any(|w| w == &bytes[..]));
        }
        assert!(seen > 0, "{name}: no {protocol} link decode");
    }
}

#[test]
fn a_packet_event_without_its_bytes_is_refused() {
    let mut tap = Tap::default();
    let mut sink = ProductSink {
        inner: &mut tap,
        packets: 0,
        maximum: u64::MAX,
        profile: "ics-full".into(),
        emitted: 0,
    };
    let packet = Event::open(EventKind::Packet, EvidenceStatus::Observed, Json::Null);
    let error = sink.emit(&packet).unwrap_err();
    assert_eq!(error.code, ErrorCode::Invariant);
    assert_eq!(error.field, "product_packet");
    assert_eq!(sink.emitted, 0);
    assert!(tap.events.is_empty());
}
