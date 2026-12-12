//! Run one tiny in-memory capture through a named product profile.
use pcap_evidence_core::publish::ByteBudget;
use pcap_evidence_product::{
    output::{EventFormat, ProductSink},
    registry,
};
use pcap_evidence_stream::{analyze_reader, StreamConfig};

pub(super) fn analyze(source: &[u8], profile: &str, format: EventFormat) -> Vec<u8> {
    let config = StreamConfig {
        max_detectors: 64,
        max_source_bytes: 16 * 1024,
        window_packets: 16,
        max_plugin_events: 64,
        max_event_bytes: 65536,
        ..StreamConfig::default()
    };
    let registry = registry::registry(&config, profile).unwrap();
    let bytes = ByteBudget {
        inner: Vec::new(),
        remaining: 256 * 1024,
    };
    format
        .write(bytes, "synthetic".into(), config.max_event_bytes, |inner| {
            let mut sink = ProductSink {
                inner,
                packets: 0,
                maximum: 16,
                profile: profile.into(),
                emitted: 0,
            };
            analyze_reader(source, config, &registry, &mut sink)?;
            Ok(())
        })
        .unwrap()
        .inner
}
