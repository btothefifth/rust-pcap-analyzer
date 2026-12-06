use crate::{malformed, Result};
use pcap_evidence::engine::Config;
use pcap_evidence_core::{json::Json, Limits};

/// Finite budgets on retained state, independent of total capture size.
/// Counts/bytes are logical limits, not an allocator/RSS reservation or sandbox.
#[derive(Clone, Debug)]
pub struct StreamConfig {
    pub base: Config,
    pub max_active_keys: usize,
    pub max_active_payload: usize,
    pub window_payload: usize,
    pub window_packets: usize,
    pub idle_frames: u64,
    pub max_tunnel_contexts: usize,
    pub max_tunnel_depth: usize,
    pub fragment_payload: usize,
    pub max_event_bytes: usize,
    pub max_plugin_bytes: usize,
    pub max_plugin_events: usize,
    pub max_detectors: usize,
    pub max_probe_bytes: usize,
    pub max_source_bytes: u64,
    pub include_payload: bool,
    pub allow_port_hints: bool,
}
impl Default for StreamConfig {
    fn default() -> Self {
        Self {
            // The stream engine decodes tunnels under its own options below.
            base: Config {
                tunnels: None,
                ..Config::default()
            },
            max_active_keys: 256,
            max_active_payload: 32 * 1024 * 1024,
            window_payload: 256 * 1024,
            window_packets: 2048,
            idle_frames: 100_000,
            max_tunnel_contexts: 32,
            max_tunnel_depth: 4,
            fragment_payload: 8 * 1024 * 1024,
            max_event_bytes: 8 * 1024 * 1024,
            max_plugin_bytes: 1024 * 1024,
            max_plugin_events: 4096,
            max_detectors: 16,
            max_probe_bytes: 4096,
            // SHA-256's standard bit-length field is u64. Do not wrap it.
            // AD-9: no default above 1 GiB; `--source-bytes` raises it.
            max_source_bytes: 1024 * 1024 * 1024,
            include_payload: false,
            allow_port_hints: false,
        }
    }
}
impl StreamConfig {
    pub fn validate(&self) -> Result<()> {
        self.base.validate()?;
        // The stream engine always decodes tunnels, under its own options.
        if self.base.tunnels.is_some() {
            return Err(malformed(
                "stream_limits",
                "set max_tunnel_depth and max_tunnel_contexts, not base.tunnels",
            ));
        }
        if usize::BITS < 64 {
            return Err(malformed(
                "platform",
                "large-capture mode requires a 64-bit target",
            ));
        }
        if [
            self.max_active_keys,
            self.max_active_payload,
            self.window_payload,
            self.window_packets,
            self.max_tunnel_contexts,
            self.max_tunnel_depth,
            self.fragment_payload,
            self.max_event_bytes,
            self.max_plugin_bytes,
            self.max_plugin_events,
            self.max_detectors,
            self.max_probe_bytes,
        ]
        .contains(&0)
            || self.idle_frames == 0
            || self.max_source_bytes == 0
        {
            return Err(malformed(
                "stream_limits",
                "all streaming limits must be positive",
            ));
        }
        if self.window_payload > self.max_active_payload
            || self.window_payload > self.base.limits.max_stream_span
            || self.window_packets > self.base.limits.max_segments_per_flow
            || self.max_source_bytes > u64::MAX / 8
            || self.max_tunnel_contexts > 256
            || self.max_tunnel_depth > 16
            || self.max_active_keys > 65_536
            || self.max_detectors > 64
            || self.max_probe_bytes > self.max_plugin_bytes
            || self.fragment_payload / self.max_tunnel_contexts < 65_535
            // Each context gets an equal share of the fragment sets; fewer sets
            // than contexts would round every share up and exceed the cap.
            || self.base.limits.max_fragment_sets < self.max_tunnel_contexts
        {
            return Err(malformed(
                "stream_limits",
                "inconsistent or excessive streaming budgets",
            ));
        }
        Ok(())
    }
    /// Container limits for the streaming reader. Two base limits are
    /// replaced on purpose: the input-size limit is `max_source_bytes` (the
    /// one source budget a streaming run has), and the record count is not
    /// limited because records are released as they are read and their
    /// number is already bounded by the source size.
    pub fn reader_limits(&self) -> Limits {
        let mut l = self.base.limits.clone();
        l.max_input_bytes = self.max_source_bytes as usize;
        l.max_records = usize::MAX;
        l
    }
    pub fn tracker_limits(&self) -> Limits {
        let mut l = self.base.limits.clone();
        l.max_retained_payload = self.window_payload;
        l.max_segments_per_flow = self.window_packets;
        l.max_flows = self.window_packets.min(256);
        l
    }
    pub fn fragment_limits(&self) -> Limits {
        let mut l = self.base.limits.clone();
        l.max_retained_payload = self.fragment_payload / self.max_tunnel_contexts;
        // `validate` keeps this share at least one.
        l.max_fragment_sets = self.base.limits.max_fragment_sets / self.max_tunnel_contexts;
        l
    }
    /// Exact policy snapshot for deterministic replay, not a confidence claim.
    pub fn json(&self) -> Json {
        Json::object([
            ("max_active_keys", Json::int(self.max_active_keys)),
            ("max_active_payload", Json::int(self.max_active_payload)),
            ("window_payload", Json::int(self.window_payload)),
            ("window_packets", Json::int(self.window_packets)),
            ("idle_frames", Json::int(self.idle_frames)),
            ("max_tunnel_contexts", Json::int(self.max_tunnel_contexts)),
            ("max_tunnel_depth", Json::int(self.max_tunnel_depth)),
            ("fragment_payload", Json::int(self.fragment_payload)),
            ("max_event_bytes", Json::int(self.max_event_bytes)),
            ("max_plugin_bytes", Json::int(self.max_plugin_bytes)),
            ("max_plugin_events", Json::int(self.max_plugin_events)),
            ("max_detectors", Json::int(self.max_detectors)),
            ("max_probe_bytes", Json::int(self.max_probe_bytes)),
            ("max_source_bytes", Json::int(self.max_source_bytes)),
            ("include_payload", self.include_payload.into()),
            ("allow_port_hints", self.allow_port_hints.into()),
            ("parse_mode", self.base.parse_mode.as_str().into()),
            ("overlap", self.base.overlap_policy.as_str().into()),
            ("checksums", self.base.checksum_policy.as_str().into()),
            ("idle_timeout_ns", Json::int(self.base.idle_timeout_ns)),
            (
                "dnp3_ports",
                Json::array(self.base.dnp3_ports.iter().copied().map(Json::from)),
            ),
            (
                "modbus_ports",
                Json::array(self.base.modbus_ports.iter().copied().map(Json::from)),
            ),
            (
                "iec104_ports",
                Json::array(self.base.iec104_ports.iter().copied().map(Json::from)),
            ),
            (
                "container_limits",
                Json::object([
                    (
                        "max_block_bytes",
                        Json::int(self.base.limits.max_block_bytes),
                    ),
                    (
                        "max_packet_bytes",
                        Json::int(self.base.limits.max_packet_bytes),
                    ),
                    ("max_interfaces", Json::int(self.base.limits.max_interfaces)),
                    ("max_options", Json::int(self.base.limits.max_options)),
                    (
                        "max_stream_span",
                        Json::int(self.base.limits.max_stream_span),
                    ),
                    (
                        "max_fragment_sets",
                        Json::int(self.base.limits.max_fragment_sets),
                    ),
                    (
                        "max_fragments_per_set",
                        Json::int(self.base.limits.max_fragments_per_set),
                    ),
                    (
                        "fragment_frame_lifetime",
                        Json::int(self.base.limits.fragment_frame_lifetime),
                    ),
                    (
                        "max_protocol_messages",
                        Json::int(self.base.limits.max_protocol_messages),
                    ),
                    (
                        "max_application_bytes",
                        Json::int(self.base.limits.max_application_bytes),
                    ),
                    (
                        "max_correlation_checks",
                        Json::int(self.base.limits.max_correlation_checks),
                    ),
                ]),
            ),
        ])
    }
}
