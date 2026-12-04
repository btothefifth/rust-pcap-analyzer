//! Streaming input with bounded active tuple windows. A window is NOT a new TCP
//! connection claim. Eviction, budget rollover, ambiguity and incomplete state
//! are emitted; the engine never silently stitches across discarded history.
use crate::{
    config::StreamConfig,
    events::{CapturedPacket, Event, EventKind, EventSink, Evidence, EvidenceStatus},
    plugin::{Context, MessageRecord, Registry, RegistryOutput, Retained},
    Error, Result,
};
use pcap_evidence_core::{
    capture::{CaptureReader, RecordKind},
    json::Json,
    layers::TcpWitness,
    pipeline::{
        Arrival, Contexts, Decoder, Diagnostic, DiagnosticKind, EvictionPolicy, LayerWalk, Layered,
        LinkFrame, OnError, Overflow, Packet, PacketObserver, PacketStart, TransportMetadata,
        Transports, WalkConfig,
    },
    provenance::PacketId,
    reassembly::ReassemblyEvent,
    sha256::{self, Sha256},
    tcp::{Assignment, FlowResult, HeaderDisposition, TcpTracker},
    tunnel::TunnelHop,
    wire::{self, ChecksumPolicy, Endpoint, Scope, Transport},
};
use pcap_evidence_protocols::ProbeTransport;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;

#[derive(Clone, Debug, Default)]
pub struct Summary {
    pub source_bytes: u64,
    pub source_sha256: [u8; 32],
    pub records: u64,
    pub packets: u64,
    pub events: u64,
    pub degraded_events: u64,
    pub windows: u64,
    pub peak_active_keys: usize,
    pub peak_retained_tcp_payload: usize,
}
struct HashReader<R> {
    inner: R,
    hash: Sha256,
    bytes: u64,
    max: u64,
}
impl<R: Read> Read for HashReader<R> {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(b)?;
        self.bytes = self
            .bytes
            .checked_add(n as u64)
            .ok_or_else(|| std::io::Error::other("source byte counter overflow"))?;
        self.hash.update(&b[..n]);
        if self.bytes > self.max {
            return Err(std::io::Error::other("source byte limit exceeded"));
        }
        Ok(n)
    }
}
struct Meter<'a> {
    inner: &'a mut dyn EventSink,
    events: u64,
    degraded: u64,
}
impl EventSink for Meter<'_> {
    fn run_id(&self) -> &str {
        self.inner.run_id()
    }
    fn emit(&mut self, e: &Event) -> Result<u64> {
        let id = self.inner.emit(e)?;
        self.count(e)?;
        Ok(id)
    }
    fn emit_packet(&mut self, e: &Event, packet: &CapturedPacket<'_>) -> Result<u64> {
        let id = self.inner.emit_packet(e, packet)?;
        self.count(e)?;
        Ok(id)
    }
}
impl Meter<'_> {
    /// Counts one event the inner sink accepted. Events a sink adds below
    /// this meter are not counted.
    fn count(&mut self, e: &Event) -> Result<()> {
        self.events = self
            .events
            .checked_add(1)
            .ok_or_else(|| Error::limit("events"))?;
        if matches!(
            e.status,
            EvidenceStatus::Ambiguous
                | EvidenceStatus::Incomplete
                | EvidenceStatus::Rejected
                | EvidenceStatus::Unsupported
        ) {
            self.degraded = self
                .degraded
                .checked_add(1)
                .ok_or_else(|| Error::limit("diagnostics"))?;
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct Key {
    // The scope's tunnel path sorts where the separate path field used to.
    scope: Scope,
    transport: u8,
    a: Endpoint,
    b: Endpoint,
}
impl Key {
    fn new(scope: Scope, transport: u8, src: Endpoint, dst: Endpoint) -> (Self, u8) {
        let (a, b, d) = if src <= dst {
            (src, dst, 0)
        } else {
            (dst, src, 1)
        };
        (
            Self {
                scope,
                transport,
                a,
                b,
            },
            d,
        )
    }
    fn json(&self) -> Json {
        Json::object([
            ("source_ip", self.a.address.to_string().into()),
            ("source_port", self.a.port.into()),
            ("destination_ip", self.b.address.to_string().into()),
            ("destination_port", self.b.port.into()),
            (
                "transport",
                if self.transport == 6 { "tcp" } else { "udp" }.into(),
            ),
            ("section", self.scope.section.into()),
            ("interface", self.scope.interface.into()),
            (
                "link_interface",
                self.scope.link_interface.map_or(Json::Null, Json::from),
            ),
            (
                "vlans",
                Json::array(self.scope.vlans.iter().copied().map(Json::from)),
            ),
            (
                "tunnel_path",
                Json::array(self.scope.tunnel.v1_labels().into_iter().map(Json::from)),
            ),
        ])
    }
}
struct Active {
    key: Key,
    window: u64,
    tracker: Option<TcpTracker>,
    flow_ids: BTreeMap<usize, u64>,
    udp_id: Option<u64>,
    packet_refs: usize,
    // Pending fragments consume packet slots but cannot renew an idle window.
    last_frame: u64,
    last_ns: Option<i128>,
    messages: Vec<MessageRecord>,
    retained: Vec<Retained>,
    remaining: usize,
}
impl Active {
    fn payload(&self) -> usize {
        self.tracker
            .as_ref()
            .map_or(0, TcpTracker::retained_payload_bytes)
    }
}
fn prefix_tracker<'a>(
    active: &'a mut BTreeMap<Key, Active>,
    scope: &Scope,
    header: wire::TcpHeader,
) -> Option<&'a mut TcpTracker> {
    let (key, _) = Key::new(scope.clone(), 6, header.source, header.destination);
    active.get_mut(&key)?.tracker.as_mut()
}

#[derive(Clone, Copy)]
enum WindowInput<'a> {
    Tcp(&'a wire::TcpSegment),
    Udp,
    Header(wire::TcpHeader, HeaderDisposition),
}

/// The stream walk: layered decoding through at most `max_tunnel_depth`
/// tunnels, one reassembly context per tunnel path (the least recently used
/// is evicted, a failure resets its context), and TCP loss witnesses.
fn walk_config(c: &StreamConfig, namespace: [u8; 32]) -> WalkConfig {
    WalkConfig {
        capture: namespace,
        checksum_policy: c.base.checksum_policy,
        decoder: Decoder::Layered(Layered {
            max_tunnel_depth: c.max_tunnel_depth,
            max_scope_hops: None,
            rejected_tunnel_udp: true,
            transports: Transports::MetadataFirst,
        }),
        loss_witnesses: true,
        contexts: Contexts {
            limits: c.fragment_limits(),
            max: c.max_tunnel_contexts,
            overflow: Overflow::EvictOldest,
            fragments_only: false,
            on_error: OnError::Reset,
        },
    }
}

/// The stream's v1 reason and status for a diagnostic kind, or None for a
/// kind the stream does not report. Kinds only a history walk produces are
/// errors.
fn render(d: &Diagnostic) -> Result<Option<(String, EvidenceStatus)>> {
    use DiagnosticKind as K;
    use EvidenceStatus::{Incomplete, Rejected, Unsupported};
    let error = || {
        d.error
            .as_ref()
            .map(ToString::to_string)
            .ok_or_else(|| d.kind.unexpected())
    };
    let fixed = |reason: &str, status| Ok(Some((reason.to_owned(), status)));
    match d.kind {
        // Parity rows "diagnostic name: a packet without a timestamp" and "...
        // a timestamp that is not a whole number of nanoseconds": one name for both.
        K::TimestampAbsent | K::TimestampNotExact => {
            fixed("timestamp_absent_or_not_exact_nanoseconds", Incomplete)
        }
        K::SnaplenTruncated => fixed("snaplen_truncated_packet", Incomplete),
        K::LinkDecode | K::Normalization | K::TransportRejected => {
            Ok(Some((error()?, Unsupported)))
        }
        K::IpChecksumInvalid => fixed("invalid_ipv4_checksum_observed", Incomplete),
        // The invalid checksum was reported; the stream adds nothing for the refusal.
        K::IpChecksumRejected => Ok(None),
        K::FragmentContextEvicted => fixed("fragment_context_evicted", Incomplete),
        K::FragmentContextReset => Ok(Some((
            format!("fragment_context_reset:{}", error()?),
            Incomplete,
        ))),
        K::OuterUdpChecksumInvalid => fixed("invalid_outer_udp_checksum_observed", Incomplete),
        K::OuterUdpChecksumUnchecked => {
            fixed("unsupported_outer_udp_checksum_operands", Unsupported)
        }
        K::OuterUdpRejected | K::MetadataRejected => Ok(Some((error()?, Rejected))),
        K::TunnelDepthLimit => fixed("tunnel_depth_limit", Unsupported),
        K::TunnelRejected => Ok(Some((
            format!("tunnel_candidate_rejected:{}", error()?),
            Unsupported,
        ))),
        K::MetadataChecksumUnsupported | K::TcpChecksumUnchecked | K::UdpChecksumUnchecked => {
            fixed("unsupported_transport_checksum_operands", Unsupported)
        }
        K::MetadataChecksumRejected => fixed("unsupported_transport_checksum_operands", Rejected),
        K::TcpChecksumInvalid | K::UdpChecksumInvalid => {
            fixed("invalid_transport_checksum_observed", Incomplete)
        }
        K::FragmentIncomplete
        | K::TunnelScopeLimit
        | K::FragmentContextsReset
        | K::NotTcp
        | K::TransportNotTcp => Err(d.kind.unexpected()),
    }
}

/// Events for everything the walk observes, and the protocol analysis of
/// each window when it closes.
struct Emitter<'a> {
    c: &'a StreamConfig,
    registry: &'a Registry,
    sink: &'a mut dyn EventSink,
    next_session: u64,
}

/// The bounded active windows: the stream's eviction policy.
struct Windows<'a> {
    c: &'a StreamConfig,
    active: BTreeMap<Key, Active>,
    order: BTreeSet<(u64, Key)>,
    retained: usize,
    next_window: u64,
    windows: u64,
    peak_active_keys: usize,
    peak_retained_tcp_payload: usize,
}

impl<'a> Emitter<'a> {
    fn new(c: &'a StreamConfig, registry: &'a Registry, sink: &'a mut dyn EventSink) -> Self {
        Self {
            c,
            registry,
            sink,
            next_session: 0,
        }
    }

    fn session(&mut self) -> Result<u64> {
        self.next_session = self
            .next_session
            .checked_add(1)
            .ok_or_else(|| Error::limit("session_id"))?;
        Ok(self.next_session)
    }
    fn start_flow(&mut self, a: &Active, id: u64, basis: &'static str) -> Result<()> {
        let mut e = Event::new(
            EventKind::FlowStart,
            EvidenceStatus::Candidate,
            Json::object([
                ("key", a.key.json()),
                ("window_id", a.window.to_string().into()),
                ("identity_basis", basis.into()),
                ("new_physical_connection_claimed", false.into()),
                ("cross_window_history_retained", false.into()),
            ]),
        );
        e.session = Some(id);
        self.sink.emit(&e)?;
        Ok(())
    }
    fn fragment_notice(&mut self, code: &'static str, packets: Vec<PacketId>) -> Result<()> {
        let mut e = Event::new(
            EventKind::Diagnostic,
            EvidenceStatus::Incomplete,
            Json::object([("reason", code.into()), ("layer", "ip_fragments".into())]),
        );
        e.evidence = Evidence::packets(packets);
        self.sink.emit(&e)?;
        Ok(())
    }
    fn diagnostic(
        &mut self,
        reason: impl Into<String>,
        packets: Vec<PacketId>,
        status: EvidenceStatus,
    ) -> Result<()> {
        let reason: String = reason.into();
        let mut e = Event::new(
            EventKind::Diagnostic,
            status,
            Json::object([("reason", reason.into())]),
        );
        e.evidence = Evidence::packets(packets);
        self.sink.emit(&e)?;
        Ok(())
    }
    fn report(&mut self, kind: DiagnosticKind, packets: Vec<PacketId>) -> Result<()> {
        <Self as PacketObserver>::diagnostic(
            self,
            Diagnostic {
                kind,
                packets,
                frame: 0,
                error: None,
                fragment: None,
            },
        )
    }
    fn flow_streams(
        &mut self,
        id: u64,
        window: u64,
        flow: &FlowResult,
        messages: &mut Vec<MessageRecord>,
        retained: &mut Vec<Retained>,
        remaining: &mut usize,
    ) -> Result<()> {
        if !flow.outside_syn_span.is_empty() {
            let mut event = Event::new(
                EventKind::Diagnostic,
                EvidenceStatus::Observed,
                Json::object([
                    ("reason", "stream_position_outside_syn_span".into()),
                    ("window", window.into()),
                    ("generation", flow.generation.into()),
                ]),
            );
            event.session = Some(id);
            event.evidence = Evidence::packets(flow.outside_syn_span.clone());
            self.sink.emit(&event)?;
        }
        if let Some(packet) = flow.uncertain_payload {
            let mut event = Event::new(
                EventKind::Diagnostic,
                EvidenceStatus::Ambiguous,
                Json::object([
                    ("reason", "tcp_generation_payload_uncertain".into()),
                    ("window", window.into()),
                    ("generation", flow.generation.into()),
                ]),
            );
            event.session = Some(id);
            event.evidence = Evidence::packets(vec![packet]);
            self.sink.emit(&event)?;
        }
        let flow_ambiguous = !flow.reconstruction_errors.is_empty()
            || !flow.anomalies.is_empty()
            || flow
                .streams
                .iter()
                .flatten()
                .any(|stream| !stream.gaps.is_empty() || !stream.conflicts.is_empty());
        let mut protocol_inputs = Vec::new();
        for error in &flow.reconstruction_errors {
            self.diagnostic(
                format!("stream_reconstruction:{error}"),
                flow.packets.clone(),
                EvidenceStatus::Incomplete,
            )?;
        }
        for anomaly in &flow.anomalies {
            self.diagnostic(*anomaly, flow.packets.clone(), EvidenceStatus::Ambiguous)?;
        }
        for direction in 0..2 {
            let Some(stream) = &flow.streams[direction] else {
                continue;
            };
            for gap in &stream.gaps {
                let mut e = Event::new(
                    EventKind::StreamGap,
                    EvidenceStatus::Incomplete,
                    Json::object([("reason", gap.reason.into())]),
                );
                e.session = Some(id);
                e.direction = Some(direction as u8);
                e.stream_range = Some((gap.start, gap.end));
                self.sink.emit(&e)?;
            }
            for conflict in &stream.conflicts {
                let mut e = Event::new(
                    EventKind::StreamConflict,
                    EvidenceStatus::Ambiguous,
                    Json::object([("policy", self.c.base.overlap_policy.as_str().into())]),
                );
                e.session = Some(id);
                e.direction = Some(direction as u8);
                e.stream_range = Some((conflict.start, conflict.end));
                e.evidence = Evidence::packets(conflict.packets.clone());
                self.sink.emit(&e)?;
            }
            for chunk in &stream.chunks {
                let mut e = Event::new(
                    EventKind::StreamChunk,
                    EvidenceStatus::Candidate,
                    Json::object([
                        (
                            "base_sequence",
                            stream.base_sequence.map_or(Json::Null, Json::from),
                        ),
                        ("anchored_by_observed_syn", stream.anchored_by_syn.into()),
                        (
                            "payload_hex",
                            if self.c.include_payload {
                                sha256::hex(chunk.bytes.data()).into()
                            } else {
                                Json::Null
                            },
                        ),
                    ]),
                );
                e.session = Some(id);
                e.direction = Some(direction as u8);
                e.evidence = Evidence::bytes(&chunk.bytes);
                e.stream_range = Some((chunk.offset, chunk.offset + chunk.bytes.len() as i64));
                self.sink.emit(&e)?;
            }
            let (source, destination) = if direction == 0 {
                (flow.key.a, flow.key.b)
            } else {
                (flow.key.b, flow.key.a)
            };
            let ctx = Context {
                session: id,
                window,
                generation: Some(flow.generation),
                direction: direction as u8,
                source,
                destination,
                transport: ProbeTransport::Tcp,
                ambiguous: flow_ambiguous,
                boundary_verified: stream.anchored_by_syn
                    && stream.gaps.is_empty()
                    && stream.conflicts.is_empty()
                    && flow.reconstruction_errors.is_empty(),
            };
            protocol_inputs.push((ctx, stream));
        }
        let first_record = messages.len();
        let mut output = RegistryOutput {
            sink: self.sink,
            records: messages,
            retained,
            remaining,
        };
        self.registry
            .streams(&protocol_inputs, self.c, &mut output)?;
        if flow.uncertain_payload.is_some() {
            for r in &mut messages[first_record..] {
                if r.pairing.uncertain_payload_is_ambiguous() {
                    r.ambiguous = true;
                }
            }
        }
        Ok(())
    }
    /// Publish a closed window: its flows, its UDP session, its correlations
    /// and the boundary.
    fn close(&mut self, mut a: Active, flows: Vec<FlowResult>, reason: &'static str) -> Result<()> {
        for flow in flows {
            let id = if let Some(id) = a.flow_ids.get(&flow.id) {
                *id
            } else {
                let id = self.session()?;
                self.start_flow(&a, id, "unassigned_reconstruction_state")?;
                id
            };
            self.flow_streams(
                id,
                a.window,
                &flow,
                &mut a.messages,
                &mut a.retained,
                &mut a.remaining,
            )?;
            let mut e = Event::new(
                EventKind::FlowEnd,
                if flow.closed && flow.reconstruction_errors.is_empty() {
                    EvidenceStatus::Candidate
                } else {
                    EvidenceStatus::Incomplete
                },
                Json::object([
                    ("reason", reason.into()),
                    ("closed_observed", flow.closed.into()),
                    ("midstream", flow.midstream.into()),
                    ("window_id", a.window.to_string().into()),
                    ("local_generation", flow.generation.to_string().into()),
                    (
                        "first_timestamp_ns",
                        flow.first_ns.map_or(Json::Null, |n| n.to_string().into()),
                    ),
                    (
                        "last_timestamp_ns",
                        flow.last_ns.map_or(Json::Null, |n| n.to_string().into()),
                    ),
                ]),
            );
            e.session = Some(id);
            e.evidence = Evidence::packets(flow.packets);
            self.sink.emit(&e)?;
        }
        if let Some(id) = a.udp_id {
            let mut e = Event::new(
                EventKind::FlowEnd,
                EvidenceStatus::Candidate,
                Json::object([
                    ("reason", reason.into()),
                    ("window_id", a.window.to_string().into()),
                    ("transport", "udp".into()),
                ]),
            );
            e.session = Some(id);
            self.sink.emit(&e)?;
        }
        self.registry.correlate(
            &a.messages,
            self.sink,
            self.c.base.limits.max_correlation_checks,
        )?;
        self.registry.close_window(&a.retained, self.sink, self.c)?;
        let status = if reason == "eof" {
            EvidenceStatus::Observed
        } else {
            EvidenceStatus::Incomplete
        };
        self.sink.emit(&Event::new(
            EventKind::Boundary,
            status,
            Json::object([
                ("reason", reason.into()),
                ("window_id", a.window.to_string().into()),
                ("last_frame", a.last_frame.to_string().into()),
                ("cross_window_protocol_state_retained", false.into()),
                ("cross_window_retransmission_history_retained", false.into()),
                ("physical_connection_may_continue", true.into()),
            ]),
        ))?;
        Ok(())
    }
}

impl PacketObserver for Emitter<'_> {
    fn packet(&mut self, start: &PacketStart<'_>) -> Result<()> {
        let meta = start.packet.meta;
        let record_offset = start.packet.record_offset;
        let id = start.id;
        let exact = start.time;
        let raw_time = meta.timestamp.map_or(Json::Null, |t| {
            Json::object([
                ("ticks", t.ticks.to_string().into()),
                (
                    "resolution_code",
                    t.resolution.to_pcapng().map_or(Json::Null, Json::from),
                ),
                ("offset_seconds", t.offset_seconds.to_string().into()),
            ])
        });
        let data_offset = record_offset
            .checked_add(meta.data_offset as u64)
            .ok_or_else(|| Error::limit("packet_offset"))?;
        let digest = sha256::digest(start.packet.data);
        let mut p = Event::new(
            EventKind::Packet,
            EvidenceStatus::Observed,
            Json::object([
                ("frame", meta.frame.to_string().into()),
                ("record_offset", record_offset.to_string().into()),
                ("data_offset", data_offset.to_string().into()),
                ("captured_length", meta.captured_len.into()),
                ("original_length", meta.original_len.into()),
                ("link_type", meta.link_type.into()),
                ("section", meta.section.into()),
                ("interface", meta.interface.into()),
                (
                    "timestamp_ns",
                    exact.map_or(Json::Null, |n| n.to_string().into()),
                ),
                ("raw_timestamp", raw_time),
                ("packet_sha256", sha256::hex(&digest).into()),
                (
                    "warnings",
                    Json::array(
                        start
                            .packet
                            .warnings
                            .iter()
                            .map(|w| Json::from(w.code.to_owned())),
                    ),
                ),
                ("snaplen_truncated", start.snaplen_truncated().into()),
            ]),
        );
        p.evidence = Evidence::packets(vec![id]);
        self.sink.emit_packet(
            &p,
            &CapturedPacket {
                id,
                link_type: meta.link_type,
                data_offset,
                time: exact,
                data: start.packet.data,
                sha256: digest,
            },
        )?;
        if let Some(kind) = start.timestamp_diagnostic() {
            self.report(kind, vec![id])?;
        }
        if start.snaplen_truncated() {
            self.report(DiagnosticKind::SnaplenTruncated, vec![id])?;
        }
        Ok(())
    }

    fn diagnostic(&mut self, d: Diagnostic) -> Result<()> {
        if d.kind == DiagnosticKind::FragmentIncomplete {
            let code = d.fragment.ok_or_else(|| d.kind.unexpected())?;
            return self.fragment_notice(code, d.packets);
        }
        match render(&d)? {
            Some((reason, status)) => self.diagnostic(reason, d.packets, status),
            None => Ok(()),
        }
    }

    fn link_frame(&mut self, frame: LinkFrame<'_>) -> Result<()> {
        let mut e = Event::new(
            EventKind::Network,
            if frame.supported {
                EvidenceStatus::Observed
            } else {
                EvidenceStatus::Unsupported
            },
            frame.data,
        );
        e.protocol = Some(frame.protocol.into());
        e.evidence = Evidence::bytes(frame.bytes);
        self.sink.emit(&e)?;
        Ok(())
    }

    fn reassembled(&mut self, datagram: &wire::Datagram, packets: &[PacketId]) -> Result<()> {
        let mut e = Event::new(
            EventKind::Reassembled,
            EvidenceStatus::Candidate,
            Json::object([
                ("ip_protocol", datagram.protocol.into()),
                (
                    "tunnel_path",
                    Json::array(
                        datagram
                            .scope
                            .tunnel
                            .v1_labels()
                            .into_iter()
                            .map(Json::from),
                    ),
                ),
            ]),
        );
        e.evidence = Evidence::bytes(&datagram.payload);
        e.evidence.packets = packets.to_vec();
        self.sink.emit(&e)?;
        Ok(())
    }

    fn tunnel(&mut self, outer: &wire::Datagram, hop: &TunnelHop) -> Result<()> {
        let mut e = Event::new(
            EventKind::Network,
            EvidenceStatus::Candidate,
            Json::object([
                ("encapsulation", hop.v1_label().into()),
                ("source_ip", outer.source.to_string().into()),
                ("destination_ip", outer.destination.to_string().into()),
            ]),
        );
        e.evidence = Evidence::bytes(&outer.payload);
        self.sink.emit(&e)?;
        Ok(())
    }

    fn transport_metadata(&mut self, metadata: TransportMetadata<'_>) -> Result<()> {
        let status = if metadata.unchecked {
            EvidenceStatus::Unsupported
        } else if metadata.invalid && self.c.base.checksum_policy == ChecksumPolicy::RequireValid {
            EvidenceStatus::Rejected
        } else if metadata.invalid {
            EvidenceStatus::Incomplete
        } else {
            EvidenceStatus::Observed
        };
        let datagram = metadata.datagram;
        let mut e = Event::new(
            EventKind::Network,
            status,
            Json::object([
                ("source_ip", datagram.source.to_string().into()),
                ("destination_ip", datagram.destination.to_string().into()),
                ("metadata", metadata.data),
            ]),
        );
        e.protocol = Some(metadata.protocol.into());
        e.evidence = Evidence::bytes(&datagram.payload);
        self.sink.emit(&e)?;
        Ok(())
    }
}

impl<'a> Windows<'a> {
    fn new(c: &'a StreamConfig) -> Self {
        Self {
            c,
            active: BTreeMap::new(),
            order: BTreeSet::new(),
            retained: 0,
            next_window: 0,
            windows: 0,
            peak_active_keys: 0,
            peak_retained_tcp_payload: 0,
        }
    }

    fn create(&mut self, em: &mut Emitter<'_>, key: Key, frame: u64) -> Result<Active> {
        self.next_window = self
            .next_window
            .checked_add(1)
            .ok_or_else(|| Error::limit("window_id"))?;
        self.windows += 1;
        let tracker = if key.transport == 6 {
            Some(TcpTracker::new(
                self.c.tracker_limits(),
                self.c.base.idle_timeout_ns,
            )?)
        } else {
            None
        };
        let udp_id = if key.transport == 17 {
            Some(em.session()?)
        } else {
            None
        };
        let active = Active {
            key,
            window: self.next_window,
            tracker,
            flow_ids: BTreeMap::new(),
            udp_id,
            packet_refs: 0,
            last_frame: frame,
            last_ns: None,
            messages: Vec::new(),
            retained: Vec::new(),
            remaining: self.c.max_plugin_events,
        };
        if let Some(id) = udp_id {
            em.start_flow(&active, id, "udp_analysis_window")?;
        }
        Ok(active)
    }
    fn take(&mut self, key: &Key) -> Option<Active> {
        let a = self.active.remove(key)?;
        self.order.remove(&(a.last_frame, key.clone()));
        self.retained -= a.payload();
        Some(a)
    }
    fn put(&mut self, a: Active) -> Result<()> {
        self.retained = self
            .retained
            .checked_add(a.payload())
            .ok_or_else(|| Error::limit("active_payload"))?;
        if self.retained > self.c.max_active_payload || self.active.len() >= self.c.max_active_keys
        {
            return Err(Error::limit("active_state"));
        }
        self.order.insert((a.last_frame, a.key.clone()));
        self.active.insert(a.key.clone(), a);
        self.peak_active_keys = self.peak_active_keys.max(self.active.len());
        self.peak_retained_tcp_payload = self.peak_retained_tcp_payload.max(self.retained);
        Ok(())
    }
    fn evict_oldest(&mut self, em: &mut Emitter<'_>, reason: &'static str) -> Result<bool> {
        let Some((_, key)) = self.order.first().cloned() else {
            return Ok(false);
        };
        let a = self
            .take(&key)
            .ok_or_else(|| Error::limit("active_order_invariant"))?;
        self.flush(em, a, reason)?;
        Ok(true)
    }
    fn room(&mut self, em: &mut Emitter<'_>, bytes: usize) -> Result<()> {
        while self.active.len() >= self.c.max_active_keys
            || self
                .retained
                .checked_add(bytes)
                .is_none_or(|n| n > self.c.max_active_payload)
        {
            if !self.evict_oldest(em, "active_state_budget")? {
                return Err(Error::limit("active_payload"));
            }
        }
        Ok(())
    }
    fn expire_windows(&mut self, em: &mut Emitter<'_>, frame: u64) -> Result<()> {
        loop {
            let expired = self
                .order
                .first()
                .is_some_and(|(last, _)| frame.saturating_sub(*last) > self.c.idle_frames);
            if !expired {
                break;
            }
            self.evict_oldest(em, "idle_frame_boundary")?;
        }
        Ok(())
    }
    fn flush(&mut self, em: &mut Emitter<'_>, mut a: Active, reason: &'static str) -> Result<()> {
        let flows = match a.tracker.take() {
            Some(tracker) => tracker.finish(self.c.base.overlap_policy)?,
            None => Vec::new(),
        };
        em.close(a, flows, reason)
    }
    fn reassembly_event(
        &mut self,
        em: &mut Emitter<'_>,
        event: ReassemblyEvent,
        frame: u64,
        time: Option<i128>,
    ) -> Result<()> {
        match event {
            ReassemblyEvent::Observe {
                witness,
                disposition,
            } => return self.observe_tcp_header(em, witness, frame, time, disposition),
            ReassemblyEvent::Refine {
                scope,
                header,
                packets,
                rejected,
            } => {
                if let Some(tracker) = prefix_tracker(&mut self.active, &scope, header) {
                    tracker.set_reassembly_prefix_rejected(&scope, header, &packets, rejected);
                }
            }
            ReassemblyEvent::Invalidate {
                scope,
                header,
                packets,
            } => {
                if let Some(tracker) = prefix_tracker(&mut self.active, &scope, header) {
                    tracker.invalidate_reassembly_extent(&scope, header, &packets);
                }
            }
            ReassemblyEvent::Resolve {
                scope,
                header,
                packets,
            } => self.resolve_header(scope, header, &packets),
        }
        Ok(())
    }
    fn resolve_header(&mut self, scope: Scope, header: wire::TcpHeader, packets: &[PacketId]) {
        let (key, _) = Key::new(scope.clone(), 6, header.source, header.destination);
        if let Some(active) = self.active.get_mut(&key) {
            if let Some(tracker) = &mut active.tracker {
                let released = tracker.resolve_reassembly(scope, header, packets);
                if released > 0 {
                    active.packet_refs -= released;
                    if active.packet_refs == 0 {
                        self.order.remove(&(active.last_frame, key.clone()));
                        self.active.remove(&key);
                    }
                }
            }
        }
    }
    fn observe_tcp_header(
        &mut self,
        em: &mut Emitter<'_>,
        TcpWitness {
            scope,
            header: segment,
            packet: id,
        }: TcpWitness,
        frame: u64,
        time: Option<i128>,
        disposition: HeaderDisposition,
    ) -> Result<()> {
        let (key, _) = Key::new(scope.clone(), 6, segment.source, segment.destination);
        let mut active = self.admit_window(
            em,
            &key,
            Admission {
                frame,
                time,
                packets: &[id],
                input: WindowInput::Header(segment, disposition),
            },
        )?;
        active
            .tracker
            .as_mut()
            .ok_or_else(|| Error::limit("tcp_tracker"))?
            .observe_header(scope, id, time, segment, disposition)?;
        self.put(active)
    }

    fn admit_window(
        &mut self,
        em: &mut Emitter<'_>,
        key: &Key,
        Admission {
            frame,
            time,
            packets,
            input,
        }: Admission<'_>,
    ) -> Result<Active> {
        self.expire_windows(em, frame)?;
        let (bytes, header) = match input {
            WindowInput::Header(h, _) => (0, Some(h)),
            WindowInput::Tcp(s) => (s.payload.len(), Some(s.header())),
            WindowInput::Udp => (0, None),
        };
        let mut a = match self.take(key) {
            Some(a) => a,
            None => {
                self.room(em, bytes)?;
                self.create(em, key.clone(), frame)?
            }
        };
        let provisional = matches!(
            input,
            WindowInput::Header(
                _,
                HeaderDisposition::AwaitingReassembly | HeaderDisposition::RejectedPrefix
            )
        );
        let idle = !provisional
            && match (time, a.last_ns) {
                (Some(now), Some(last)) => now.saturating_sub(last) > self.c.base.idle_timeout_ns,
                _ => false,
            };
        let already_charged = header.zip(a.tracker.as_ref()).map_or(0, |(h, tracker)| {
            tracker.provisional_count(key.scope.clone(), h, packets)
        });
        let mut packet_refs = packets.len() - already_charged;
        let mut projected = a.payload().saturating_add(bytes);
        // Most arrivals fit without a second assignment check. At a byte limit,
        // ask the tracker whether this segment actually increases retention.
        if projected > self.c.window_payload
            || self.retained.saturating_add(projected) > self.c.max_active_payload
        {
            if let (WindowInput::Tcp(segment), Some(tracker)) = (input, &a.tracker) {
                projected = tracker.projected_payload_bytes(key.scope.clone(), time, segment)?;
            }
        }
        if idle
            || a.packet_refs
                .checked_add(packet_refs)
                .is_none_or(|n| n > self.c.window_packets)
            || projected > self.c.window_payload
        {
            if !idle
                && !matches!(
                    input,
                    WindowInput::Header(_, HeaderDisposition::RejectedPrefix)
                )
            {
                if let (WindowInput::Header(header, _), Some(tracker)) = (input, &mut a.tracker) {
                    tracker.observe_at_cut(key.scope.clone(), packets[0], time, header)?;
                }
            }
            packet_refs = packets.len();
            projected = bytes;
            self.flush(
                em,
                a,
                if idle {
                    "idle_time_boundary"
                } else {
                    "reconstruction_window_budget"
                },
            )?;
            a = self.create(em, key.clone(), frame)?;
        }
        self.room(em, projected)?;
        if !provisional && matches!((time,a.last_ns),(Some(now),Some(last)) if now<last) {
            em.diagnostic(
                "capture_clock_reversal",
                packets.to_vec(),
                EvidenceStatus::Ambiguous,
            )?;
        }
        if !provisional {
            a.last_frame = frame;
            a.last_ns = a.last_ns.max(time);
        }
        a.packet_refs += packet_refs;
        Ok(a)
    }
    fn transport(
        &mut self,
        em: &mut Emitter<'_>,
        scope: Scope,
        transport: Transport,
        packets: Vec<PacketId>,
        frame: u64,
        time: Option<i128>,
    ) -> Result<()> {
        let (source, destination, protocol, bytes) = match &transport {
            Transport::Tcp(s) => (s.source, s.destination, 6, s.payload.len()),
            Transport::Udp(d) => (d.source, d.destination, 17, 0),
        };
        if let Transport::Tcp(segment) = &transport {
            if packets.len() > 1 {
                // Retire provisional evidence before any idle or capacity cut.
                // The complete segment now has the same admission as a whole packet.
                self.resolve_header(scope.clone(), segment.header(), &packets);
            }
        }
        if bytes > self.c.window_payload || packets.len() > self.c.window_packets {
            if let Transport::Tcp(segment) = &transport {
                if segment.contributes_stream_extent() {
                    self.observe_tcp_header(
                        em,
                        TcpWitness {
                            scope,
                            header: segment.header(),
                            packet: packets[0],
                        },
                        frame,
                        time,
                        HeaderDisposition::Omitted,
                    )?;
                }
            }
            em.diagnostic(
                "segment_or_fragment_provenance_exceeds_window_budget",
                packets,
                EvidenceStatus::Incomplete,
            )?;
            return Ok(());
        }
        let (key, direction) = Key::new(scope.clone(), protocol, source, destination);
        let input = match &transport {
            Transport::Tcp(segment) => WindowInput::Tcp(segment),
            Transport::Udp(_) => WindowInput::Udp,
        };
        let mut a = self.admit_window(
            em,
            &key,
            Admission {
                frame,
                time,
                packets: &packets,
                input,
            },
        )?;
        match transport {
            Transport::Tcp(segment) => {
                let syn = segment.syn();
                let retry = segment.clone();
                let result = a
                    .tracker
                    .as_mut()
                    .ok_or_else(|| Error::limit("tcp_tracker"))?
                    .ingest_with_packets(scope.clone(), &packets, time, segment);
                let assignment = match result {
                    Ok(x) => x,
                    // A window may roll over at a transport capacity limit.
                    // If loss attribution itself failed, the window cannot
                    // establish unique transactions from the remaining inputs.
                    Err(error)
                        if !matches!(
                            error.field,
                            "flows" | "segments_per_flow" | "tcp_retained_payload"
                        ) =>
                    {
                        return Err(error)
                    }
                    Err(error) => {
                        em.diagnostic(
                            format!("tcp_window_reset:{error}"),
                            packets.clone(),
                            EvidenceStatus::Incomplete,
                        )?;
                        if retry.contributes_stream_extent() {
                            a.tracker
                                .as_mut()
                                .ok_or_else(|| Error::limit("tcp_tracker"))?
                                .observe_at_cut(scope.clone(), packets[0], time, retry.header())?;
                        }
                        self.flush(em, a, "tracker_admission_boundary")?;
                        self.room(em, bytes)?;
                        a = self.create(em, key.clone(), frame)?;
                        a.packet_refs = packets.len();
                        a.last_ns = time;
                        a.tracker
                            .as_mut()
                            .ok_or_else(|| Error::limit("tcp_tracker"))?
                            .ingest_with_packets(scope, &packets, time, retry)?
                    }
                };
                let (session, disposition, candidates) = match assignment {
                    Assignment::Assigned { flow_id, .. } => {
                        let id = if let Some(id) = a.flow_ids.get(&flow_id) {
                            *id
                        } else {
                            let id = em.session()?;
                            a.flow_ids.insert(flow_id, id);
                            em.start_flow(
                                &a,
                                id,
                                if syn {
                                    "observed_syn_candidate"
                                } else {
                                    "midstream_candidate"
                                },
                            )?;
                            id
                        };
                        (Some(id), "assigned", vec![])
                    }
                    Assignment::Ambiguous { candidate_flow_ids } => {
                        let candidates = candidate_flow_ids
                            .iter()
                            .filter_map(|id| a.flow_ids.get(id))
                            .copied()
                            .collect();
                        (None, "ambiguous_generation", candidates)
                    }
                    Assignment::Unassigned { reason } => {
                        em.diagnostic(reason, packets.clone(), EvidenceStatus::Ambiguous)?;
                        (None, "unassigned", vec![])
                    }
                };
                let mut e = Event::new(
                    EventKind::Network,
                    if session.is_some() {
                        EvidenceStatus::Candidate
                    } else {
                        EvidenceStatus::Ambiguous
                    },
                    Json::object([
                        ("transport", "tcp".into()),
                        ("source_ip", source.address.to_string().into()),
                        ("source_port", source.port.into()),
                        ("destination_ip", destination.address.to_string().into()),
                        ("destination_port", destination.port.into()),
                        ("disposition", disposition.into()),
                        (
                            "candidate_sessions",
                            Json::array(candidates.iter().map(|id: &u64| id.to_string().into())),
                        ),
                        ("window_id", a.window.to_string().into()),
                    ]),
                );
                e.session = session;
                e.direction = Some(direction);
                e.evidence = Evidence::packets(packets);
                em.sink.emit(&e)?;
            }
            Transport::Udp(d) => {
                let id = a.udp_id.ok_or_else(|| Error::limit("udp_session"))?;
                let mut e = Event::new(
                    EventKind::Network,
                    EvidenceStatus::Observed,
                    Json::object([
                        ("transport", "udp".into()),
                        ("source_ip", source.address.to_string().into()),
                        ("source_port", source.port.into()),
                        ("destination_ip", destination.address.to_string().into()),
                        ("destination_port", destination.port.into()),
                        ("window_id", a.window.to_string().into()),
                        ("datagram_local", true.into()),
                    ]),
                );
                e.session = Some(id);
                e.direction = Some(direction);
                e.evidence = Evidence::bytes(&d.payload);
                e.evidence.packets = packets;
                em.sink.emit(&e)?;
                if !d.payload.is_empty() {
                    let ctx = Context {
                        session: id,
                        window: a.window,
                        generation: None,
                        direction,
                        source,
                        destination,
                        transport: ProbeTransport::Udp,
                        ambiguous: false,
                        boundary_verified: true,
                    };
                    let mut output = RegistryOutput {
                        sink: em.sink,
                        records: &mut a.messages,
                        retained: &mut a.retained,
                        remaining: &mut a.remaining,
                    };
                    em.registry
                        .datagram(&ctx, &d.payload, self.c, &mut output)?;
                }
            }
        }
        self.put(a)
    }
}

/// One arrival at a window.
struct Admission<'p> {
    frame: u64,
    time: Option<i128>,
    packets: &'p [PacketId],
    input: WindowInput<'p>,
}

impl EvictionPolicy<Emitter<'_>> for Windows<'_> {
    fn witness(
        &mut self,
        em: &mut Emitter<'_>,
        event: ReassemblyEvent,
        frame: u64,
        time: Option<i128>,
    ) -> Result<()> {
        self.reassembly_event(em, event, frame, time)
    }
    fn segment(
        &mut self,
        em: &mut Emitter<'_>,
        arrival: Arrival<'_>,
        segment: wire::TcpSegment,
    ) -> Result<()> {
        self.transport(
            em,
            arrival.datagram.scope.clone(),
            Transport::Tcp(segment),
            arrival.packets,
            arrival.frame,
            arrival.time,
        )
    }
    fn datagram(
        &mut self,
        em: &mut Emitter<'_>,
        arrival: Arrival<'_>,
        datagram: wire::UdpDatagram,
    ) -> Result<()> {
        self.transport(
            em,
            arrival.datagram.scope.clone(),
            Transport::Udp(datagram),
            arrival.packets,
            arrival.frame,
            arrival.time,
        )
    }
    fn finish(&mut self, em: &mut Emitter<'_>) -> Result<()> {
        while self.evict_oldest(em, "eof")? {}
        Ok(())
    }
}

/// Close every window, then retire the fragment sets still held. Their
/// rejected headers have no window left to release.
fn finish(walk: &mut LayerWalk, em: &mut Emitter<'_>, windows: &mut Windows<'_>) -> Result<()> {
    windows.finish(em)?;
    walk.finish(em)
}

/// Consumes Read incrementally, with bounded active state and synchronous event
/// backpressure. No source-size-dependent Vec, whole-file report or final JSON tree.
/// A complete source digest binds the provisional run only after successful EOF.
pub fn analyze_reader<R: Read>(
    input: R,
    config: StreamConfig,
    registry: &Registry,
    sink: &mut dyn EventSink,
) -> Result<Summary> {
    config.validate()?;
    let namespace =
        sha256::digest(format!("pcap-evidence/unbound-run/v1:{}", sink.run_id()).as_bytes());
    let mut meter = Meter {
        inner: sink,
        events: 0,
        degraded: 0,
    };
    meter.emit(&Event::new(
        EventKind::CaptureStart,
        EvidenceStatus::Observed,
        Json::object([
            ("implementation", "pcap-evidence-stream/0.1.0".into()),
            ("config", config.json()),
            (
                "plugins",
                Json::array(registry.names().into_iter().map(Json::from)),
            ),
            ("source_sha256", Json::Null),
            ("provenance_binding", "run_id_until_successful_EOF".into()),
            (
                "reconstruction_scope",
                "bounded_active_windows_not_full_history".into(),
            ),
        ]),
    ))?;
    let hash_reader = HashReader {
        inner: input,
        hash: Sha256::new(),
        bytes: 0,
        max: config.max_source_bytes,
    };
    let mut reader =
        CaptureReader::new(hash_reader, config.reader_limits(), config.base.parse_mode)?;
    let mut walk = LayerWalk::new(walk_config(&config, namespace));
    let mut em = Emitter::new(&config, registry, &mut meter);
    let mut windows = Windows::new(&config);
    let mut summary = Summary::default();
    let result = (|| -> Result<()> {
        while let Some(record) = reader.next_record()? {
            summary.records = summary
                .records
                .checked_add(1)
                .ok_or_else(|| Error::limit("records"))?;
            if let Some(packet) = Packet::of(&record) {
                summary.packets = summary
                    .packets
                    .checked_add(1)
                    .ok_or_else(|| Error::limit("packets"))?;
                walk.packet(&packet, &mut em, &mut windows)?;
                // A rejection on this record can release a fragment witness
                // before the idle window publishes its final transactions.
                windows.expire_windows(&mut em, packet.meta.frame)?;
            } else {
                let secrets = matches!(record.kind(), RecordKind::Secrets { .. });
                em.sink.emit(&Event::new(
                    EventKind::Metadata,
                    EvidenceStatus::Observed,
                    Json::object([
                        ("record_offset", record.offset().to_string().into()),
                        ("record_length", record.raw().len().to_string().into()),
                        ("kind", format!("{:?}", record.kind()).into()),
                        (
                            "record_sha256",
                            sha256::hex(&sha256::digest(record.raw())).into(),
                        ),
                        ("secrets_redacted", secrets.into()),
                    ]),
                ))?;
            }
        }
        finish(&mut walk, &mut em, &mut windows)
    })();
    summary.windows = windows.windows;
    summary.peak_active_keys = windows.peak_active_keys;
    summary.peak_retained_tcp_payload = windows.peak_retained_tcp_payload;
    let read = reader.into_inner();
    summary.source_bytes = read.bytes;
    summary.source_sha256 = read.hash.finalize();
    if let Err(error) = result {
        let _ = meter.emit(&Event::new(
            EventKind::CaptureAborted,
            EvidenceStatus::Rejected,
            Json::object([
                ("reason", error.to_string().into()),
                ("consumed_bytes", summary.source_bytes.to_string().into()),
                (
                    "consumed_prefix_sha256",
                    sha256::hex(&summary.source_sha256).into(),
                ),
                ("complete_source_binding", false.into()),
            ]),
        ));
        return Err(error);
    }
    summary.events = meter
        .events
        .checked_add(1)
        .ok_or_else(|| Error::limit("events"))?;
    summary.degraded_events = meter.degraded;
    meter.emit(&Event::new(
        EventKind::CaptureComplete,
        EvidenceStatus::Observed,
        Json::object([
            ("source_bytes", summary.source_bytes.to_string().into()),
            ("source_sha256", sha256::hex(&summary.source_sha256).into()),
            ("records", summary.records.to_string().into()),
            ("packets", summary.packets.to_string().into()),
            ("events", summary.events.to_string().into()),
            (
                "degraded_events",
                summary.degraded_events.to_string().into(),
            ),
            ("windows", summary.windows.to_string().into()),
            ("peak_active_keys", summary.peak_active_keys.into()),
            (
                "peak_retained_tcp_payload",
                summary.peak_retained_tcp_payload.into(),
            ),
            ("complete_container_read", true.into()),
            ("complete_protocol_history", false.into()),
        ]),
    ))?;
    Ok(summary)
}

#[cfg(test)]
mod tests;
