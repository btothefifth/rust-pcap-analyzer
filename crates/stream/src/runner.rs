//! Streaming input with bounded active tuple windows. A window is NOT a new TCP
//! connection claim. Eviction, budget rollover, ambiguity and incomplete state
//! are emitted; the engine never silently stitches across discarded history.
use crate::{
    config::StreamConfig,
    events::{
        Boundary, CaptureAborted, CaptureComplete, CaptureStart, CapturedPacket,
        Diagnostic as DiagnosticData, DiagnosticDetail, Event, EventSink, Evidence, EvidenceStatus,
        FlowEnd, FlowKey as Key, FlowStart, Metadata, Network, PacketObserved, Reassembled,
        StreamChunk, StreamConflict, StreamGap,
    },
    plugin::{Context, MessageRecord, Registry, RegistryOutput, Retained, Spent},
    Error, Result,
};
use pcap_evidence_core::{
    capture::{CaptureReader, HashReader, Record, RecordKind},
    layers::TcpWitness,
    pipeline::{
        Arrival, Contexts, Decoder, Diagnostic, DiagnosticKind, EvictionPolicy, LayerWalk, Layered,
        LinkFrame, OnError, Overflow, Packet, PacketObserver, PacketStart, TransportMetadata,
        Transports, WalkConfig,
    },
    provenance::PacketId,
    reassembly::ReassemblyEvent,
    sha256,
    tcp::{Assignment, Cut, FlowResult, HeaderDisposition, TcpTracker},
    tunnel::TunnelHop,
    wire::{self, ChecksumPolicy, Scope, Transport},
};
use pcap_evidence_protocols::ProbeTransport;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::sync::Arc;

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
    /// An earlier window may hold packets of the same connection right before these.
    resumes: bool,
    /// The same, however long before.
    follows: bool,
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
    let (key, _) = Key::canonical(scope.clone(), 6, header.source, header.destination);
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
            outer: None,
            limits: c.fragment_limits(),
            max: c.max_tunnel_contexts,
            overflow: Overflow::EvictOldest,
            fragments_only: false,
            on_error: OnError::Reset,
        },
    }
}

/// The stream's status for a diagnostic kind, or None for a kind the stream
/// does not report. The name is the kind's own ([`DiagnosticKind::as_str`]);
/// a kind that carries an error reports it. Kinds only a history walk
/// produces are errors.
fn render(d: &Diagnostic) -> Result<Option<EvidenceStatus>> {
    use DiagnosticKind as K;
    use EvidenceStatus::{Incomplete, Rejected, Unsupported};
    let with_error = |status| {
        d.error
            .as_ref()
            .map(|_| Some(status))
            .ok_or_else(|| d.kind.unexpected())
    };
    match d.kind {
        K::TimestampAbsent | K::TimestampNotExact | K::SnaplenTruncated => Ok(Some(Incomplete)),
        K::LinkDecode | K::Normalization | K::TransportRejected => with_error(Unsupported),
        K::IpChecksumInvalid => Ok(Some(Incomplete)),
        // The invalid checksum was reported; the stream adds nothing for the refusal.
        K::IpChecksumRejected => Ok(None),
        K::FragmentContextEvicted => Ok(Some(Incomplete)),
        K::FragmentContextReset => with_error(Incomplete),
        K::OuterUdpChecksumInvalid => Ok(Some(Incomplete)),
        K::OuterUdpChecksumUnchecked => Ok(Some(Unsupported)),
        K::OuterUdpRejected | K::MetadataRejected => with_error(Rejected),
        K::TunnelDepthLimit => Ok(Some(Unsupported)),
        K::TunnelRejected => with_error(Unsupported),
        K::MetadataChecksumUnsupported | K::TcpChecksumUnchecked | K::UdpChecksumUnchecked => {
            Ok(Some(Unsupported))
        }
        K::MetadataChecksumRejected => Ok(Some(Rejected)),
        K::TcpChecksumInvalid | K::UdpChecksumInvalid => Ok(Some(Incomplete)),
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
    /// A window was closed while its connections went on.
    cut: bool,
    /// A window was closed whose connections can go on at any later time.
    left: bool,
    /// The latest packet time so far.
    now: Option<i128>,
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
            EvidenceStatus::Candidate,
            FlowStart {
                key: a.key.clone(),
                window_id: a.window,
                identity_basis: basis,
            },
        );
        e.session = Some(id);
        self.sink.emit(&e)?;
        Ok(())
    }
    fn fragment_notice(&mut self, code: &'static str, packets: Vec<PacketId>) -> Result<()> {
        let mut e = Event::new(
            EvidenceStatus::Incomplete,
            DiagnosticData::new(code, DiagnosticDetail::Layer("ip_fragments")),
        );
        e.evidence = Evidence::packets(packets);
        self.sink.emit(&e)?;
        Ok(())
    }
    fn diagnostic(
        &mut self,
        reason: &'static str,
        packets: Vec<PacketId>,
        status: EvidenceStatus,
    ) -> Result<()> {
        self.diagnostic_data(
            DiagnosticData::new(reason, DiagnosticDetail::None),
            packets,
            status,
        )
    }
    fn diagnostic_data(
        &mut self,
        data: DiagnosticData,
        packets: Vec<PacketId>,
        status: EvidenceStatus,
    ) -> Result<()> {
        let mut e = Event::new(status, data);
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
        a: &mut Active,
        flow: &FlowResult,
        goes_on: [bool; 2],
    ) -> Result<()> {
        let window = a.window;
        if !flow.outside_syn_span.is_empty() {
            let mut event = Event::new(
                EvidenceStatus::Observed,
                DiagnosticData::new(
                    "stream_position_outside_syn_span",
                    DiagnosticDetail::Window {
                        window,
                        generation: flow.generation,
                    },
                ),
            );
            event.session = Some(id);
            event.evidence = Evidence::packets(flow.outside_syn_span.clone());
            self.sink.emit(&event)?;
        }
        if let Some(packet) = flow.uncertain_payload {
            let mut event = Event::new(
                EvidenceStatus::Ambiguous,
                DiagnosticData::new(
                    "tcp_generation_payload_uncertain",
                    DiagnosticDetail::Window {
                        window,
                        generation: flow.generation,
                    },
                ),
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
            self.diagnostic_data(
                DiagnosticData::error(
                    "stream_reconstruction",
                    error.clone(),
                    DiagnosticDetail::None,
                ),
                flow.packets.clone(),
                EvidenceStatus::Incomplete,
            )?;
        }
        for anomaly in &flow.anomalies {
            self.diagnostic(anomaly, flow.packets.clone(), EvidenceStatus::Ambiguous)?;
        }
        let missing = flow.missing().map(Arc::new);
        for direction in 0..2 {
            let Some(stream) = &flow.streams[direction] else {
                continue;
            };
            for gap in &stream.gaps {
                let mut e =
                    Event::new(EvidenceStatus::Incomplete, StreamGap { reason: gap.reason });
                e.session = Some(id);
                e.direction = Some(direction as u8);
                e.stream_range = Some((gap.start, gap.end));
                self.sink.emit(&e)?;
            }
            for conflict in &stream.conflicts {
                let mut e = Event::new(
                    EvidenceStatus::Ambiguous,
                    StreamConflict {
                        policy: self.c.base.overlap_policy,
                    },
                );
                e.session = Some(id);
                e.direction = Some(direction as u8);
                e.stream_range = Some((conflict.start, conflict.end));
                e.evidence = Evidence::packets(conflict.packets.clone());
                self.sink.emit(&e)?;
            }
            for chunk in &stream.chunks {
                let mut e = Event::new(
                    EvidenceStatus::Candidate,
                    StreamChunk {
                        base_sequence: stream.base_sequence,
                        anchored_by_observed_syn: stream.anchored,
                        payload: self.c.include_payload.then(|| chunk.bytes.data().to_vec()),
                    },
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
                competing_analyzers: false,
                untimed: flow.has_untimed_packet(),
                acknowledgements: Arc::clone(&flow.acknowledgements),
                missing: missing.clone(),
                boundary_verified: stream.anchored
                    && stream.gaps.is_empty()
                    && stream.conflicts.is_empty()
                    && flow.reconstruction_errors.is_empty(),
                anchored: stream.anchored && flow.reconstruction_errors.is_empty(),
                transport_loss: flow.has_transport_loss(),
                goes_on,
            };
            protocol_inputs.push((ctx, stream));
        }
        let mut output = RegistryOutput {
            sink: self.sink,
            records: &mut a.messages,
            retained: &mut a.retained,
            remaining: &mut a.remaining,
        };
        self.registry
            .streams(&protocol_inputs, self.c, &mut output)?;
        Ok(())
    }
    /// Publish a closed window: its flows, its UDP session, its correlations
    /// and the boundary. If it is left `open`, the capture can have more packets of its
    /// connections.
    fn close(
        &mut self,
        mut a: Active,
        flows: Vec<FlowResult>,
        reason: &'static str,
        open: bool,
    ) -> Result<()> {
        for flow in flows {
            let id = if let Some(id) = a.flow_ids.get(&flow.id) {
                *id
            } else {
                let id = self.session()?;
                self.start_flow(&a, id, "unassigned_reconstruction_state")?;
                id
            };
            let goes_on = [a.follows && flow.midstream, open && !flow.closed];
            self.flow_streams(id, &mut a, &flow, goes_on)?;
            let mut e = Event::new(
                if flow.closed && flow.reconstruction_errors.is_empty() {
                    EvidenceStatus::Candidate
                } else {
                    EvidenceStatus::Incomplete
                },
                FlowEnd::Tcp {
                    reason,
                    closed_observed: flow.closed,
                    midstream: flow.midstream,
                    window_id: a.window,
                    local_generation: flow.generation,
                    first_timestamp_ns: flow.first_ns,
                    last_timestamp_ns: flow.last_ns,
                },
            );
            e.session = Some(id);
            e.evidence = Evidence::packets(flow.packets);
            self.sink.emit(&e)?;
        }
        if let Some(id) = a.udp_id {
            let mut e = Event::new(
                EvidenceStatus::Candidate,
                FlowEnd::Udp {
                    reason,
                    window_id: a.window,
                },
            );
            e.session = Some(id);
            self.sink.emit(&e)?;
        }
        if a.udp_id.is_some() {
            for record in &mut a.messages {
                record.goes_on = [a.follows, open];
            }
        }
        // One transaction budget for the window, across every correlator.
        let mut spent = Spent::default();
        self.registry
            .correlate(&a.messages, self.sink, &self.c.base.limits, &mut spent)?;
        self.registry
            .close_window(&a.retained, self.sink, self.c, &mut spent)?;
        let status = if reason == "eof" {
            EvidenceStatus::Observed
        } else {
            EvidenceStatus::Incomplete
        };
        self.sink.emit(&Event::new(
            status,
            Boundary {
                reason,
                window_id: a.window,
                last_frame: a.last_frame,
            },
        ))?;
        Ok(())
    }
}

impl PacketObserver for Emitter<'_> {
    fn packet(&mut self, start: &PacketStart<'_>) -> Result<()> {
        let meta = start.packet.meta;
        let record_offset = start.packet.record_offset;
        let id = start.id;
        let data_offset = record_offset
            .checked_add(meta.data_offset as u64)
            .ok_or_else(|| Error::limit("packet_offset"))?;
        let packet = CapturedPacket::new(
            id,
            meta.link_type,
            data_offset,
            meta.timestamp,
            start.packet.data,
        );
        let mut p = Event::new(
            EvidenceStatus::Observed,
            PacketObserved {
                frame: meta.frame,
                record_offset,
                data_offset,
                captured_length: meta.captured_len,
                original_length: meta.original_len,
                link_type: meta.link_type,
                section: meta.section,
                interface: meta.interface,
                raw_timestamp: meta.timestamp,
                packet_sha256: *packet.sha256(),
                warnings: start.packet.warnings.iter().map(|w| w.code).collect(),
                snaplen_truncated: start.snaplen_truncated(),
            },
        );
        p.evidence = Evidence::packets(vec![id]);
        self.sink.emit_packet(&p, &packet)?;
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
            Some(status) => {
                let data = DiagnosticData {
                    reason: d.kind.as_str(),
                    error: d.error,
                    detail: DiagnosticDetail::None,
                };
                self.diagnostic_data(data, d.packets, status)
            }
            None => Ok(()),
        }
    }

    fn link_frame(&mut self, frame: LinkFrame<'_>) -> Result<()> {
        let mut e = Event::new(
            if frame.supported {
                EvidenceStatus::Observed
            } else {
                EvidenceStatus::Unsupported
            },
            Network::Link(frame.data),
        );
        e.protocol = Some(frame.protocol.into());
        e.evidence = Evidence::bytes(frame.bytes);
        self.sink.emit(&e)?;
        Ok(())
    }

    fn reassembled(&mut self, datagram: &wire::Datagram, packets: &[PacketId]) -> Result<()> {
        let mut e = Event::new(
            EvidenceStatus::Candidate,
            Reassembled {
                ip_protocol: datagram.protocol,
                tunnel: datagram.scope.tunnel.clone(),
            },
        );
        e.evidence = Evidence::bytes(&datagram.payload);
        e.evidence.packets = packets.to_vec();
        self.sink.emit(&e)?;
        Ok(())
    }

    fn tunnel(&mut self, outer: &wire::Datagram, hop: &TunnelHop) -> Result<()> {
        let mut e = Event::new(
            EvidenceStatus::Candidate,
            Network::Tunnel {
                encapsulation: hop.v1_label(),
                source_ip: outer.source,
                destination_ip: outer.destination,
            },
        );
        e.evidence = Evidence::bytes(&outer.payload);
        self.sink.emit(&e)?;
        Ok(())
    }

    fn neighbor_discovery_fields(&self) -> bool {
        true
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
            status,
            Network::TransportMetadata {
                source_ip: datagram.source,
                destination_ip: datagram.destination,
                metadata: metadata.data,
            },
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
            cut: false,
            left: false,
            now: None,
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
            resumes: self.cut,
            follows: self.left,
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
        // After the other reasons nothing follows, or not for a long time.
        let continues = matches!(
            reason,
            "reconstruction_window_budget" | "tracker_admission_boundary" | "active_state_budget"
        );
        self.cut |= continues;
        // Packets after a pause as long as the idle time are of another flow in both engines,
        // but for a connection that nobody closed.
        let idle = self
            .now
            .zip(a.last_ns)
            .is_some_and(|(now, last)| now.saturating_sub(last) > self.c.base.idle_timeout_ns)
            && !a.tracker.as_ref().is_some_and(TcpTracker::endures);
        let open = !idle && !matches!(reason, "eof" | "idle_time_boundary");
        self.left |= open;
        let cut = Cut {
            resumes: a.resumes,
            continues,
            starts: None,
        };
        let flows = match a.tracker.take() {
            Some(tracker) => tracker.finish_observing(
                self.c.base.overlap_policy,
                |_, _| cut,
                |_, _, _, _| Ok(()),
            )?,
            None => Vec::new(),
        };
        em.close(a, flows, reason, open)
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
        let (key, _) = Key::canonical(scope.clone(), 6, header.source, header.destination);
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
        let (key, _) = Key::canonical(scope.clone(), 6, segment.source, segment.destination);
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
        self.now = self.now.max(time);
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
            }
            && !header
                .zip(a.tracker.as_ref())
                .is_some_and(|(h, tracker)| tracker.goes_on(key.scope.clone(), &h));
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
        let (key, direction) = Key::canonical(scope.clone(), protocol, source, destination);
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
                    .try_ingest_with_packets(scope.clone(), &packets, time, segment)?;
                let assignment = match result {
                    Ok(x) => x,
                    // A window may roll over at a transport capacity limit.
                    // Any other failure (loss attribution included) is final:
                    // the window cannot establish unique transactions from the
                    // remaining inputs.
                    Err(full) => {
                        let error = full.error();
                        em.diagnostic_data(
                            DiagnosticData::error(
                                "tcp_window_reset",
                                error,
                                DiagnosticDetail::None,
                            ),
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
                    if session.is_some() {
                        EvidenceStatus::Candidate
                    } else {
                        EvidenceStatus::Ambiguous
                    },
                    Network::Tcp {
                        source,
                        destination,
                        disposition,
                        candidate_sessions: candidates,
                        window_id: a.window,
                    },
                );
                e.session = session;
                e.direction = Some(direction);
                e.evidence = Evidence::packets(packets);
                em.sink.emit(&e)?;
            }
            Transport::Udp(d) => {
                let id = a.udp_id.ok_or_else(|| Error::limit("udp_session"))?;
                let mut e = Event::new(
                    EvidenceStatus::Observed,
                    Network::Udp {
                        source,
                        destination,
                        window_id: a.window,
                    },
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
                        competing_analyzers: false,
                        untimed: false,
                        acknowledgements: Arc::default(),
                        missing: None,
                        boundary_verified: true,
                        anchored: true,
                        transport_loss: false,
                        goes_on: [false; 2],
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
    analyze_with_records(input, config, registry, sink, |_| Ok(()))
}

/// Observe each complete container record in source order before its analysis.
/// This includes the raw, unredacted source. Returning an error aborts the run.
pub fn analyze_with_records<R: Read>(
    input: R,
    config: StreamConfig,
    registry: &Registry,
    sink: &mut dyn EventSink,
    mut record_observer: impl FnMut(&Record<'_>) -> Result<()>,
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
        EvidenceStatus::Observed,
        CaptureStart {
            implementation: "pcap-evidence-stream/0.1.0",
            config: config.clone(),
            plugins: registry.names(),
        },
    ))?;
    let hash_reader = HashReader::new(input, config.max_source_bytes);
    let mut reader =
        CaptureReader::new(hash_reader, config.reader_limits(), config.base.parse_mode)?;
    let mut walk = LayerWalk::new(walk_config(&config, namespace));
    let mut em = Emitter::new(&config, registry, &mut meter);
    let mut windows = Windows::new(&config);
    let mut summary = Summary::default();
    let result = (|| -> Result<()> {
        while let Some(record) = reader.next_record()? {
            record_observer(&record)?;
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
                    EvidenceStatus::Observed,
                    Metadata {
                        record_offset: record.offset(),
                        record_length: record.raw().len(),
                        kind: record.kind().clone(),
                        record_sha256: sha256::digest(record.raw()),
                        secrets_redacted: secrets,
                    },
                ))?;
            }
        }
        finish(&mut walk, &mut em, &mut windows)
    })();
    summary.windows = windows.windows;
    summary.peak_active_keys = windows.peak_active_keys;
    summary.peak_retained_tcp_payload = windows.peak_retained_tcp_payload;
    let read = reader.into_inner();
    let result = result.map_err(|error| read.cause(error));
    summary.source_bytes = read.bytes_read();
    summary.source_sha256 = read.finalize();
    if let Err(error) = result {
        let _ = meter.emit(&Event::new(
            EvidenceStatus::Rejected,
            CaptureAborted {
                error: error.clone(),
                consumed_bytes: summary.source_bytes,
                consumed_prefix_sha256: summary.source_sha256,
            },
        ));
        return Err(error);
    }
    summary.events = meter
        .events
        .checked_add(1)
        .ok_or_else(|| Error::limit("events"))?;
    summary.degraded_events = meter.degraded;
    meter.emit(&Event::new(
        EvidenceStatus::Observed,
        CaptureComplete {
            source_bytes: summary.source_bytes,
            source_sha256: summary.source_sha256,
            records: summary.records,
            packets: summary.packets,
            events: summary.events,
            degraded_events: summary.degraded_events,
            windows: summary.windows,
            peak_active_keys: summary.peak_active_keys,
            peak_retained_tcp_payload: summary.peak_retained_tcp_payload,
        },
    ))?;
    Ok(summary)
}

#[cfg(test)]
mod tests;
