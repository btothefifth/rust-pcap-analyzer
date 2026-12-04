//! In-process, trusted-code extension API. Limits constrain built-ins and outputs;
//! they are not a CPU/memory sandbox for arbitrary third-party Rust code.
use crate::{
    config::StreamConfig,
    events::{Event, EventKind, EventSink, Evidence, EvidenceStatus},
    malformed, Error, Result,
};
use builtin::{emit_modbus, Builtin, Kind};
use pcap_evidence_core::{
    json::Json, provenance::EvidenceBytes, tcp::StreamResult, wire::Endpoint, Limits,
};
use pcap_evidence_protocols::{modbus, ProbeInput, ProbeResult, ProbeTransport};

mod builtin;
mod correlate;
mod dnp_workflow;
pub use correlate::{correlate_dnp3_confirmations, IdentifierCorrelator};

#[derive(Clone, Debug)]
pub struct AnalyzerLimits {
    pub max_buffer_bytes: usize,
    pub max_messages: usize,
    pub max_work_bytes: usize,
}
impl AnalyzerLimits {
    pub fn from_config(c: &StreamConfig) -> Self {
        Self {
            max_buffer_bytes: c.max_plugin_bytes,
            max_messages: c.max_plugin_events,
            max_work_bytes: c.max_plugin_bytes.saturating_mul(16),
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Request,
    Response,
    Unknown,
}
#[derive(Clone, Debug)]
pub struct CorrelationHint {
    pub key: String,
    pub role: Role,
    pub compatibility: String,
}
#[derive(Clone, Debug)]
pub struct MessageRecord {
    pub event: u64,
    pub session: u64,
    pub direction: u8,
    pub protocol: &'static str,
    pub hint: CorrelationHint,
    pub complete: bool,
    pub ambiguous: bool,
    pub boundary_verified: bool,
}

/// A verified DNP3 application fragment retained for the streaming-only
/// confirmation projection. This is intentionally separate from
/// `MessageRecord`: generic `transaction.candidate` correlation must not gain
/// DNP3-specific semantics as the protocol grows.
#[derive(Clone, Debug)]
pub struct Dnp3StreamingConfirmationRecord {
    pub event: u64,
    pub session: u64,
    pub window: u64,
    pub generation: Option<usize>,
    pub direction: u8,
    pub source: u16,
    pub destination: u16,
    pub witness: pcap_evidence_protocols::dnp3::workflow::FragmentWitness,
    pub raw: EvidenceBytes,
    pub ambiguous: bool,
    pub boundary_verified: bool,
}
#[derive(Clone, Debug)]
pub struct Context {
    pub session: u64,
    pub window: u64,
    pub generation: Option<usize>,
    pub direction: u8,
    pub source: Endpoint,
    pub destination: Endpoint,
    pub transport: ProbeTransport,
    pub ambiguous: bool,
    pub boundary_verified: bool,
    pub modbus_ports: Vec<u16>,
}
pub struct StreamInput<'a> {
    pub offset: i64,
    pub bytes: &'a EvidenceBytes,
    pub boundary_verified: bool,
}
pub struct DatagramInput<'a> {
    pub bytes: &'a EvidenceBytes,
}
pub struct Output<'a> {
    pub context: &'a Context,
    pub sink: &'a mut dyn EventSink,
    pub records: &'a mut Vec<MessageRecord>,
    pub dnp3_confirmations: &'a mut Vec<Dnp3StreamingConfirmationRecord>,
    pub remaining: &'a mut usize,
    pub max_message_bytes: usize,
    native: &'a Limits,
    modbus_queue: Option<&'a mut Vec<PendingModbus>>,
    sink_failed: bool,
}

/// Mutable sinks shared by one registry invocation. Keeping these together
/// prevents the registry entry points from accumulating unrelated arguments as
/// additional protocol-specific projections are added.
pub struct RegistryOutput<'a> {
    pub sink: &'a mut dyn EventSink,
    pub records: &'a mut Vec<MessageRecord>,
    pub dnp3_confirmations: &'a mut Vec<Dnp3StreamingConfirmationRecord>,
    pub remaining: &'a mut usize,
}

struct PendingModbus {
    raw: EvidenceBytes,
    offset: i64,
    boundary: bool,
}

struct BufferedSink {
    run_id: String,
    events: Vec<Event>,
    retained_bytes: usize,
    byte_limit: usize,
    per_event_limit: usize,
}
impl EventSink for BufferedSink {
    fn run_id(&self) -> &str {
        &self.run_id
    }
    fn emit(&mut self, event: &Event) -> Result<u64> {
        let sequence = u64::try_from(self.events.len() + 1)
            .map_err(|_| Error::limit("buffered_plugin_events"))?;
        let encoded = event
            .json(&self.run_id, sequence)
            .encode_bounded(self.per_event_limit)?;
        self.retained_bytes = self
            .retained_bytes
            .checked_add(encoded.len())
            .filter(|bytes| *bytes <= self.byte_limit)
            .ok_or_else(|| Error::limit("bidirectional_event_buffer"))?;
        self.events.push(event.clone());
        u64::try_from(self.events.len()).map_err(|_| Error::limit("buffered_plugin_events"))
    }
}
fn remap_buffered_event(local_id: u64, actual_ids: &[Option<u64>]) -> Result<u64> {
    let index = usize::try_from(
        local_id
            .checked_sub(1)
            .ok_or_else(|| Error::limit("buffered_plugin_event_id"))?,
    )
    .map_err(|_| Error::limit("buffered_plugin_event_id"))?;
    actual_ids
        .get(index)
        .and_then(|id| *id)
        .ok_or_else(|| Error::limit("buffered_plugin_event_id"))
}
impl Output<'_> {
    pub fn dnp3_confirmation_fragment(
        &mut self,
        raw: &EvidenceBytes,
        witness: pcap_evidence_protocols::dnp3::workflow::FragmentWitness,
        function_name: &'static str,
    ) -> Result<u64> {
        if self.context.transport != ProbeTransport::Tcp {
            return Ok(0);
        }
        if *self.remaining == 0 {
            return Err(Error::limit("plugin_events"));
        }
        if raw.len() > self.max_message_bytes || !raw.validate() {
            return Err(Error::limit("plugin_message"));
        }
        *self.remaining -= 1;
        let status = if self.context.ambiguous {
            EvidenceStatus::Ambiguous
        } else {
            EvidenceStatus::Observed
        };
        let mut event = Event::new(
            EventKind::Message,
            status,
            Json::object([
                ("projection", "dnp3_confirmation_fragment".into()),
                ("function_name", function_name.into()),
                ("function", witness.header().function().into()),
                ("sequence", witness.header().sequence().into()),
                (
                    "unsolicited_namespace",
                    witness.header().unsolicited().into(),
                ),
                ("source", witness.source().into()),
                ("destination", witness.destination().into()),
                ("link_direction", witness.link_direction().into()),
                ("scope", "one_stream_session_generation".into()),
            ]),
        );
        event.session = Some(self.context.session);
        event.direction = Some(self.context.direction);
        event.protocol = Some("dnp3".into());
        event.evidence = Evidence::bytes(raw);
        let id = match self.sink.emit(&event) {
            Ok(id) => id,
            Err(error) => {
                self.sink_failed = true;
                return Err(error);
            }
        };
        self.dnp3_confirmations
            .push(Dnp3StreamingConfirmationRecord {
                event: id,
                session: self.context.session,
                window: self.context.window,
                generation: self.context.generation,
                direction: self.context.direction,
                source: witness.source(),
                destination: witness.destination(),
                witness,
                raw: raw.clone(),
                ambiguous: self.context.ambiguous,
                boundary_verified: self.context.boundary_verified,
            });
        Ok(id)
    }

    pub fn message(
        &mut self,
        protocol: &'static str,
        bytes: &EvidenceBytes,
        range: Option<(i64, i64)>,
        data: Json,
        hint: Option<CorrelationHint>,
        complete: bool,
    ) -> Result<u64> {
        let status = if complete {
            EvidenceStatus::Candidate
        } else {
            EvidenceStatus::Incomplete
        };
        self.emit_message(protocol, bytes, range, data, hint, status)
    }

    fn emit_message(
        &mut self,
        protocol: &'static str,
        bytes: &EvidenceBytes,
        range: Option<(i64, i64)>,
        data: Json,
        hint: Option<CorrelationHint>,
        status: EvidenceStatus,
    ) -> Result<u64> {
        let complete = status == EvidenceStatus::Candidate;
        if *self.remaining == 0 {
            return Err(Error::limit("plugin_events"));
        }
        if bytes.len() > self.max_message_bytes || !bytes.validate() {
            return Err(Error::limit("plugin_message"));
        }
        *self.remaining -= 1;
        let status = if self.context.ambiguous {
            EvidenceStatus::Ambiguous
        } else {
            status
        };
        let mut e = Event::new(EventKind::Message, status, data);
        e.session = Some(self.context.session);
        e.direction = Some(self.context.direction);
        e.protocol = Some(protocol.into());
        e.evidence = Evidence::bytes(bytes);
        e.stream_range = range;
        let id = match self.sink.emit(&e) {
            Ok(id) => id,
            Err(error) => {
                self.sink_failed = true;
                return Err(error);
            }
        };
        if let Some(hint) = hint {
            if hint.key.len() > 2048 || hint.compatibility.len() > 2048 {
                return Err(Error::limit("correlation_hint"));
            }
            self.records.push(MessageRecord {
                event: id,
                session: self.context.session,
                direction: self.context.direction,
                protocol,
                hint,
                complete,
                ambiguous: self.context.ambiguous,
                boundary_verified: self.context.boundary_verified,
            });
        }
        Ok(id)
    }
    pub fn issue(
        &mut self,
        protocol: &'static str,
        code: impl Into<String>,
        bytes: &EvidenceBytes,
    ) -> Result<()> {
        if *self.remaining == 0 {
            return Err(Error::limit("plugin_events"));
        }
        *self.remaining -= 1;
        let code: String = code.into();
        let prefix = (protocol == "modbus").then(|| {
            if matches!(
                code.as_str(),
                "incomplete_application_at_gap_or_window_end"
                    | "modbus_application_bytes"
                    | "modbus_protocol_messages"
            ) {
                let role = if self
                    .context
                    .modbus_ports
                    .contains(&self.context.source.port)
                    && !self
                        .context
                        .modbus_ports
                        .contains(&self.context.destination.port)
                {
                    modbus::Role::Response
                } else {
                    modbus::Role::Unknown
                };
                modbus::observation_prefix(bytes.data(), role)
            } else {
                String::new()
            }
        });
        let mut e = Event::new(
            EventKind::ProtocolIssue,
            EvidenceStatus::Incomplete,
            Json::object([("reason", code.into())]),
        );
        e.session = Some(self.context.session);
        e.direction = Some(self.context.direction);
        e.protocol = Some(protocol.into());
        e.evidence = Evidence::bytes(bytes);
        match self.sink.emit(&e) {
            Ok(event) => {
                if let Some(key) = prefix {
                    self.records.push(MessageRecord {
                        event,
                        session: self.context.session,
                        direction: self.context.direction,
                        protocol,
                        hint: CorrelationHint {
                            key,
                            role: Role::Unknown,
                            compatibility: String::new(),
                        },
                        complete: false,
                        ambiguous: self.context.ambiguous,
                        boundary_verified: false,
                    });
                }
                Ok(())
            }
            Err(error) => {
                self.sink_failed = true;
                Err(error)
            }
        }
    }
}
pub trait ProtocolDetector: Send + Sync {
    fn protocol(&self) -> &'static str;
    fn detect(&self, input: &ProbeInput<'_>) -> ProbeResult;
}
pub trait StreamAnalyzer: Send {
    fn push(&mut self, input: &StreamInput<'_>, out: &mut Output<'_>) -> Result<()>;
    /// A gap is a hard protocol-state boundary; implementations cannot bridge it.
    fn gap(&mut self, reason: &str, out: &mut Output<'_>) -> Result<()>;
    fn finish(&mut self, out: &mut Output<'_>) -> Result<()>;
    fn retained_bytes(&self) -> usize;
}
pub trait DatagramAnalyzer: Send {
    /// Each call is exactly one reconstructed datagram, never a synthetic stream.
    fn analyze(&mut self, input: &DatagramInput<'_>, out: &mut Output<'_>) -> Result<()>;
    fn retained_bytes(&self) -> usize;
}
pub trait AnalyzerPlugin: ProtocolDetector {
    fn stream(&self, limits: AnalyzerLimits) -> Option<Box<dyn StreamAnalyzer>>;
    fn datagram(&self, limits: AnalyzerLimits) -> Option<Box<dyn DatagramAnalyzer>>;
}
pub trait TransactionCorrelator: Send + Sync {
    fn correlate(
        &self,
        records: &[MessageRecord],
        sink: &mut dyn EventSink,
        max_checks: usize,
    ) -> Result<()>;
}

pub struct Registry {
    plugins: Vec<Box<dyn AnalyzerPlugin>>,
    max: usize,
    correlator: Box<dyn TransactionCorrelator>,
}
impl Registry {
    pub fn new(max: usize) -> Result<Self> {
        if max == 0 || max > 64 {
            return Err(Error::limit("detectors"));
        }
        Ok(Self {
            plugins: Vec::new(),
            max,
            correlator: Box::new(IdentifierCorrelator),
        })
    }
    pub fn builtins(config: &StreamConfig) -> Result<Self> {
        let mut r = Self::new(config.max_detectors)?;
        for k in [
            Kind::Dnp3,
            Kind::Modbus,
            Kind::Dns,
            Kind::Http,
            Kind::Tls,
            Kind::Quic,
            Kind::Dhcp,
            Kind::Dhcpv6,
            Kind::Smb,
        ] {
            r.register(Box::new(Builtin(k)))?;
        }
        Ok(r)
    }
    pub fn register(&mut self, p: Box<dyn AnalyzerPlugin>) -> Result<()> {
        if self.plugins.len() >= self.max
            || p.protocol().is_empty()
            || self
                .plugins
                .iter()
                .any(|old| old.protocol() == p.protocol())
        {
            return Err(malformed(
                "registry",
                "duplicate/empty protocol name or registry full",
            ));
        }
        self.plugins.push(p);
        Ok(())
    }
    pub fn set_correlator(&mut self, c: Box<dyn TransactionCorrelator>) {
        self.correlator = c;
    }
    pub fn correlate(
        &self,
        records: &[MessageRecord],
        sink: &mut dyn EventSink,
        max: usize,
    ) -> Result<()> {
        self.correlator.correlate(records, sink, max)
    }
    pub fn names(&self) -> Vec<&'static str> {
        self.plugins.iter().map(|p| p.protocol()).collect()
    }
    fn selection(
        &self,
        ctx: &Context,
        bytes: &EvidenceBytes,
        c: &StreamConfig,
        sink: &mut dyn EventSink,
    ) -> Result<Vec<usize>> {
        let prefix = &bytes.data()[..bytes.len().min(c.max_probe_bytes)];
        let input = ProbeInput {
            transport: ctx.transport,
            source_port: ctx.source.port,
            destination_port: ctx.destination.port,
            prefix,
        };
        let mut selected = Vec::new();
        let mut observations = Vec::new();
        for (i, p) in self.plugins.iter().enumerate() {
            let result = p.detect(&input);
            let data = match result {
                ProbeResult::NoMatch => Json::object([
                    ("detector", p.protocol().into()),
                    ("result", "no_match".into()),
                ]),
                ProbeResult::NeedMore { minimum_total } => {
                    if minimum_total <= prefix.len() {
                        return Err(malformed("detector", "invalid NeedMore contract"));
                    }
                    Json::object([
                        ("detector", p.protocol().into()),
                        ("result", "need_more".into()),
                        ("minimum_total", minimum_total.into()),
                        (
                            "probe_budget_exceeded",
                            (minimum_total > c.max_probe_bytes).into(),
                        ),
                    ])
                }
                ProbeResult::Match {
                    protocol,
                    strength,
                    examined_bytes,
                    reason,
                } => {
                    if protocol != p.protocol()
                        || examined_bytes == 0
                        || examined_bytes > prefix.len()
                    {
                        return Err(malformed(
                            "detector",
                            "invalid successful extent or protocol identity",
                        ));
                    }
                    selected.push(i);
                    Json::object([
                        ("detector", protocol.into()),
                        ("result", "match".into()),
                        ("strength", format!("{strength:?}").into()),
                        ("examined_bytes", examined_bytes.into()),
                        ("reason", reason.into()),
                    ])
                }
            };
            observations.push(data);
        }
        let mut hinted = false;
        if selected.is_empty() && c.allow_port_hints {
            for (i, p) in self.plugins.iter().enumerate() {
                let ports = match p.protocol() {
                    "dnp3" => &c.base.dnp3_ports,
                    "modbus" => &c.base.modbus_ports,
                    _ => continue,
                };
                if ports.contains(&ctx.source.port) || ports.contains(&ctx.destination.port) {
                    selected.push(i);
                    hinted = true;
                }
            }
        }
        let status = if selected.len() > 1 {
            EvidenceStatus::Ambiguous
        } else if selected.is_empty() {
            EvidenceStatus::Unsupported
        } else {
            EvidenceStatus::Candidate
        };
        let mut e = Event::new(
            EventKind::Detection,
            status,
            Json::object([
                ("results", Json::Array(observations)),
                (
                    "selected",
                    Json::array(selected.iter().map(|i| self.plugins[*i].protocol().into())),
                ),
                ("configured_port_fallback", hinted.into()),
                ("every_match_retained", true.into()),
            ]),
        );
        e.session = Some(ctx.session);
        e.direction = Some(ctx.direction);
        e.evidence = Evidence::bytes(&bytes.slice(0..prefix.len())?);
        sink.emit(&e)?;
        Ok(selected)
    }
    pub fn stream(
        &self,
        ctx: &Context,
        stream: &StreamResult,
        c: &StreamConfig,
        output: &mut RegistryOutput<'_>,
    ) -> Result<()> {
        self.streams(&[(ctx.clone(), stream)], c, output)
    }

    /// Analyze reconstructed directions in original capture-record order.
    ///
    /// TCP reconstruction necessarily stores each direction independently, but
    /// stateful application protocols can depend on the observed ordering across
    /// both directions. Each contiguous reconstructed chunk remains an isolated
    /// analyzer unit (the pre-existing gap boundary), while source-span pieces
    /// are fed to those analyzers in packet-record order. This does not claim
    /// endpoint execution order; it preserves only the capture's observed order.
    pub fn streams(
        &self,
        inputs: &[(Context, &StreamResult)],
        c: &StreamConfig,
        output: &mut RegistryOutput<'_>,
    ) -> Result<()> {
        struct BufferedAnalysis {
            sink: BufferedSink,
            context: Context,
            records: Vec<MessageRecord>,
            confirmations: Vec<Dnp3StreamingConfirmationRecord>,
            fallback_frame: u64,
            fallback_record_offset: u64,
        }
        struct ScheduledEvent {
            frame: u64,
            record_offset: u64,
            stream_offset: i64,
            direction: u8,
            analysis: usize,
            local_id: u64,
        }

        let run_id = output.sink.run_id().to_owned();
        // A frame consumes at least one plugin event. Only defer decoding if
        // the native allowance can actually exclude a frame in this window.
        let schedule_modbus = c.base.limits.max_protocol_messages < *output.remaining;
        let mut pending = Vec::new();
        let mut analyses = Vec::new();
        let mut buffered_bytes = 0usize;
        for (ctx, stream) in inputs {
            for chunk in &stream.chunks {
                let indices = self.selection(ctx, &chunk.bytes, c, output.sink)?;
                let mut context = ctx.clone();
                context.ambiguous = ctx.ambiguous || indices.len() > 1;
                // The runner has already evaluated the complete flow's gaps,
                // conflicts and SYN anchor. Preserve that verdict for every
                // event produced from this contiguous chunk.
                context.boundary_verified = ctx.boundary_verified;
                let fallback = chunk
                    .bytes
                    .packets()
                    .into_iter()
                    .max_by_key(|packet| (packet.frame, packet.record_offset));
                let mut frames = Vec::new();
                let mut analysis = BufferedAnalysis {
                    context,
                    sink: BufferedSink {
                        run_id: run_id.clone(),
                        events: Vec::new(),
                        retained_bytes: 0,
                        byte_limit: c
                            .max_event_bytes
                            .checked_sub(buffered_bytes)
                            .ok_or_else(|| Error::limit("bidirectional_event_buffer"))?,
                        per_event_limit: c.max_event_bytes,
                    },
                    records: Vec::new(),
                    confirmations: Vec::new(),
                    fallback_frame: fallback.map_or(u64::MAX, |packet| packet.frame),
                    fallback_record_offset: fallback
                        .map_or(u64::MAX, |packet| packet.record_offset),
                };
                for index in indices {
                    let factory = &self.plugins[index];
                    let Some(mut analyzer) = factory.stream(AnalyzerLimits::from_config(c)) else {
                        continue;
                    };
                    let mut out = Output {
                        context: &analysis.context,
                        sink: &mut analysis.sink,
                        records: &mut analysis.records,
                        dnp3_confirmations: &mut analysis.confirmations,
                        remaining: output.remaining,
                        max_message_bytes: c.max_plugin_bytes,
                        native: &c.base.limits,
                        modbus_queue: schedule_modbus.then_some(&mut frames),
                        sink_failed: false,
                    };
                    let result = analyzer
                        .push(
                            &StreamInput {
                                offset: chunk.offset,
                                bytes: &chunk.bytes,
                                boundary_verified: ctx.boundary_verified,
                            },
                            &mut out,
                        )
                        .and_then(|_| analyzer.finish(&mut out));
                    if let Err(error) = result {
                        if out.sink_failed {
                            return Err(error);
                        }
                        out.issue(factory.protocol(), error.to_string(), &chunk.bytes)?;
                    }
                    if analyzer.retained_bytes() > c.max_plugin_bytes {
                        return Err(Error::limit("plugin_retained_bytes"));
                    }
                }
                if !frames.is_empty() || !analysis.sink.events.is_empty() {
                    pending.extend(frames.into_iter().map(|frame| (analyses.len(), frame)));
                    buffered_bytes = buffered_bytes
                        .checked_add(analysis.sink.retained_bytes)
                        .filter(|bytes| *bytes <= c.max_event_bytes)
                        .ok_or_else(|| Error::limit("bidirectional_event_buffer"))?;
                    analyses.push(analysis);
                }
            }
        }

        pending.sort_by_cached_key(|(index, frame)| {
            let completion = frame
                .raw
                .spans()
                .iter()
                .map(|s| (s.packet.frame, s.packet.record_offset))
                .max();
            (
                completion,
                frame.offset,
                analyses[*index].context.direction,
                *index,
            )
        });
        let native_limit = c.base.limits.max_protocol_messages;
        let limits = AnalyzerLimits::from_config(c);
        for (ordinal, (index, frame)) in pending.into_iter().enumerate() {
            let analysis = &mut analyses[index];
            let previous = analysis.sink.retained_bytes;
            analysis.sink.byte_limit = previous + (c.max_event_bytes - buffered_bytes);
            // The framer reserved this event when it retained the ADU.
            let mut reserved = 1;
            let mut out = Output {
                context: &analysis.context,
                sink: &mut analysis.sink,
                records: &mut analysis.records,
                dnp3_confirmations: &mut analysis.confirmations,
                remaining: &mut reserved,
                max_message_bytes: c.max_plugin_bytes,
                native: &c.base.limits,
                modbus_queue: None,
                sink_failed: false,
            };
            if ordinal < native_limit {
                emit_modbus(&frame.raw, frame.offset, frame.boundary, &mut out, &limits)?;
            } else {
                out.issue("modbus", "modbus_protocol_messages", &frame.raw)?;
            }
            buffered_bytes += analysis.sink.retained_bytes - previous;
        }

        let mut scheduled = Vec::new();
        for (analysis_index, analysis) in analyses.iter().enumerate() {
            for (event_index, event) in analysis.sink.events.iter().enumerate() {
                let completion = event
                    .evidence
                    .packets
                    .iter()
                    .max_by_key(|packet| (packet.frame, packet.record_offset));
                scheduled.push(ScheduledEvent {
                    frame: completion.map_or(analysis.fallback_frame, |packet| packet.frame),
                    record_offset: completion.map_or(analysis.fallback_record_offset, |packet| {
                        packet.record_offset
                    }),
                    stream_offset: event.stream_range.map_or(i64::MAX, |range| range.0),
                    direction: event.direction.unwrap_or(u8::MAX),
                    analysis: analysis_index,
                    local_id: u64::try_from(event_index + 1)
                        .map_err(|_| Error::limit("buffered_plugin_events"))?,
                });
            }
        }
        scheduled.sort_by_key(|event| {
            (
                event.frame,
                event.record_offset,
                event.stream_offset,
                event.direction,
                event.analysis,
                event.local_id,
            )
        });
        let mut actual_ids = analyses
            .iter()
            .map(|analysis| vec![None; analysis.sink.events.len()])
            .collect::<Vec<_>>();
        for scheduled_event in scheduled {
            let index = usize::try_from(scheduled_event.local_id - 1)
                .map_err(|_| Error::limit("buffered_plugin_events"))?;
            let mut event = analyses[scheduled_event.analysis].sink.events[index].clone();
            for related in &mut event.related_events {
                let related_index = usize::try_from(
                    related
                        .checked_sub(1)
                        .ok_or_else(|| Error::limit("buffered_related_event"))?,
                )
                .map_err(|_| Error::limit("buffered_related_event"))?;
                *related = actual_ids[scheduled_event.analysis]
                    .get(related_index)
                    .and_then(|id| *id)
                    .ok_or_else(|| Error::limit("buffered_related_event_order"))?;
            }
            let actual = output.sink.emit(&event)?;
            actual_ids[scheduled_event.analysis][index] = Some(actual);
        }
        for (analysis_index, analysis) in analyses.into_iter().enumerate() {
            for mut record in analysis.records {
                record.event = remap_buffered_event(record.event, &actual_ids[analysis_index])?;
                output.records.push(record);
            }
            for mut confirmation in analysis.confirmations {
                confirmation.event =
                    remap_buffered_event(confirmation.event, &actual_ids[analysis_index])?;
                output.dnp3_confirmations.push(confirmation);
            }
        }
        Ok(())
    }
    pub fn datagram(
        &self,
        ctx: &Context,
        bytes: &EvidenceBytes,
        c: &StreamConfig,
        output: &mut RegistryOutput<'_>,
    ) -> Result<()> {
        let indices = self.selection(ctx, bytes, c, output.sink)?;
        let mut context = ctx.clone();
        context.ambiguous = ctx.ambiguous || indices.len() > 1;
        context.boundary_verified = true;
        for index in indices {
            let factory = &self.plugins[index];
            let Some(mut analyzer) = factory.datagram(AnalyzerLimits::from_config(c)) else {
                continue;
            };
            let mut out = Output {
                context: &context,
                sink: output.sink,
                records: output.records,
                dnp3_confirmations: output.dnp3_confirmations,
                remaining: output.remaining,
                max_message_bytes: c.max_plugin_bytes,
                native: &c.base.limits,
                modbus_queue: None,
                sink_failed: false,
            };
            if let Err(e) = analyzer.analyze(&DatagramInput { bytes }, &mut out) {
                if out.sink_failed {
                    return Err(e);
                }
                out.issue(factory.protocol(), e.to_string(), bytes)?;
            }
            if analyzer.retained_bytes() > c.max_plugin_bytes {
                return Err(Error::limit("plugin_retained_bytes"));
            }
        }
        Ok(())
    }
}
