//! In-process, trusted-code extension API. Limits constrain built-ins and outputs;
//! they are not a CPU/memory sandbox for arbitrary third-party Rust code.
//!
//! The [`Registry`] keeps its plugins in `pcap_evidence_protocols::registry::Registry`,
//! the registry the snapshot engine dispatches through. Nothing here names a
//! protocol. Transactions come from the one correlator,
//! `pcap_evidence_protocols::transaction`: a protocol with typed rules there
//! (DNP3, Modbus) [`Retained`] its messages and correlates them when the window
//! closes; other plugins emit [`MessageRecord`]s for the replaceable
//! [`TransactionCorrelator`].
use crate::{
    config::StreamConfig,
    events::{
        Detection, DetectorResult, Event, EventSink, Evidence, EvidenceStatus, IssueDetail,
        Message, ProtocolIssue,
    },
    malformed, Error, Result,
};
use builtin::{Builtin, Kind};
use pcap_evidence_core::{
    json::Json,
    provenance::EvidenceBytes,
    tcp::{Acknowledgement, Missing, StreamResult},
    wire::Endpoint,
    Limits,
};
use pcap_evidence_protocols::{
    registry::{self, Refusal, Violation},
    ProbeInput, ProbeResult, ProbeTransport, ProtocolId,
};
use std::any::Any;
use std::collections::BTreeSet;
use std::sync::Arc;

mod builtin;
mod correlate;
mod dnp_workflow;
pub use correlate::IdentifierCorrelator;
/// A stream plugin's detector is the protocol registry's entry trait.
pub use pcap_evidence_protocols::registry::Detector as ProtocolDetector;
pub use pcap_evidence_protocols::transaction::Spent;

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
impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Response => "response",
            Self::Unknown => "unknown",
        }
    }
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
    /// [`Context::transport_loss`] of the message's flow.
    pub transport_loss: bool,
    /// [`Context::goes_on`]
    pub goes_on: [bool; 2],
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
    /// The bytes are open to more than one interpretation: transport loss, a
    /// flow anomaly or more than one selected analyzer.
    pub ambiguous: bool,
    /// [`Context::ambiguous`] for a reason other than transport loss: a flow
    /// anomaly or more than one selected analyzer.
    pub ambiguous_beyond_loss: bool,
    /// More than one analyzer was selected for these bytes.
    pub competing_analyzers: bool,
    /// A packet of the flow has no exact capture time.
    pub untimed: bool,
    /// [`FlowResult::acknowledgements`](pcap_evidence_core::tcp::FlowResult) of the flow.
    pub acknowledgements: Arc<[Acknowledgement]>,
    /// [`FlowResult::missing`](pcap_evidence_core::tcp::FlowResult::missing) of the flow.
    pub missing: Option<Arc<Missing>>,
    pub boundary_verified: bool,
    /// The SYN of the direction was seen, and its stream could be put together. A
    /// loss can follow, so this alone says nothing about one message.
    pub anchored: bool,
    /// The flow lost or rejected transport bytes in this window: a gap, a
    /// rejected overlap, uncertain payload or a reconstruction error.
    pub transport_loss: bool,
    /// Whether an earlier window can hold packets of the same connection, and a later one.
    pub goes_on: [bool; 2],
}
pub struct StreamInput<'a> {
    pub offset: i64,
    pub bytes: &'a EvidenceBytes,
    pub boundary_verified: bool,
    /// The input starts its direction's stream at the SYN-anchored first byte.
    pub start_anchored: bool,
}
pub struct DatagramInput<'a> {
    pub bytes: &'a EvidenceBytes,
}

/// Protocol state an analyzer keeps after its chunk for a projection made when the
/// analysis window closes. `events` are the ids of events the state refers to;
/// the registry rewrites them to sink ids before the window closes.
pub struct Retained {
    plugin: usize,
    events: Vec<u64>,
    state: Box<dyn Any + Send>,
}
impl Retained {
    pub fn events(&self) -> &[u64] {
        &self.events
    }
    /// The state, if it has type `T`.
    pub fn state<T: Any>(&self) -> Option<&T> {
        self.state.downcast_ref()
    }
}

/// A protocol issue a plugin keeps as competing evidence for its window-close
/// correlation ([`AnalyzerPlugin::issue_key`]); retained with the issue's event.
#[derive(Clone, Debug)]
pub struct IssueEvidence {
    pub key: String,
    pub context: Context,
    /// The capture the issue's bytes are bound to, if they are.
    pub capture: Option<[u8; 32]>,
    /// Where they begin in their stream, if the plugin says so ([`Output::issue_at`]).
    pub at: Option<i64>,
}

/// A unit an analyzer defers until every direction of the flow is framed, so that
/// a per-flow message allowance is spent in capture completion order.
pub struct Deferred {
    pub raw: EvidenceBytes,
    pub offset: i64,
    pub boundary: bool,
}

/// The `protocol.issue` reason for an analyzer that returned an error
/// ([`Output::error_issue`]).
pub const ANALYZER_REJECTED: &str = "analyzer_rejected";

/// The longest correlation key or compatibility string a message may carry.
const MAX_HINT_BYTES: usize = 2048;

pub struct Output<'a> {
    pub context: &'a Context,
    pub sink: &'a mut dyn EventSink,
    pub records: &'a mut Vec<MessageRecord>,
    pub remaining: &'a mut usize,
    pub max_message_bytes: usize,
    /// Configured server ports of this plugin's protocol, if it has any.
    pub ports: &'a [u16],
    native: &'a Limits,
    retained: &'a mut Vec<Retained>,
    deferred: Option<&'a mut Vec<(usize, Deferred)>>,
    plugin: usize,
    rules: &'a dyn AnalyzerPlugin,
    fatal: bool,
}

/// Mutable sinks shared by one registry invocation. Keeping these together
/// prevents the registry entry points from accumulating unrelated arguments.
pub struct RegistryOutput<'a> {
    pub sink: &'a mut dyn EventSink,
    pub records: &'a mut Vec<MessageRecord>,
    pub retained: &'a mut Vec<Retained>,
    pub remaining: &'a mut usize,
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
            .json(&self.run_id, sequence)?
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
    /// The configured native limits of the run.
    pub fn native(&self) -> &Limits {
        self.native
    }

    /// Emits a prepared event. A sink failure ends the analysis instead of
    /// becoming a protocol issue.
    pub fn emit(&mut self, event: &Event) -> Result<u64> {
        match self.sink.emit(event) {
            Ok(id) => Ok(id),
            Err(error) => {
                self.fatal = true;
                Err(error)
            }
        }
    }

    /// Ends the analysis with `error` instead of reporting it as a protocol
    /// issue. For a failure after which this window's evidence must not be
    /// judged at all, such as an exhausted correlation budget (policy 10):
    /// as an issue, the correlator would still judge the surviving messages.
    pub fn abort(&mut self, error: Error) -> Error {
        self.fatal = true;
        error
    }

    /// Keeps protocol state for this plugin's window-close projection.
    pub fn retain(&mut self, events: Vec<u64>, state: Box<dyn Any + Send>) {
        self.retained.push(Retained {
            plugin: self.plugin,
            events,
            state,
        });
    }

    /// Whether units are deferred in this invocation; see [`Deferred`].
    pub fn deferring(&self) -> bool {
        self.deferred.is_some()
    }

    /// Defers a unit and reserves the event it will produce.
    pub fn defer(&mut self, unit: Deferred) -> Result<()> {
        let Some(queue) = &mut self.deferred else {
            return Err(malformed("plugin", "deferral is not active"));
        };
        *self.remaining = self
            .remaining
            .checked_sub(1)
            .ok_or_else(|| Error::limit("plugin_events"))?;
        queue.push((self.plugin, unit));
        Ok(())
    }

    /// Emits a message. A plugin's data is a JSON object (`Json` converts to
    /// [`Message::Plugin`]); the built-in plugins pass their typed shapes.
    pub fn message(
        &mut self,
        protocol: &'static str,
        bytes: &EvidenceBytes,
        range: Option<(i64, i64)>,
        data: impl Into<Message>,
        hint: Option<CorrelationHint>,
        complete: bool,
    ) -> Result<u64> {
        let status = if complete {
            EvidenceStatus::Candidate
        } else {
            EvidenceStatus::Incomplete
        };
        self.emit_message(protocol, bytes, range, data.into(), hint, status)
    }

    fn emit_message(
        &mut self,
        protocol: &'static str,
        bytes: &EvidenceBytes,
        range: Option<(i64, i64)>,
        data: Message,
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
        if hint.as_ref().is_some_and(|hint| {
            hint.key.len() > MAX_HINT_BYTES || hint.compatibility.len() > MAX_HINT_BYTES
        }) {
            return Err(malformed(
                "correlation_hint",
                format!("exceeds the correlation key bound of {MAX_HINT_BYTES} bytes"),
            ));
        }
        *self.remaining -= 1;
        let status = if self.context.ambiguous {
            EvidenceStatus::Ambiguous
        } else {
            status
        };
        let mut e = Event::new(status, data);
        e.session = Some(self.context.session);
        e.direction = Some(self.context.direction);
        e.protocol = Some(protocol.into());
        e.evidence = Evidence::bytes(bytes);
        e.stream_range = range;
        let id = self.emit(&e)?;
        if let Some(hint) = hint {
            self.records.push(MessageRecord {
                event: id,
                session: self.context.session,
                direction: self.context.direction,
                protocol,
                hint,
                complete,
                ambiguous: self.context.ambiguous,
                boundary_verified: self.context.boundary_verified,
                transport_loss: self.context.transport_loss,
                goes_on: self.context.goes_on,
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
        self.issue_with(protocol, code, bytes, Vec::new())
    }
    /// The issue for an analyzer that failed on `bytes`: reason
    /// [`ANALYZER_REJECTED`] with the error as `{"code", "field"}`, never its
    /// text.
    pub fn error_issue(
        &mut self,
        protocol: &'static str,
        error: &Error,
        bytes: &EvidenceBytes,
    ) -> Result<()> {
        self.issue_with(
            protocol,
            ANALYZER_REJECTED,
            bytes,
            vec![("error", error.json())],
        )
    }
    /// [`Output::issue`] with `fields` added to the issue's data.
    pub fn issue_with(
        &mut self,
        protocol: &'static str,
        code: impl Into<String>,
        bytes: &EvidenceBytes,
        fields: Vec<(&'static str, Json)>,
    ) -> Result<()> {
        self.issue_event(protocol, code, bytes, fields).map(drop)
    }
    /// [`Output::issue_with`] for bytes that begin at the stream offset `at`, so that the
    /// issue does not compete with what was complete before them.
    pub fn issue_at(
        &mut self,
        protocol: &'static str,
        code: impl Into<String>,
        bytes: &EvidenceBytes,
        at: i64,
        fields: Vec<(&'static str, Json)>,
    ) -> Result<()> {
        let retained = self.retained.len();
        self.issue_with(protocol, code, bytes, fields)?;
        for kept in &mut self.retained[retained..] {
            if let Some(evidence) = kept.state.downcast_mut::<IssueEvidence>() {
                evidence.at = Some(at);
            }
        }
        Ok(())
    }
    /// [`Output::issue_with`], returning the issue's event id for a state the
    /// plugin retains ([`Output::retain`]).
    pub fn issue_event(
        &mut self,
        protocol: &'static str,
        code: impl Into<String>,
        bytes: &EvidenceBytes,
        fields: Vec<(&'static str, Json)>,
    ) -> Result<u64> {
        self.issue_event_citing(protocol, code, bytes, || Ok(Evidence::bytes(bytes)), fields)
    }
    /// [`Self::issue_event`] whose evidence is what `evidence` builds (for
    /// example only the packets a decoder named for the issue) rather than all
    /// of `bytes`, which still scopes the issue's key and capture. `evidence`
    /// runs only once the event budget admits the issue.
    pub fn issue_event_citing(
        &mut self,
        protocol: &'static str,
        code: impl Into<String>,
        bytes: &EvidenceBytes,
        evidence: impl FnOnce() -> Result<Evidence>,
        fields: Vec<(&'static str, Json)>,
    ) -> Result<u64> {
        if *self.remaining == 0 {
            return Err(Error::limit("plugin_events"));
        }
        let evidence = evidence()?;
        *self.remaining -= 1;
        let code: String = code.into();
        let key = self.rules.issue_key(&code, bytes, self);
        let mut e = Event::new(
            EvidenceStatus::Incomplete,
            ProtocolIssue {
                reason: code,
                detail: IssueDetail::Fields(fields),
            },
        );
        e.session = Some(self.context.session);
        e.direction = Some(self.context.direction);
        e.protocol = Some(protocol.into());
        e.evidence = evidence;
        let event = self.emit(&e)?;
        if let Some(key) = key {
            let evidence = IssueEvidence {
                key,
                context: self.context.clone(),
                capture: bytes.capture_scope(),
                at: None,
            };
            self.retain(vec![event], Box::new(evidence));
        }
        Ok(event)
    }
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
    /// Called only when an entire UDP payload fits the configured probe budget.
    fn detect_datagram(&self, input: &ProbeInput<'_>) -> ProbeResult {
        self.detect(input)
    }
    fn stream(&self, limits: AnalyzerLimits) -> Option<Box<dyn StreamAnalyzer>>;
    fn datagram(&self, limits: AnalyzerLimits) -> Option<Box<dyn DatagramAnalyzer>>;
    /// Whether the plugin can read a chunk that starts or ends inside a message. It
    /// then also reads the chunks of its connection that its probe does not match.
    fn resumes(&self) -> bool {
        false
    }
    /// Whether nothing else begins like this protocol, so that a direction which does has
    /// no other one, whatever its port says.
    fn names_itself(&self) -> bool {
        false
    }
    /// The key under which a protocol issue of this plugin is [`Retained`] as
    /// competing evidence ([`IssueEvidence`]) for its window-close correlation.
    fn issue_key(&self, _code: &str, _bytes: &EvidenceBytes, _out: &Output<'_>) -> Option<String> {
        None
    }
    /// Emits a [`Deferred`] unit; `admitted` is false once the flow's native message
    /// allowance is spent.
    fn emit_deferred(
        &self,
        _unit: &Deferred,
        _admitted: bool,
        _limits: &AnalyzerLimits,
        _out: &mut Output<'_>,
    ) -> Result<()> {
        Err(malformed("plugin", "deferred unit without an emitter"))
    }
    /// Projects the state this plugin [`Retained`] in a window that is closing, in
    /// the order it was retained, under the run's configuration.
    /// `spent` is the window's transaction budget, shared by every
    /// transaction correlator of the window.
    fn close_window(
        &self,
        _retained: &[&Retained],
        _sink: &mut dyn EventSink,
        _config: &StreamConfig,
        _spent: &mut Spent,
    ) -> Result<()> {
        Ok(())
    }
}
/// Correlates the [`MessageRecord`]s of one closing window under the configured
/// `max_correlation_checks` and `max_protocol_messages`; `spent` is the
/// window's transaction budget, shared with the plugins' own correlators.
pub trait TransactionCorrelator: Send + Sync {
    fn correlate(
        &self,
        records: &[MessageRecord],
        sink: &mut dyn EventSink,
        limits: &Limits,
        spent: &mut Spent,
    ) -> Result<()>;
}

/// What the chunks of a connection show about all of them: plugins that match one.
#[derive(Clone, Default)]
struct Connection {
    /// Those that can go on after a loss ([`AnalyzerPlugin::resumes`]).
    resuming: BTreeSet<usize>,
    /// Those that match on their own port.
    on_their_port: BTreeSet<usize>,
}

/// The stream engine's plugins, kept in the protocol registry, with the
/// replaceable transaction correlator.
pub struct Registry {
    plugins: registry::Registry<dyn AnalyzerPlugin>,
    correlator: Box<dyn TransactionCorrelator>,
}
impl Registry {
    pub fn new(max: usize) -> Result<Self> {
        if max == 0 || max > 64 {
            return Err(Error::limit("detectors"));
        }
        Ok(Self {
            plugins: registry::Registry::new(max),
            correlator: Box::new(IdentifierCorrelator),
        })
    }
    pub fn builtins(config: &StreamConfig) -> Result<Self> {
        let mut r = Self::new(config.max_detectors)?;
        for k in [
            Kind::Dnp3,
            Kind::Modbus,
            Kind::Iec104,
            Kind::Dns,
            Kind::Http,
            Kind::Tls,
            Kind::Quic,
            Kind::Dhcp,
            Kind::Dhcpv6,
            Kind::Smb,
            Kind::Ntp,
        ] {
            r.register(Box::new(Builtin(k)))?;
        }
        Ok(r)
    }
    pub fn register(&mut self, p: Box<dyn AnalyzerPlugin>) -> Result<()> {
        self.plugins.register(p).map_err(|_: Refusal| {
            malformed("registry", "duplicate/empty protocol name or registry full")
        })
    }
    pub fn set_correlator(&mut self, c: Box<dyn TransactionCorrelator>) {
        self.correlator = c;
    }
    pub fn correlate(
        &self,
        records: &[MessageRecord],
        sink: &mut dyn EventSink,
        limits: &Limits,
        spent: &mut Spent,
    ) -> Result<()> {
        self.correlator.correlate(records, sink, limits, spent)
    }
    /// Gives each plugin the state it retained in a closing window, in
    /// registration order.
    pub fn close_window(
        &self,
        retained: &[Retained],
        sink: &mut dyn EventSink,
        config: &StreamConfig,
        spent: &mut Spent,
    ) -> Result<()> {
        for (index, plugin) in self.plugins.entries().iter().enumerate() {
            let own: Vec<&Retained> = retained.iter().filter(|r| r.plugin == index).collect();
            if !own.is_empty() {
                plugin.close_window(&own, sink, config, spent)?;
            }
        }
        Ok(())
    }
    pub fn names(&self) -> Vec<&'static str> {
        self.plugins.names()
    }
    /// Each registered protocol with whether it analyzes TCP streams and UDP
    /// datagrams, in registration order.
    pub fn transports(&self, limits: &AnalyzerLimits) -> Vec<(&'static str, bool, bool)> {
        self.plugins
            .entries()
            .iter()
            .map(|plugin| {
                (
                    plugin.protocol(),
                    plugin.stream(limits.clone()).is_some(),
                    plugin.datagram(limits.clone()).is_some(),
                )
            })
            .collect()
    }
    fn plugin(&self, index: usize) -> &dyn AnalyzerPlugin {
        &*self.plugins.entries()[index]
    }
    /// The configured server ports of a plugin's protocol, if it is a built-in one.
    fn ports<'c>(&self, index: usize, c: &'c StreamConfig) -> &'c [u16] {
        ProtocolId::from_name(self.plugin(index).protocol()).map_or(&[], |id| c.base.ports(id))
    }
    /// Those of `plugins` whose configured port one of both sides has. None where ports
    /// are not to be used.
    fn on_their_port(&self, plugins: &[usize], ctx: &Context, c: &StreamConfig) -> Vec<usize> {
        let sides = [ctx.source.port, ctx.destination.port];
        let own = |i: &usize| {
            let ports = self.ports(*i, c);
            c.allow_port_hints && sides.iter().any(|port| ports.contains(port))
        };
        plugins.iter().copied().filter(own).collect()
    }
    /// Every detector's answer for a chunk, and the plugins that match.
    fn detect(
        &self,
        ctx: &Context,
        bytes: &EvidenceBytes,
        c: &StreamConfig,
    ) -> Result<(Vec<DetectorResult>, Vec<usize>)> {
        let prefix = &bytes.data()[..bytes.len().min(c.max_probe_bytes)];
        let input = ProbeInput {
            transport: ctx.transport,
            source_port: ctx.source.port,
            destination_port: ctx.destination.port,
            prefix,
        };
        let mut selected = Vec::new();
        let mut observations = Vec::new();
        let complete_udp = ctx.transport == ProbeTransport::Udp && bytes.len() == prefix.len();
        let observations_for_input = self.plugins.detect_with(&input, |plugin, probe| {
            if complete_udp {
                plugin.detect_datagram(probe)
            } else {
                plugin.detect(probe)
            }
        });
        for (i, (p, result)) in observations_for_input.enumerate() {
            let result = match result {
                Err(Violation::NeedMoreWithinPrefix) => {
                    return Err(malformed("detector", "invalid NeedMore contract"));
                }
                Err(Violation::InvalidMatch) => {
                    return Err(malformed(
                        "detector",
                        "invalid successful extent or protocol identity",
                    ));
                }
                Ok(ProbeResult::NoMatch) => DetectorResult::NoMatch {
                    detector: p.protocol(),
                },
                Ok(ProbeResult::NeedMore { minimum_total }) => DetectorResult::NeedMore {
                    detector: p.protocol(),
                    minimum_total,
                    probe_budget_exceeded: minimum_total > c.max_probe_bytes,
                },
                Ok(ProbeResult::Match {
                    protocol,
                    strength,
                    examined_bytes,
                    reason,
                }) => {
                    selected.push(i);
                    DetectorResult::Match {
                        protocol,
                        strength,
                        examined_bytes,
                        reason,
                    }
                }
            };
            observations.push(result);
        }
        Ok((observations, selected))
    }
    /// The plugins that read a chunk: those that match and those that go on after a loss.
    /// Bytes of one protocol can look like a frame of another, so a match on its own port
    /// decides, whichever chunk of the connection has it, as in the snapshot engine. Without
    /// any plugin, the configured ports name them.
    fn selection(
        &self,
        ctx: &Context,
        bytes: &EvidenceBytes,
        (observations, matching): (Vec<DetectorResult>, Vec<usize>),
        connection: &Connection,
        c: &StreamConfig,
        sink: &mut dyn EventSink,
    ) -> Result<Vec<usize>> {
        let prefix = bytes.len().min(c.max_probe_bytes);
        let mut found: BTreeSet<usize> =
            self.on_their_port(&matching, ctx, c).into_iter().collect();
        found.extend(&connection.on_their_port);
        if found.is_empty() {
            found.extend(&matching);
            found.extend(&connection.resuming);
        }
        let mut selected: Vec<usize> = found.into_iter().collect();
        let resumed: Vec<usize> = selected
            .iter()
            .copied()
            .filter(|i| !matching.contains(i))
            .collect();
        let mut hinted = false;
        if selected.is_empty() {
            let all: Vec<usize> = (0..self.plugins.entries().len()).collect();
            selected = self.on_their_port(&all, ctx, c);
            hinted = !selected.is_empty();
        }
        let status = if selected.len() > 1 {
            EvidenceStatus::Ambiguous
        } else if selected.is_empty() {
            EvidenceStatus::Unsupported
        } else {
            EvidenceStatus::Candidate
        };
        let mut e = Event::new(
            status,
            Detection {
                results: observations,
                selected: selected
                    .iter()
                    .map(|i| self.plugin(*i).protocol())
                    .collect(),
                selected_from_connection: resumed
                    .iter()
                    .map(|i| self.plugin(*i).protocol())
                    .collect(),
                configured_port_fallback: hinted,
            },
        );
        e.session = Some(ctx.session);
        e.direction = Some(ctx.direction);
        e.evidence = Evidence::bytes(&bytes.slice(0..prefix)?);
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
            retained: Vec<Retained>,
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
        // A unit consumes at least one plugin event. Only defer decoding if
        // the native allowance can actually exclude a unit in this window.
        let defer = c.base.limits.max_protocol_messages < *output.remaining;
        let mut pending = Vec::new();
        let mut analyses = Vec::new();
        let mut buffered_bytes = 0usize;
        let mut detected = Vec::new();
        let mut connection = Connection::default();
        for (ctx, stream) in inputs {
            let mut named = false;
            for chunk in &stream.chunks {
                let found = self.detect(ctx, &chunk.bytes, c)?;
                let resuming = found.1.iter().filter(|i| self.plugin(**i).resumes());
                connection.resuming.extend(resuming.copied());
                let first = stream.anchored && chunk.offset == 0;
                named |= first && found.1.iter().any(|i| self.plugin(*i).names_itself());
                if !named {
                    let own = self.on_their_port(&found.1, ctx, c);
                    connection.on_their_port.extend(own);
                }
                detected.push(found);
            }
        }
        let mut detected = detected.into_iter();
        for (ctx, stream) in inputs {
            for chunk in &stream.chunks {
                let found = detected.next().unwrap_or_default();
                // A match at a direction's first byte shows what it carries.
                let settled = stream.anchored && chunk.offset == 0 && !found.1.is_empty();
                let mut connection = connection.clone();
                if settled {
                    connection.resuming.clear();
                }
                let indices =
                    self.selection(ctx, &chunk.bytes, found, &connection, c, output.sink)?;
                let mut context = ctx.clone();
                context.ambiguous = ctx.ambiguous || indices.len() > 1;
                context.ambiguous_beyond_loss = ctx.ambiguous_beyond_loss || indices.len() > 1;
                context.competing_analyzers = ctx.competing_analyzers || indices.len() > 1;
                // The runner has already evaluated the complete flow's gaps,
                // conflicts and SYN anchor. Preserve that verdict for every
                // event produced from this contiguous chunk.
                context.boundary_verified = ctx.boundary_verified;
                let fallback = chunk
                    .bytes
                    .packets()
                    .into_iter()
                    .max_by_key(|packet| (packet.frame, packet.record_offset));
                let mut units = Vec::new();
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
                    retained: Vec::new(),
                    fallback_frame: fallback.map_or(u64::MAX, |packet| packet.frame),
                    fallback_record_offset: fallback
                        .map_or(u64::MAX, |packet| packet.record_offset),
                };
                for index in indices {
                    let factory = self.plugin(index);
                    let Some(mut analyzer) = factory.stream(AnalyzerLimits::from_config(c)) else {
                        continue;
                    };
                    let mut out = Output {
                        context: &analysis.context,
                        sink: &mut analysis.sink,
                        records: &mut analysis.records,
                        remaining: output.remaining,
                        max_message_bytes: c.max_plugin_bytes,
                        ports: self.ports(index, c),
                        native: &c.base.limits,
                        retained: &mut analysis.retained,
                        deferred: defer.then_some(&mut units),
                        plugin: index,
                        rules: factory,
                        fatal: false,
                    };
                    let result = analyzer
                        .push(
                            &StreamInput {
                                offset: chunk.offset,
                                bytes: &chunk.bytes,
                                boundary_verified: ctx.boundary_verified,
                                start_anchored: stream.anchored && chunk.offset == 0,
                            },
                            &mut out,
                        )
                        .and_then(|_| analyzer.finish(&mut out));
                    if let Err(error) = result {
                        // A budget failure is never a protocol finding: the
                        // window's correlators would judge partial messages.
                        if out.fatal || error.code == pcap_evidence_core::ErrorCode::LimitExceeded {
                            return Err(error);
                        }
                        out.error_issue(factory.protocol(), &error, &chunk.bytes)?;
                    }
                    if analyzer.retained_bytes() > c.max_plugin_bytes {
                        return Err(Error::limit("plugin_retained_bytes"));
                    }
                }
                if !units.is_empty() || !analysis.sink.events.is_empty() {
                    pending.extend(
                        units
                            .into_iter()
                            .map(|(plugin, unit)| (analyses.len(), plugin, unit)),
                    );
                    buffered_bytes = buffered_bytes
                        .checked_add(analysis.sink.retained_bytes)
                        .filter(|bytes| *bytes <= c.max_event_bytes)
                        .ok_or_else(|| Error::limit("bidirectional_event_buffer"))?;
                    analyses.push(analysis);
                }
            }
        }

        pending.sort_by_cached_key(|(index, _, unit)| {
            let completion = unit
                .raw
                .spans()
                .iter()
                .map(|s| (s.packet.frame, s.packet.record_offset))
                .max();
            (
                completion,
                unit.offset,
                analyses[*index].context.direction,
                *index,
            )
        });
        let native_limit = c.base.limits.max_protocol_messages;
        let limits = AnalyzerLimits::from_config(c);
        // The allowance is counted per plugin, in completion order.
        let mut ordinals = vec![0usize; self.plugins.entries().len()];
        for (index, plugin, unit) in pending {
            let ordinal = ordinals[plugin];
            ordinals[plugin] += 1;
            let factory = self.plugin(plugin);
            let analysis = &mut analyses[index];
            let previous = analysis.sink.retained_bytes;
            analysis.sink.byte_limit = previous + (c.max_event_bytes - buffered_bytes);
            // The analyzer reserved this unit's first event when it deferred
            // the unit; further events (its issues) draw on what the window
            // has left, and an unused reservation returns to it.
            let mut credit = output
                .remaining
                .checked_add(1)
                .ok_or_else(|| Error::limit("plugin_events"))?;
            let mut out = Output {
                context: &analysis.context,
                sink: &mut analysis.sink,
                records: &mut analysis.records,
                remaining: &mut credit,
                max_message_bytes: c.max_plugin_bytes,
                ports: self.ports(plugin, c),
                native: &c.base.limits,
                retained: &mut analysis.retained,
                deferred: None,
                plugin,
                rules: factory,
                fatal: false,
            };
            factory.emit_deferred(&unit, ordinal < native_limit, &limits, &mut out)?;
            *output.remaining = credit;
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
            for mut retained in analysis.retained {
                for event in &mut retained.events {
                    *event = remap_buffered_event(*event, &actual_ids[analysis_index])?;
                }
                output.retained.push(retained);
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
        let found = self.detect(ctx, bytes, c)?;
        let indices = self.selection(ctx, bytes, found, &Connection::default(), c, output.sink)?;
        let mut context = ctx.clone();
        context.ambiguous = ctx.ambiguous || indices.len() > 1;
        context.ambiguous_beyond_loss = ctx.ambiguous_beyond_loss || indices.len() > 1;
        context.competing_analyzers = ctx.competing_analyzers || indices.len() > 1;
        context.boundary_verified = true;
        for index in indices {
            let factory = self.plugin(index);
            let Some(mut analyzer) = factory.datagram(AnalyzerLimits::from_config(c)) else {
                continue;
            };
            let mut out = Output {
                context: &context,
                sink: output.sink,
                records: output.records,
                remaining: output.remaining,
                max_message_bytes: c.max_plugin_bytes,
                ports: self.ports(index, c),
                native: &c.base.limits,
                retained: output.retained,
                deferred: None,
                plugin: index,
                rules: factory,
                fatal: false,
            };
            if let Err(e) = analyzer.analyze(&DatagramInput { bytes }, &mut out) {
                if out.fatal || e.code == pcap_evidence_core::ErrorCode::LimitExceeded {
                    return Err(e);
                }
                out.error_issue(factory.protocol(), &e, bytes)?;
            }
            if analyzer.retained_bytes() > c.max_plugin_bytes {
                return Err(Error::limit("plugin_retained_bytes"));
            }
        }
        Ok(())
    }
}
