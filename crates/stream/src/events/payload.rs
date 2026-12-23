//! Typed event data, one type per event kind. [`Payload::json`] renders the
//! v2 `data` member: the field names, order and JSON types are the schema's.
//! Integers follow the output integer rule
//! ([`pcap_evidence_core::json::Integer`]); errors are `{"code", "field"}`.
//!
//! Fields hold the values the stream computed. A nested projection made by
//! another crate's typed decoder (core's link and transport metadata, the
//! protocol reports, the run configuration of a protocol report) is carried
//! as that decoder rendered it, because nothing in process reads it. Data a
//! plugin supplies is open-ended and is carried as given ([`Payload::Open`],
//! [`Message::Plugin`], [`IssueDetail::Fields`]).
use super::{message::Message, EventKind};
use crate::config::StreamConfig;
use pcap_evidence_core::{
    json::{Json, JsonBuf},
    provenance::Evidence,
    sha256,
    tcp::OverlapPolicy,
    time::Timestamp,
    tunnel::TunnelPath,
    wire::{Endpoint, Scope},
    Error, Result,
};
use pcap_evidence_protocols::ProbeStrength;
use std::net::IpAddr;

/// The data of one event. Its variant fixes the event's kind.
#[derive(Clone, Debug)]
pub enum Payload {
    CaptureStart(CaptureStart),
    CaptureComplete(CaptureComplete),
    CaptureAborted(CaptureAborted),
    Metadata(Metadata),
    Packet(PacketObserved),
    Network(Network),
    Reassembled(Reassembled),
    FlowStart(FlowStart),
    FlowEnd(FlowEnd),
    StreamChunk(StreamChunk),
    StreamGap(StreamGap),
    StreamConflict(StreamConflict),
    Detection(Detection),
    Message(Message),
    ProtocolIssue(ProtocolIssue),
    Transaction(Transaction),
    Dnp3Confirmation(Dnp3Confirmation),
    Diagnostic(Diagnostic),
    Boundary(Boundary),
    /// An event a plugin builds itself (`Output::emit`, a window-close
    /// projection): open-ended data of the given kind, rendered as given.
    Open(EventKind, Json),
}

impl Payload {
    pub fn kind(&self) -> EventKind {
        match self {
            Self::CaptureStart(_) => EventKind::CaptureStart,
            Self::CaptureComplete(_) => EventKind::CaptureComplete,
            Self::CaptureAborted(_) => EventKind::CaptureAborted,
            Self::Metadata(_) => EventKind::Metadata,
            Self::Packet(_) => EventKind::Packet,
            Self::Network(_) => EventKind::Network,
            Self::Reassembled(_) => EventKind::Reassembled,
            Self::FlowStart(_) => EventKind::FlowStart,
            Self::FlowEnd(_) => EventKind::FlowEnd,
            Self::StreamChunk(_) => EventKind::StreamChunk,
            Self::StreamGap(_) => EventKind::StreamGap,
            Self::StreamConflict(_) => EventKind::StreamConflict,
            Self::Detection(_) => EventKind::Detection,
            Self::Message(_) => EventKind::Message,
            Self::ProtocolIssue(_) => EventKind::ProtocolIssue,
            Self::Transaction(_) => EventKind::Transaction,
            Self::Dnp3Confirmation(_) => EventKind::Dnp3Confirmation,
            Self::Diagnostic(_) => EventKind::Diagnostic,
            Self::Boundary(_) => EventKind::Boundary,
            Self::Open(kind, _) => *kind,
        }
    }

    /// The v2 `data` member.
    pub fn json(&self) -> Json {
        match self {
            Self::CaptureStart(p) => p.json(),
            Self::CaptureComplete(p) => p.json(),
            Self::CaptureAborted(p) => p.json(),
            Self::Metadata(p) => p.json(),
            Self::Packet(p) => p.json(),
            Self::Network(p) => p.json(),
            Self::Reassembled(p) => p.json(),
            Self::FlowStart(p) => p.json(),
            Self::FlowEnd(p) => p.json(),
            Self::StreamChunk(p) => p.json(),
            Self::StreamGap(p) => p.json(),
            Self::StreamConflict(p) => p.json(),
            Self::Detection(p) => p.json(),
            Self::Message(p) => p.json(),
            Self::ProtocolIssue(p) => p.json(),
            Self::Transaction(p) => p.json(),
            Self::Dnp3Confirmation(p) => p.json(),
            Self::Diagnostic(p) => p.json(),
            Self::Boundary(p) => p.json(),
            Self::Open(_, data) => data.clone(),
        }
    }

    /// Write `data` (with any `extensions` appended) directly into `out`,
    /// avoiding deep-cloning nested `Json` subtrees for the hot event kinds.
    pub(crate) fn write_data(
        &self,
        extensions: &[(&'static str, Json)],
        out: &mut JsonBuf<'_>,
    ) -> Result<()> {
        if !extensions.is_empty() {
            let open = self.open_members().ok_or_else(|| {
                Error::new(
                    pcap_evidence_core::ErrorCode::Invariant,
                    0,
                    "event_extension",
                    "an extension collides with the event's data or the data is not an object",
                )
            })?;
            if extensions.iter().any(|(name, _)| open.contains(name)) {
                return Err(Error::new(
                    pcap_evidence_core::ErrorCode::Invariant,
                    0,
                    "event_extension",
                    "an extension collides with the event's data or the data is not an object",
                ));
            }
        }
        match self {
            Self::Message(m) => {
                if let Self::Message(Message::Plugin(data)) = self {
                    if !matches!(data, Json::Object(_)) {
                        return out.value(data);
                    }
                }
                out.raw("{")?;
                let had_fields = m.write_object_fields(out)?.unwrap_or(false);
                write_extensions(extensions, had_fields, out)?;
                out.raw("}")
            }
            Self::Packet(p) => {
                out.raw("{")?;
                p.write_fields(out)?;
                write_extensions(extensions, true, out)?;
                out.raw("}")
            }
            Self::Network(Network::Link(Json::Object(fields)))
            | Self::Open(_, Json::Object(fields)) => {
                out.raw("{")?;
                for (i, (k, v)) in fields.iter().enumerate() {
                    out.key(k, i == 0)?;
                    out.value(v)?;
                }
                write_extensions(extensions, !fields.is_empty(), out)?;
                out.raw("}")
            }
            Self::Network(Network::Link(data)) | Self::Open(_, data) => out.value(data),
            _ => {
                let data = self.json();
                if extensions.is_empty() {
                    return out.value(&data);
                }
                let Json::Object(fields) = &data else {
                    return Err(Error::new(
                        pcap_evidence_core::ErrorCode::Invariant,
                        0,
                        "event_extension",
                        "an extension collides with the event's data or the data is not an object",
                    ));
                };
                if extensions
                    .iter()
                    .any(|(name, _)| fields.iter().any(|(f, _)| f == name))
                {
                    return Err(Error::new(
                        pcap_evidence_core::ErrorCode::Invariant,
                        0,
                        "event_extension",
                        "an extension collides with the event's data or the data is not an object",
                    ));
                }
                out.raw("{")?;
                for (i, (k, v)) in fields.iter().enumerate() {
                    out.key(k, i == 0)?;
                    out.value(v)?;
                }
                write_extensions(extensions, !fields.is_empty(), out)?;
                out.raw("}")
            }
        }
    }

    /// The member names of open-ended data in the rendering, which an
    /// extension may not reuse; `None` when the data does not render an
    /// object. Typed fields never use an extension namespace
    /// ([`super::EXTENSION_NAMESPACES`]), so only open-ended members count.
    pub(super) fn open_members(&self) -> Option<Vec<&'static str>> {
        let keys = |data: &Json| match data {
            Json::Object(fields) => Some(fields.iter().map(|(k, _)| *k).collect()),
            _ => None,
        };
        match self {
            Self::Open(_, data)
            | Self::Message(Message::Plugin(data))
            | Self::Network(Network::Link(data)) => keys(data),
            Self::ProtocolIssue(ProtocolIssue {
                detail: IssueDetail::Fields(fields),
                ..
            }) => Some(fields.iter().map(|(k, _)| *k).collect()),
            _ => Some(Vec::new()),
        }
    }
}

macro_rules! payload_from {
    ($($variant:ident($type:ty)),* $(,)?) => {$(
        impl From<$type> for Payload {
            fn from(value: $type) -> Self {
                Self::$variant(value)
            }
        }
    )*};
}
payload_from!(
    CaptureStart(CaptureStart),
    CaptureComplete(CaptureComplete),
    CaptureAborted(CaptureAborted),
    Metadata(Metadata),
    Packet(PacketObserved),
    Network(Network),
    Reassembled(Reassembled),
    FlowStart(FlowStart),
    FlowEnd(FlowEnd),
    StreamChunk(StreamChunk),
    StreamGap(StreamGap),
    StreamConflict(StreamConflict),
    Detection(Detection),
    Message(Message),
    ProtocolIssue(ProtocolIssue),
    Transaction(Transaction),
    Dnp3Confirmation(Dnp3Confirmation),
    Diagnostic(Diagnostic),
    Boundary(Boundary),
);

fn decimals<'a>(ids: impl IntoIterator<Item = &'a u64>) -> Json {
    Json::array(ids.into_iter().map(Json::int))
}

/// `capture.start`.
#[derive(Clone, Debug)]
pub struct CaptureStart {
    pub implementation: &'static str,
    pub config: StreamConfig,
    pub plugins: Vec<&'static str>,
}
impl CaptureStart {
    pub fn json(&self) -> Json {
        Json::object([
            ("implementation", self.implementation.into()),
            ("config", self.config.json()),
            (
                "plugins",
                Json::array(self.plugins.iter().copied().map(Json::from)),
            ),
            ("source_sha256", Json::Null),
            ("provenance_binding", "run_id_until_successful_EOF".into()),
            (
                "reconstruction_scope",
                "bounded_active_windows_not_full_history".into(),
            ),
        ])
    }
}

/// `capture.complete`: the run bound to its whole source.
#[derive(Clone, Debug)]
pub struct CaptureComplete {
    pub source_bytes: u64,
    pub source_sha256: [u8; 32],
    pub records: u64,
    pub packets: u64,
    /// Events of the run, this one included.
    pub events: u64,
    pub degraded_events: u64,
    pub windows: u64,
    pub peak_active_keys: usize,
    pub peak_retained_tcp_payload: usize,
}
impl CaptureComplete {
    pub fn json(&self) -> Json {
        Json::object(
            [
                ("source_bytes", Json::int(self.source_bytes)),
                ("source_sha256", sha256::hex(&self.source_sha256).into()),
                ("records", Json::int(self.records)),
                ("packets", Json::int(self.packets)),
                ("events", Json::int(self.events)),
                ("degraded_events", Json::int(self.degraded_events)),
                ("windows", Json::int(self.windows)),
                ("peak_active_keys", Json::int(self.peak_active_keys)),
                (
                    "peak_retained_tcp_payload",
                    Json::int(self.peak_retained_tcp_payload),
                ),
                ("complete_container_read", true.into()),
            ]
            .into_iter()
            .chain(pcap_evidence_core::claims::members(CAPTURE_COMPLETE_CLAIMS)),
        )
    }
}

/// `capture.aborted`: binds only the consumed prefix.
#[derive(Clone, Debug)]
pub struct CaptureAborted {
    /// The error that stopped the run.
    pub error: Error,
    pub consumed_bytes: u64,
    pub consumed_prefix_sha256: [u8; 32],
}
impl CaptureAborted {
    pub fn json(&self) -> Json {
        Json::object([
            ("error", self.error.json()),
            ("consumed_bytes", Json::int(self.consumed_bytes)),
            (
                "consumed_prefix_sha256",
                sha256::hex(&self.consumed_prefix_sha256).into(),
            ),
            ("complete_source_binding", false.into()),
        ])
    }
}

/// `capture.metadata`: a container record that is not a packet.
#[derive(Clone, Debug)]
pub struct Metadata {
    pub record_offset: u64,
    pub record_length: usize,
    /// The decoded record: `kind` renders its name
    /// ([`pcap_evidence_core::capture::RecordKind::as_str`]) and `detail` its
    /// values ([`pcap_evidence_core::capture::RecordKind::fields`]).
    pub kind: pcap_evidence_core::capture::RecordKind,
    pub record_sha256: [u8; 32],
    pub secrets_redacted: bool,
}
impl Metadata {
    pub fn json(&self) -> Json {
        Json::object([
            ("record_offset", Json::int(self.record_offset)),
            ("record_length", Json::int(self.record_length)),
            ("kind", self.kind.as_str().into()),
            ("detail", Json::object(self.kind.fields())),
            ("record_sha256", sha256::hex(&self.record_sha256).into()),
            ("secrets_redacted", self.secrets_redacted.into()),
        ])
    }
}

/// `packet.observed`.
#[derive(Clone, Debug)]
pub struct PacketObserved {
    pub frame: u64,
    pub record_offset: u64,
    /// Absolute source offset of the captured bytes.
    pub data_offset: u64,
    pub captured_length: u32,
    pub original_length: u32,
    pub link_type: u32,
    pub section: u32,
    pub interface: u32,
    /// The capture's clock for the packet, as recorded.
    pub raw_timestamp: Option<Timestamp>,
    pub packet_sha256: [u8; 32],
    pub warnings: Vec<&'static str>,
    pub snaplen_truncated: bool,
}
impl PacketObserved {
    /// Exact Unix nanoseconds, when the timestamp has them.
    pub fn timestamp_ns(&self) -> Option<i128> {
        self.raw_timestamp.and_then(|t| t.unix_nanos().ok())
    }
    /// `timestamp` is the one packet time ([`pcap_evidence_core::time::json`]):
    /// the raw clock and its exact projection, whose `unix_ns` is
    /// [`Self::timestamp_ns`].
    pub fn json(&self) -> Json {
        Json::object([
            ("frame", Json::int(self.frame)),
            ("record_offset", Json::int(self.record_offset)),
            ("data_offset", Json::int(self.data_offset)),
            ("captured_length", self.captured_length.into()),
            ("original_length", self.original_length.into()),
            ("link_type", self.link_type.into()),
            ("section", self.section.into()),
            ("interface", self.interface.into()),
            (
                "timestamp",
                pcap_evidence_core::time::json(self.raw_timestamp),
            ),
            ("packet_sha256", sha256::hex(&self.packet_sha256).into()),
            (
                "warnings",
                Json::array(self.warnings.iter().map(|w| Json::from(*w))),
            ),
            ("snaplen_truncated", self.snaplen_truncated.into()),
        ])
    }
    pub(crate) fn write_fields(&self, out: &mut JsonBuf<'_>) -> Result<()> {
        out.raw("\"frame\":")?;
        out.quoted_u64(self.frame)?;
        out.raw(",\"record_offset\":")?;
        out.quoted_u64(self.record_offset)?;
        out.raw(",\"data_offset\":")?;
        out.quoted_u64(self.data_offset)?;
        out.raw(",\"captured_length\":")?;
        out.u64(u64::from(self.captured_length))?;
        out.raw(",\"original_length\":")?;
        out.u64(u64::from(self.original_length))?;
        out.raw(",\"link_type\":")?;
        out.u64(u64::from(self.link_type))?;
        out.raw(",\"section\":")?;
        out.u64(u64::from(self.section))?;
        out.raw(",\"interface\":")?;
        out.u64(u64::from(self.interface))?;
        out.raw(",\"timestamp\":")?;
        out.value(&pcap_evidence_core::time::json(self.raw_timestamp))?;
        out.raw(",\"packet_sha256\":")?;
        out.digest(&self.packet_sha256)?;
        out.raw(",\"warnings\":[")?;
        for (i, w) in self.warnings.iter().enumerate() {
            if i != 0 {
                out.raw(",")?;
            }
            out.string(w)?;
        }
        out.raw("],\"snaplen_truncated\":")?;
        out.boolean(self.snaplen_truncated)
    }
}

fn write_extensions(
    extensions: &[(&'static str, Json)],
    had_fields: bool,
    out: &mut JsonBuf<'_>,
) -> Result<()> {
    for (i, (k, v)) in extensions.iter().enumerate() {
        out.key(k, !had_fields && i == 0)?;
        out.value(v)?;
    }
    Ok(())
}

/// `network.observed`, in each shape the stream and its sinks emit.
#[derive(Clone, Debug)]
pub enum Network {
    /// A link-layer frame, as the link decoder that read it projected it
    /// (core's layer walk, or a product link decoder).
    Link(Json),
    /// A tunnel hop and its outer datagram's addresses.
    Tunnel {
        encapsulation: String,
        source_ip: IpAddr,
        destination_ip: IpAddr,
    },
    /// ICMP or SCTP metadata, as core's walk projected it.
    TransportMetadata {
        source_ip: IpAddr,
        destination_ip: IpAddr,
        metadata: Json,
    },
    /// A TCP segment's arrival at its window.
    Tcp {
        source: Endpoint,
        destination: Endpoint,
        disposition: &'static str,
        candidate_sessions: Vec<u64>,
        window_id: u64,
    },
    /// A UDP datagram's arrival at its window.
    Udp {
        source: Endpoint,
        destination: Endpoint,
        window_id: u64,
    },
}
impl Network {
    pub fn json(&self) -> Json {
        match self {
            Self::Link(data) => data.clone(),
            Self::Tunnel {
                encapsulation,
                source_ip,
                destination_ip,
            } => Json::object([
                ("encapsulation", encapsulation.clone().into()),
                ("source_ip", source_ip.to_string().into()),
                ("destination_ip", destination_ip.to_string().into()),
            ]),
            Self::TransportMetadata {
                source_ip,
                destination_ip,
                metadata,
            } => Json::object([
                ("source_ip", source_ip.to_string().into()),
                ("destination_ip", destination_ip.to_string().into()),
                ("metadata", metadata.clone()),
            ]),
            Self::Tcp {
                source,
                destination,
                disposition,
                candidate_sessions,
                window_id,
            } => Json::object([
                ("transport", "tcp".into()),
                ("source_ip", source.address.to_string().into()),
                ("source_port", source.port.into()),
                ("destination_ip", destination.address.to_string().into()),
                ("destination_port", destination.port.into()),
                ("disposition", (*disposition).into()),
                ("candidate_sessions", decimals(candidate_sessions)),
                ("window_id", Json::int(window_id)),
            ]),
            Self::Udp {
                source,
                destination,
                window_id,
            } => Json::object([
                ("transport", "udp".into()),
                ("source_ip", source.address.to_string().into()),
                ("source_port", source.port.into()),
                ("destination_ip", destination.address.to_string().into()),
                ("destination_port", destination.port.into()),
                ("window_id", Json::int(window_id)),
                ("datagram_local", true.into()),
            ]),
        }
    }
}

/// `network.reassembled`: an IP datagram rebuilt from fragments.
#[derive(Clone, Debug)]
pub struct Reassembled {
    pub ip_protocol: u8,
    pub tunnel: TunnelPath,
}
impl Reassembled {
    pub fn json(&self) -> Json {
        Json::object([
            ("ip_protocol", self.ip_protocol.into()),
            (
                "tunnel_path",
                Json::array(self.tunnel.v1_labels().into_iter().map(Json::from)),
            ),
        ])
    }
}

/// The key of an analysis window: capture scope, transport and the two
/// endpoints in canonical order. Endpoint `a` is rendered as the source and
/// `b` as the destination; the labels do not establish roles.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct FlowKey {
    // The scope's tunnel path sorts where the separate path field used to.
    pub scope: Scope,
    /// IP protocol number: 6 is TCP, anything else is rendered as UDP.
    pub transport: u8,
    pub a: Endpoint,
    pub b: Endpoint,
}
impl FlowKey {
    /// The key of a unit from `src` to `dst`, and the unit's direction
    /// within it (0 when `src` is endpoint `a`).
    pub fn canonical(scope: Scope, transport: u8, src: Endpoint, dst: Endpoint) -> (Self, u8) {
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
    pub fn is_tcp(&self) -> bool {
        self.transport == 6
    }
    pub fn json(&self) -> Json {
        Json::object([
            ("source_ip", self.a.address.to_string().into()),
            ("source_port", self.a.port.into()),
            ("destination_ip", self.b.address.to_string().into()),
            ("destination_port", self.b.port.into()),
            (
                "transport",
                if self.is_tcp() { "tcp" } else { "udp" }.into(),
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

/// `flow.start`.
#[derive(Clone, Debug)]
pub struct FlowStart {
    pub key: FlowKey,
    pub window_id: u64,
    pub identity_basis: &'static str,
}
/// The fixed claims of `flow.start`, after its identity basis: a window's flow
/// is not claimed to be a new physical connection. Every value is `false`.
/// The claims of `capture.complete`: a complete container read is not a
/// complete protocol history.
pub const CAPTURE_COMPLETE_CLAIMS: pcap_evidence_core::claims::Claims =
    &[("complete_protocol_history", false)];
pub const FLOW_START_CLAIMS: pcap_evidence_core::claims::Claims =
    &[("new_physical_connection_claimed", false)];
impl FlowStart {
    pub fn json(&self) -> Json {
        let mut fields = vec![
            ("key", self.key.json()),
            ("window_id", Json::int(self.window_id)),
            ("identity_basis", self.identity_basis.into()),
        ];
        fields.extend(pcap_evidence_core::claims::members(FLOW_START_CLAIMS));
        // An operational fact, not a claim: windows keep no earlier history.
        fields.push(("cross_window_history_retained", false.into()));
        Json::object(fields)
    }
}

/// `flow.end`.
#[derive(Clone, Debug)]
pub enum FlowEnd {
    /// A TCP generation published by its window.
    Tcp {
        reason: &'static str,
        closed_observed: bool,
        midstream: bool,
        window_id: u64,
        local_generation: usize,
        first_timestamp_ns: Option<i128>,
        last_timestamp_ns: Option<i128>,
    },
    /// A window's UDP session.
    Udp {
        reason: &'static str,
        window_id: u64,
    },
}
impl FlowEnd {
    pub fn json(&self) -> Json {
        match self {
            Self::Tcp {
                reason,
                closed_observed,
                midstream,
                window_id,
                local_generation,
                first_timestamp_ns,
                last_timestamp_ns,
            } => Json::object([
                ("reason", (*reason).into()),
                ("closed_observed", (*closed_observed).into()),
                ("midstream", (*midstream).into()),
                ("window_id", Json::int(window_id)),
                ("local_generation", Json::int(local_generation)),
                ("first_timestamp_ns", Json::opt_int(*first_timestamp_ns)),
                ("last_timestamp_ns", Json::opt_int(*last_timestamp_ns)),
            ]),
            Self::Udp { reason, window_id } => Json::object([
                ("reason", (*reason).into()),
                ("window_id", Json::int(window_id)),
                ("transport", "udp".into()),
            ]),
        }
    }
}

/// `stream.chunk`.
#[derive(Clone, Debug)]
pub struct StreamChunk {
    pub base_sequence: Option<u32>,
    pub anchored_by_observed_syn: bool,
    /// The chunk's bytes, when the run includes payloads.
    pub payload: Option<Vec<u8>>,
}
impl StreamChunk {
    pub fn json(&self) -> Json {
        Json::object([
            (
                "base_sequence",
                self.base_sequence.map_or(Json::Null, Json::from),
            ),
            (
                "anchored_by_observed_syn",
                self.anchored_by_observed_syn.into(),
            ),
            (
                "payload_hex",
                self.payload
                    .as_ref()
                    .map_or(Json::Null, |bytes| sha256::hex(bytes).into()),
            ),
        ])
    }
}

/// `stream.gap`.
#[derive(Clone, Debug)]
pub struct StreamGap {
    pub reason: &'static str,
}
impl StreamGap {
    pub fn json(&self) -> Json {
        Json::object([("reason", self.reason.into())])
    }
}

/// `stream.conflict`: overlapping bytes that disagree.
#[derive(Clone, Debug)]
pub struct StreamConflict {
    pub policy: OverlapPolicy,
}
impl StreamConflict {
    pub fn json(&self) -> Json {
        Json::object([("policy", self.policy.as_str().into())])
    }
}

/// One detector's answer in a `protocol.detection` event.
#[derive(Clone, Debug)]
pub enum DetectorResult {
    NoMatch {
        detector: &'static str,
    },
    NeedMore {
        detector: &'static str,
        minimum_total: usize,
        probe_budget_exceeded: bool,
    },
    Match {
        protocol: &'static str,
        strength: ProbeStrength,
        examined_bytes: usize,
        reason: &'static str,
    },
}
impl DetectorResult {
    pub fn json(&self) -> Json {
        match self {
            Self::NoMatch { detector } => Json::object([
                ("detector", (*detector).into()),
                ("result", "no_match".into()),
            ]),
            Self::NeedMore {
                detector,
                minimum_total,
                probe_budget_exceeded,
            } => Json::object([
                ("detector", (*detector).into()),
                ("result", "need_more".into()),
                ("minimum_total", Json::int(*minimum_total)),
                ("probe_budget_exceeded", (*probe_budget_exceeded).into()),
            ]),
            Self::Match {
                protocol,
                strength,
                examined_bytes,
                reason,
            } => Json::object([
                ("detector", (*protocol).into()),
                ("result", "match".into()),
                ("strength", strength.as_str().into()),
                ("examined_bytes", Json::int(*examined_bytes)),
                ("reason", (*reason).into()),
            ]),
        }
    }
}

/// `protocol.detection`: every detector's answer and the selection.
#[derive(Clone, Debug)]
pub struct Detection {
    pub results: Vec<DetectorResult>,
    pub selected: Vec<&'static str>,
    /// Those of `selected` that did not match here but in another chunk of the
    /// connection.
    pub selected_from_connection: Vec<&'static str>,
    pub configured_port_fallback: bool,
}
impl Detection {
    pub fn json(&self) -> Json {
        let names = |list: &[&'static str]| Json::array(list.iter().copied().map(Json::from));
        let mut data = vec![
            (
                "results",
                Json::array(self.results.iter().map(DetectorResult::json)),
            ),
            ("selected", names(&self.selected)),
            (
                "configured_port_fallback",
                self.configured_port_fallback.into(),
            ),
            ("every_match_retained", true.into()),
        ];
        if !self.selected_from_connection.is_empty() {
            let resumed = names(&self.selected_from_connection);
            data.push(("selected_from_connection", resumed));
        }
        Json::object(data)
    }
}

/// `protocol.issue`.
#[derive(Clone, Debug)]
pub struct ProtocolIssue {
    pub reason: String,
    pub detail: IssueDetail,
}
/// What a protocol issue carries besides its reason.
#[derive(Clone, Debug)]
pub enum IssueDetail {
    /// Fields a plugin adds (`Output::issue_with`), rendered as given.
    Fields(Vec<(&'static str, Json)>),
    /// A DNP3 link range that failed its boundary.
    Dnp3Link { declared_length: Option<usize> },
}
impl ProtocolIssue {
    pub fn json(&self) -> Json {
        let mut data = vec![("reason", Json::from(self.reason.clone()))];
        match &self.detail {
            IssueDetail::Fields(fields) => data.extend(fields.iter().cloned()),
            IssueDetail::Dnp3Link { declared_length } => data.extend([
                ("layer", "link".into()),
                ("declared_length", Json::opt_int(*declared_length)),
                (
                    "resynchronization",
                    "not_performed_within_failed_boundary".into(),
                ),
            ]),
        }
        Json::object(data)
    }
}

/// `transaction.candidate`.
#[derive(Clone, Debug)]
pub struct Transaction {
    pub reason: &'static str,
    pub correlation_key: String,
    /// Request message event ids.
    pub requests: Vec<u64>,
    /// Response message event ids.
    pub responses: Vec<u64>,
    /// Message event ids without a role.
    pub unclassified: Vec<u64>,
    pub detail: TransactionDetail,
}
/// A paired transaction's field comparison, as the protocol projected it.
#[derive(Clone, Debug)]
pub enum TransactionDetail {
    None,
    /// The request's read range mapped onto the response's values.
    ReadMapping(Json),
    /// The fields on which request and response disagree.
    DisagreeingFields(Json),
}
impl Transaction {
    pub fn json(&self) -> Json {
        let mut data = vec![
            ("reason", self.reason.into()),
            ("correlation_key", self.correlation_key.clone().into()),
            ("requests", decimals(&self.requests)),
            ("responses", decimals(&self.responses)),
            ("scope", "bounded_analysis_window".into()),
        ];
        if !self.unclassified.is_empty() {
            data.push(("unclassified_messages", decimals(&self.unclassified)));
        }
        match &self.detail {
            TransactionDetail::None => {}
            TransactionDetail::ReadMapping(json) => data.push(("read_mapping", json.clone())),
            TransactionDetail::DisagreeingFields(json) => {
                data.push(("disagreeing_fields", json.clone()))
            }
        }
        Json::object(data)
    }
}

/// One fragment of a DNP3 confirmation candidate.
#[derive(Clone, Debug)]
pub struct Dnp3Participant {
    /// The fragment's event id.
    pub event: u64,
    pub session: u64,
    pub window: u64,
    pub generation: Option<usize>,
    pub direction: u8,
    pub source: u16,
    pub destination: u16,
    pub function: u8,
    pub sequence: u8,
    pub unsolicited_namespace: bool,
    pub confirmation_requested: bool,
    pub link_direction: bool,
    pub ambiguous_context: bool,
    pub boundary_verified: bool,
    pub evidence: Evidence,
}
impl Dnp3Participant {
    pub fn json(&self) -> Json {
        Json::object([
            ("event", Json::int(self.event)),
            ("session", Json::int(self.session)),
            ("window", Json::int(self.window)),
            ("generation", Json::opt_int(self.generation)),
            ("direction", self.direction.into()),
            ("source", self.source.into()),
            ("destination", self.destination.into()),
            ("function", self.function.into()),
            ("sequence", self.sequence.into()),
            ("unsolicited_namespace", self.unsolicited_namespace.into()),
            ("confirmation_requested", self.confirmation_requested.into()),
            ("link_direction", self.link_direction.into()),
            ("ambiguous_context", self.ambiguous_context.into()),
            ("boundary_verified", self.boundary_verified.into()),
            ("evidence", self.evidence.json()),
        ])
    }
}

/// `dnp3.confirmation_candidate`.
#[derive(Clone, Debug)]
pub struct Dnp3Confirmation {
    pub reason: &'static str,
    pub confirms: Vec<Dnp3Participant>,
    pub targets: Vec<Dnp3Participant>,
    /// Targets left out, each with its reason.
    pub excluded_targets: Vec<(&'static str, Dnp3Participant)>,
    pub unverified_fragments: usize,
}
impl Dnp3Confirmation {
    pub fn json(&self) -> Json {
        Json::object([
            ("projection", "dnp3_confirmation_candidate".into()),
            ("reason", self.reason.into()),
            (
                "scope",
                "one_analysis_window_one_stream_session_one_tcp_generation".into(),
            ),
            (
                "confirms",
                Json::array(self.confirms.iter().map(Dnp3Participant::json)),
            ),
            (
                "targets",
                Json::array(self.targets.iter().map(Dnp3Participant::json)),
            ),
            (
                "excluded_targets",
                Json::array(self.excluded_targets.iter().map(|(reason, p)| {
                    Json::object([("reason", (*reason).into()), ("participant", p.json())])
                })),
            ),
            ("unverified_fragments", Json::int(self.unverified_fragments)),
            ("generic_transaction_untouched", true.into()),
            ("source_binding", "capture_complete_required".into()),
        ])
    }
}

/// `diagnostic`.
#[derive(Clone, Debug)]
pub struct Diagnostic {
    /// A diagnostic name: a walk diagnostic's
    /// [`pcap_evidence_core::pipeline::DiagnosticKind::as_str`] or one of the
    /// stream's own names.
    pub reason: &'static str,
    /// The decoder's error, when the diagnostic carries one.
    pub error: Option<Error>,
    pub detail: DiagnosticDetail,
}
/// What a diagnostic carries besides its reason.
#[derive(Clone, Debug)]
pub enum DiagnosticDetail {
    None,
    /// The layer that raised it.
    Layer(&'static str),
    /// The window and TCP generation it concerns.
    Window {
        window: u64,
        generation: usize,
    },
}
impl Diagnostic {
    pub fn new(reason: &'static str, detail: DiagnosticDetail) -> Self {
        Self {
            reason,
            error: None,
            detail,
        }
    }
    /// A diagnostic that carries the decoder's `error`.
    pub fn error(reason: &'static str, error: Error, detail: DiagnosticDetail) -> Self {
        Self {
            error: Some(error),
            ..Self::new(reason, detail)
        }
    }
    pub fn json(&self) -> Json {
        let mut data = vec![
            ("reason", Json::from(self.reason)),
            ("error", self.error.as_ref().map_or(Json::Null, Error::json)),
        ];
        match self.detail {
            DiagnosticDetail::None => {}
            DiagnosticDetail::Layer(layer) => data.push(("layer", layer.into())),
            DiagnosticDetail::Window { window, generation } => data.extend([
                ("window", Json::int(window)),
                ("generation", Json::int(generation)),
            ]),
        }
        Json::object(data)
    }
}

/// `coverage.boundary`: a closed window.
#[derive(Clone, Debug)]
pub struct Boundary {
    pub reason: &'static str,
    pub window_id: u64,
    pub last_frame: u64,
}
impl Boundary {
    pub fn json(&self) -> Json {
        Json::object([
            ("reason", self.reason.into()),
            ("window_id", Json::int(self.window_id)),
            ("last_frame", Json::int(self.last_frame)),
            ("cross_window_protocol_state_retained", false.into()),
            ("cross_window_retransmission_history_retained", false.into()),
            ("physical_connection_may_continue", true.into()),
        ])
    }
}

#[cfg(test)]
mod claims_tests {
    #[test]
    fn the_event_claims_are_false_and_unique() {
        assert!(pcap_evidence_core::claims::all_false_and_unique(&[
            super::CAPTURE_COMPLETE_CLAIMS,
            super::FLOW_START_CLAIMS,
        ]));
    }
}
