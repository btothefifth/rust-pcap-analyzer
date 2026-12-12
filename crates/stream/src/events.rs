//! Versioned events (`pcap-evidence.event.v2`). Integers follow the output
//! integer rule ([`pcap_evidence_core::json::Integer`]): types of at most 32
//! bits are JSON numbers, every wider integer (identities, positions, times,
//! counters, budgets) is a decimal string so JavaScript/JSON consumers cannot
//! silently round it.
use crate::{Error, ErrorCode, Result};
/// The evidence record and its JSON projection live in the kernel so that sinks
/// which only project bytes do not need this crate.
pub use pcap_evidence_core::provenance::{packet_ref, Evidence};
/// The one status vocabulary, shared with the snapshot report.
pub use pcap_evidence_core::status::EvidenceStatus;
use pcap_evidence_core::time::Timestamp;
use pcap_evidence_core::{json::Json, provenance::PacketId, sha256};
use std::io::Write;

mod message;
mod payload;
pub use message::*;
pub use payload::*;

pub const SCHEMA: &str = "pcap-evidence.event.v2";
pub const HASH_DOMAIN: &[u8] = b"pcap-evidence/event/v2\0";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventKind {
    CaptureStart,
    CaptureComplete,
    CaptureAborted,
    Metadata,
    Packet,
    Network,
    Reassembled,
    FlowStart,
    FlowEnd,
    StreamChunk,
    StreamGap,
    StreamConflict,
    Detection,
    Message,
    ProtocolIssue,
    Transaction,
    Dnp3Confirmation,
    Diagnostic,
    Boundary,
}
impl EventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CaptureStart => "capture.start",
            Self::CaptureComplete => "capture.complete",
            Self::CaptureAborted => "capture.aborted",
            Self::Metadata => "capture.metadata",
            Self::Packet => "packet.observed",
            Self::Network => "network.observed",
            Self::Reassembled => "network.reassembled",
            Self::FlowStart => "flow.start",
            Self::FlowEnd => "flow.end",
            Self::StreamChunk => "stream.chunk",
            Self::StreamGap => "stream.gap",
            Self::StreamConflict => "stream.conflict",
            Self::Detection => "protocol.detection",
            Self::Message => "protocol.message",
            Self::ProtocolIssue => "protocol.issue",
            Self::Transaction => "transaction.candidate",
            Self::Dnp3Confirmation => "dnp3.confirmation_candidate",
            Self::Diagnostic => "diagnostic",
            Self::Boundary => "coverage.boundary",
        }
    }
}
/// Supplementary fields a sink adds to an event's data
/// ([`Event::extend`]) are named in one of these namespaces. No typed payload
/// field is, so an extension never shadows the stream's own data.
pub const EXTENSION_NAMESPACES: [&str; 2] = ["depth_", "product_"];

/// Why [`Event::extend`] refused a field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExtensionRefusal {
    /// The name is outside [`EXTENSION_NAMESPACES`].
    Namespace,
    /// The event's data already has a field of that name.
    Duplicate,
    /// The event's open-ended data does not render an object.
    NotAnObject,
}

#[derive(Clone, Debug)]
pub struct Event {
    pub status: EvidenceStatus,
    /// Analysis session/window ID; NOT a claim that this is a unique TCP connection.
    pub session: Option<u64>,
    pub direction: Option<u8>,
    pub protocol: Option<String>,
    pub stream_range: Option<(i64, i64)>,
    pub related_events: Vec<u64>,
    pub evidence: Evidence,
    /// The typed data; its variant is the event's kind.
    pub data: Payload,
    /// Fields sinks added after the data's own, in the order added.
    extensions: Vec<(&'static str, Json)>,
}
impl Event {
    pub fn new(status: EvidenceStatus, data: impl Into<Payload>) -> Self {
        Self {
            status,
            session: None,
            direction: None,
            protocol: None,
            stream_range: None,
            related_events: Vec::new(),
            evidence: Evidence::default(),
            data: data.into(),
            extensions: Vec::new(),
        }
    }
    /// An event of `kind` whose data is open-ended ([`Payload::Open`]), as a
    /// plugin builds it.
    pub fn open(kind: EventKind, status: EvidenceStatus, data: Json) -> Self {
        Self::new(status, Payload::Open(kind, data))
    }
    pub fn kind(&self) -> EventKind {
        self.data.kind()
    }
    /// Adds a supplementary field after the data's own fields and earlier
    /// extensions. The name must be in an [`EXTENSION_NAMESPACES`] namespace
    /// and new to the event.
    pub fn extend(
        &mut self,
        name: &'static str,
        value: Json,
    ) -> std::result::Result<(), ExtensionRefusal> {
        if !EXTENSION_NAMESPACES.iter().any(|n| name.starts_with(n)) {
            return Err(ExtensionRefusal::Namespace);
        }
        let open = self
            .data
            .open_members()
            .ok_or(ExtensionRefusal::NotAnObject)?;
        if open.contains(&name) || self.extensions.iter().any(|(k, _)| *k == name) {
            return Err(ExtensionRefusal::Duplicate);
        }
        self.extensions.push((name, value));
        Ok(())
    }
    /// A field a sink added.
    pub fn extension(&self, name: &str) -> Option<&Json> {
        self.extensions
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v)
    }
    pub fn extensions(&self) -> &[(&'static str, Json)] {
        &self.extensions
    }
    /// The v1 `data` member: the payload's rendering, then the extensions.
    /// Unchecked, for inspection; [`Event::json`] refuses an event whose
    /// extensions no longer fit its data.
    pub fn data_json(&self) -> Json {
        let mut data = self.data.json();
        if !self.extensions.is_empty() {
            // `extend` admits extensions only to data that renders an object.
            if let Json::Object(fields) = &mut data {
                fields.extend(self.extensions.iter().cloned());
            }
        }
        data
    }
    /// Refuses with `Invariant` unless every extension still has a name the
    /// data's rendering does not use, on data that renders an object. `extend`
    /// checks this when a field is added; this catches data replaced since.
    pub fn check_extensions(&self) -> Result<()> {
        if self.extensions.is_empty() {
            return Ok(());
        }
        let fits = match self.data.json() {
            Json::Object(fields) => self
                .extensions
                .iter()
                .all(|(name, _)| fields.iter().all(|(field, _)| field != name)),
            _ => false,
        };
        if fits {
            Ok(())
        } else {
            Err(Error::new(
                ErrorCode::Invariant,
                0,
                "event_extension",
                "an extension collides with the event's data or the data is not an object",
            ))
        }
    }
    /// Direct zero-DOM encoding into a reusable `String` buffer, byte-identical
    /// to `self.json(run_id, sequence)?.encode_bounded(limit)`. On an error
    /// the buffer is left empty, never holding part of an event.
    pub fn encode_into(
        &self,
        run_id: &str,
        sequence: u64,
        out: &mut String,
        limit: usize,
    ) -> Result<()> {
        let result = self.write_into(run_id, sequence, out, limit);
        if result.is_err() {
            out.clear();
        }
        result
    }
    fn write_into(
        &self,
        run_id: &str,
        sequence: u64,
        out: &mut String,
        limit: usize,
    ) -> Result<()> {
        let mut buf = pcap_evidence_core::json::JsonBuf::new(out, limit);
        buf.raw("{\"schema\":")?;
        buf.string(SCHEMA)?;
        buf.raw(",\"run_id\":")?;
        buf.string(run_id)?;
        buf.raw(",\"sequence\":")?;
        buf.quoted_u64(sequence)?;
        buf.raw(",\"kind\":")?;
        buf.string(self.kind().as_str())?;
        buf.raw(",\"status\":")?;
        buf.string(self.status.as_str())?;
        buf.raw(",\"source_binding\":\"requires_capture_complete\",\"session\":")?;
        match self.session {
            Some(n) => buf.quoted_u64(n)?,
            None => buf.null()?,
        }
        buf.raw(",\"direction\":")?;
        match self.direction {
            Some(n) => buf.u64(u64::from(n))?,
            None => buf.null()?,
        }
        buf.raw(",\"protocol\":")?;
        match &self.protocol {
            Some(p) => buf.string(p)?,
            None => buf.null()?,
        }
        buf.raw(",\"stream_range\":")?;
        match self.stream_range {
            Some((a, b)) => {
                buf.raw("{\"start\":")?;
                buf.quoted_i64(a)?;
                buf.raw(",\"end\":")?;
                buf.quoted_i64(b)?;
                buf.raw("}")?;
            }
            None => buf.null()?,
        }
        buf.raw(",\"related_events\":[")?;
        for (i, n) in self.related_events.iter().enumerate() {
            if i != 0 {
                buf.raw(",")?;
            }
            buf.quoted_u64(*n)?;
        }
        buf.raw("],\"evidence\":")?;
        self.evidence.write_json(&mut buf)?;
        buf.raw(",\"data\":")?;
        self.data.write_data(&self.extensions, &mut buf)?;
        buf.raw("}")
    }
    /// The v1 event: refuses an event whose extensions no longer fit its
    /// data ([`Event::check_extensions`]), building `data` once.
    pub fn json(&self, run_id: &str, sequence: u64) -> Result<Json> {
        let mut data = self.data.json();
        if !self.extensions.is_empty() {
            let Json::Object(fields) = &mut data else {
                return Err(Error::new(
                    ErrorCode::Invariant,
                    0,
                    "event_extension",
                    "an extension collides with the event's data or the data is not an object",
                ));
            };
            let collision = self
                .extensions
                .iter()
                .any(|(name, _)| fields.iter().any(|(field, _)| field == name));
            if collision {
                return Err(Error::new(
                    ErrorCode::Invariant,
                    0,
                    "event_extension",
                    "an extension collides with the event's data or the data is not an object",
                ));
            }
            fields.extend(self.extensions.iter().cloned());
        }
        Ok(Json::object([
            ("schema", SCHEMA.into()),
            ("run_id", run_id.into()),
            ("sequence", sequence.to_string().into()),
            ("kind", self.kind().as_str().into()),
            ("status", self.status.as_str().into()),
            ("source_binding", "requires_capture_complete".into()),
            (
                "session",
                self.session.map_or(Json::Null, |n| n.to_string().into()),
            ),
            ("direction", self.direction.map_or(Json::Null, Json::from)),
            (
                "protocol",
                self.protocol.clone().map_or(Json::Null, Json::from),
            ),
            (
                "stream_range",
                self.stream_range.map_or(Json::Null, |(a, b)| {
                    Json::object([
                        ("start", a.to_string().into()),
                        ("end", b.to_string().into()),
                    ])
                }),
            ),
            (
                "related_events",
                Json::array(self.related_events.iter().map(|n| n.to_string().into())),
            ),
            ("evidence", self.evidence.json()),
            ("data", data),
        ]))
    }
}
/// A synchronous callback is intentional: a slow consumer applies backpressure.
/// Errors stop the producer. Implementations must not silently drop evidence.
pub trait EventSink {
    fn run_id(&self) -> &str;
    fn emit(&mut self, event: &Event) -> Result<u64>;
    /// Emits a `Packet` event together with the captured bytes it describes,
    /// as the stream read them. The stream calls this, never `emit`, for every
    /// packet event, before any other event about that packet. A sink that
    /// decodes packet bytes overrides it and works from `packet` instead of
    /// reading the source again; a wrapping sink forwards it to its inner sink
    /// so the bytes reach every layer. The default emits the event.
    fn emit_packet(&mut self, event: &Event, packet: &CapturedPacket<'_>) -> Result<u64> {
        packet.check(event)?;
        self.emit(event)
    }
}

/// The captured bytes behind one `Packet` event. Borrowed for the call only.
/// Read-only: the digest is computed from the bytes when the packet is made,
/// and [`CapturedPacket::check`] binds both to the event they travel with.
#[derive(Clone, Copy, Debug)]
pub struct CapturedPacket<'a> {
    id: PacketId,
    link_type: u32,
    data_offset: u64,
    timestamp: Option<Timestamp>,
    time: Option<i128>,
    data: &'a [u8],
    sha256: [u8; 32],
}
impl<'a> CapturedPacket<'a> {
    /// The packet `id` with its captured `data`, read at `data_offset`, and
    /// its raw capture `timestamp`; the exact time is derived from it.
    pub fn new(
        id: PacketId,
        link_type: u32,
        data_offset: u64,
        timestamp: Option<Timestamp>,
        data: &'a [u8],
    ) -> Self {
        Self {
            id,
            link_type,
            data_offset,
            timestamp,
            time: timestamp.and_then(|t| t.unix_nanos().ok()),
            data,
            sha256: sha256::digest(data),
        }
    }
    /// The packet's identity, as its event's evidence names it.
    pub fn id(&self) -> PacketId {
        self.id
    }
    pub fn link_type(&self) -> u32 {
        self.link_type
    }
    /// Absolute source offset of the data.
    pub fn data_offset(&self) -> u64 {
        self.data_offset
    }
    /// The raw capture timestamp.
    pub fn timestamp(&self) -> Option<Timestamp> {
        self.timestamp
    }
    /// Exact Unix nanoseconds, when the timestamp has them.
    pub fn time(&self) -> Option<i128> {
        self.time
    }
    /// The captured bytes, `captured_length` of them.
    pub fn data(&self) -> &'a [u8] {
        self.data
    }
    /// SHA-256 of the data; the event carries it as `packet_sha256`.
    pub fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }
    /// Refuses with `SourceMismatch` unless `event` is this packet's `Packet`
    /// event: its evidence names exactly this packet, and its typed payload's
    /// frame, record offset, data offset, link type, raw timestamp, time,
    /// `packet_sha256`
    /// and `captured_length` are this packet's. A sink that decodes the bytes
    /// checks this first, so no wrapping sink can pair an event with other
    /// bytes.
    pub fn check(&self, event: &Event) -> Result<()> {
        let bound = event.evidence.packets == [self.id]
            && match &event.data {
                Payload::Packet(p) => {
                    p.frame == self.id.frame
                        && p.record_offset == self.id.record_offset
                        && p.data_offset == self.data_offset
                        && p.link_type == self.link_type
                        && p.raw_timestamp == self.timestamp
                        && p.timestamp_ns() == self.time
                        && p.packet_sha256 == self.sha256
                        && usize::try_from(p.captured_length).is_ok_and(|n| n == self.data.len())
                }
                _ => false,
            };
        if bound {
            Ok(())
        } else {
            Err(Error::new(
                ErrorCode::SourceMismatch,
                self.data_offset,
                "captured_packet",
                "the packet event does not describe these captured bytes",
            ))
        }
    }
}
/// Exact-byte hash chaining detects corruption, not authorship or authenticity.
/// A source-bound replay is required to trust an index derived from this log.
pub struct NdjsonSink<W: Write> {
    writer: W,
    run_id: String,
    sequence: u64,
    previous: [u8; 32],
    limit: usize,
    failed: bool,
    scratch: String,
}
/// Check identity and framing constraints before allocating an output.
pub fn validate_ndjson(run_id: &str, limit: usize) -> Result<()> {
    if run_id.is_empty()
        || run_id.len() > 128
        || run_id.chars().any(char::is_control)
        || limit < 1024
    {
        return Err(Error::new(
            ErrorCode::Usage,
            0,
            "event_sink",
            "invalid run ID or event budget",
        ));
    }
    Ok(())
}

impl<W: Write> NdjsonSink<W> {
    pub fn new(writer: W, run_id: impl Into<String>, limit: usize) -> Result<Self> {
        let run_id = run_id.into();
        validate_ndjson(&run_id, limit)?;
        Ok(Self {
            writer,
            run_id,
            sequence: 0,
            previous: [0; 32],
            limit,
            failed: false,
            scratch: String::new(),
        })
    }
    /// Digest of the last fully written event, or zeroes before the first event.
    pub fn chain_tip(&self) -> [u8; 32] {
        self.previous
    }
    pub fn finish(mut self) -> Result<W> {
        if self.failed {
            return Err(Error::new(
                ErrorCode::Io,
                0,
                "event_sink",
                "sink failed; discard partial output",
            ));
        }
        self.writer.flush()?;
        Ok(self.writer)
    }
}
impl<W: Write> EventSink for NdjsonSink<W> {
    fn run_id(&self) -> &str {
        &self.run_id
    }
    fn emit(&mut self, event: &Event) -> Result<u64> {
        if self.failed {
            return Err(Error::new(
                ErrorCode::Io,
                0,
                "event_sink",
                "sink is poisoned after an earlier failure",
            ));
        }
        let seq = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| Error::limit("event_sequence"))?;
        // Outer wrapper bytes around `body`:
        // `{"event":` (9) + `,"previous_sha256":"` (20) + 64 + `","event_sha256":"` (18) + 64 + `"}\n` (3) = 178.
        const ENVELOPE_OVERHEAD: usize = 9 + 20 + 64 + 18 + 64 + 3;
        let body_limit = self
            .limit
            .checked_sub(ENVELOPE_OVERHEAD)
            .ok_or_else(|| Error::limit("report_bytes"))?;
        event.encode_into(&self.run_id, seq, &mut self.scratch, body_limit)?;
        let mut hash = sha256::Sha256::new();
        hash.update(HASH_DOMAIN);
        hash.update(&self.previous);
        hash.update(self.scratch.as_bytes());
        let digest = hash.finalize();
        let prev_hex = pcap_evidence_core::hex::encode_digest(&self.previous);
        let next_hex = pcap_evidence_core::hex::encode_digest(&digest);
        let written = self
            .writer
            .write_all(b"{\"event\":")
            .and_then(|_| self.writer.write_all(self.scratch.as_bytes()))
            .and_then(|_| self.writer.write_all(b",\"previous_sha256\":\""))
            .and_then(|_| self.writer.write_all(&prev_hex))
            .and_then(|_| self.writer.write_all(b"\",\"event_sha256\":\""))
            .and_then(|_| self.writer.write_all(&next_hex))
            .and_then(|_| self.writer.write_all(b"\"}\n"))
            .and_then(|_| {
                if matches!(
                    event.kind(),
                    EventKind::CaptureComplete | EventKind::CaptureAborted
                ) {
                    self.writer.flush()
                } else {
                    Ok(())
                }
            });
        if let Err(e) = written {
            self.failed = true;
            return Err(e.into());
        }
        self.previous = digest;
        self.sequence = seq;
        Ok(seq)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_evidence_core::provenance::{PacketId, SourceSpan};

    fn sample_evidence() -> Evidence {
        let packet = PacketId {
            capture: [0u8; 32],
            frame: 7,
            record_offset: 128,
        };
        Evidence {
            spans: vec![SourceSpan {
                start: 0,
                end: 4,
                packet,
                packet_start: 54,
            }],
            packets: vec![packet],
            reconstructed_sha256: Some(sha256::digest(b"test")),
            byte_length: 4,
        }
    }

    #[test]
    fn encode_into_matches_json_encode_bounded_across_variants_and_limits() {
        let mut events = vec![
            Event::new(
                EvidenceStatus::Observed,
                Message::Modbus(Modbus {
                    transaction_id: 42,
                    unit: 1,
                    function: 3,
                    role: crate::plugin::Role::Request,
                    role_from_configuration: true,
                    request_shape_valid: true,
                    response_shape_valid: false,
                    semantics_supported: true,
                    boundary_verified: true,
                    semantic_subset: Json::object([("ok", Json::Bool(true))]),
                }),
            ),
            Event::new(
                EvidenceStatus::Observed,
                Message::Iec104(Iec104 {
                    format: "I",
                    send_sequence: Some(2),
                    receive_sequence: Some(4),
                    u_function: None,
                    u_function_name: None,
                    type_id: Some(45),
                    type_name: Some("C_SC_NA_1"),
                    cause: Some(6),
                    cause_name: Some("activation"),
                    negative_confirm: Some(false),
                    test: Some(false),
                    originator: Some(0),
                    common_address: Some(1),
                    object_count: Some(1),
                    sequential: Some(false),
                    class: "activation",
                    boundary_verified: true,
                    semantic_subset: Json::object([("ok", Json::Bool(true))]),
                }),
            ),
            Event::new(
                EvidenceStatus::Observed,
                Message::Iec104(Iec104 {
                    format: "U",
                    send_sequence: None,
                    receive_sequence: None,
                    u_function: Some(0x07),
                    u_function_name: Some("startdt_act"),
                    type_id: None,
                    type_name: None,
                    cause: None,
                    cause_name: None,
                    negative_confirm: None,
                    test: None,
                    originator: None,
                    common_address: None,
                    object_count: None,
                    sequential: None,
                    class: "activation",
                    boundary_verified: true,
                    semantic_subset: Json::object([("ok", Json::Bool(true))]),
                }),
            ),
            Event::new(
                EvidenceStatus::Observed,
                Message::Dnp3Link(Dnp3Link {
                    control: 0xc4,
                    function_name: "unconfirmed_user_data",
                    source: 1,
                    destination: 2,
                    broadcast: false,
                    destination_address_kind: "unicast",
                    broadcast_confirm_policy: None,
                    link_workflow: Json::object([("k", Json::string("v\"\\"))]),
                }),
            ),
            Event::new(
                EvidenceStatus::Observed,
                Message::Dnp3Application(Dnp3Application {
                    source: 1,
                    destination: 2,
                    function: 1,
                    function_name: "read",
                    sequence: 3,
                    class: "request",
                    complete: true,
                    pairing_eligibility: "eligible_identifier_candidate_only",
                    object_semantic_subset: Json::object([("n", Json::Number(1))]),
                    object_semantic_subsets: vec![Dnp3FragmentSemantics {
                        fragment_index: 0,
                        object_fields: Json::object([("n", Json::Number(1))]),
                        application_workflow: Json::object([("w", Json::Bool(false))]),
                    }],
                    application_object_evidence: sample_evidence(),
                    application_fragment_evidence: vec![Dnp3FragmentEvidence {
                        fragment_index: 0,
                        control: 0xc3,
                        function: 1,
                        sequence: 3,
                        first: true,
                        final_fragment: true,
                        objects: sample_evidence(),
                        raw: sample_evidence(),
                    }],
                    transport_scope: "one_reconstruction_window",
                }),
            ),
            Event::new(
                EvidenceStatus::Observed,
                Payload::Open(
                    EventKind::Metadata,
                    Json::object([("proto", Json::string("tcp"))]),
                ),
            ),
            Event::new(
                EvidenceStatus::Observed,
                Payload::Network(Network::Link(Json::object([(
                    "ethertype",
                    Json::Number(0x88b8),
                )]))),
            ),
        ];
        for (i, event) in events.iter_mut().enumerate() {
            event.session = Some(i as u64 + 1);
            event.direction = Some((i % 2) as u8);
            event.protocol = Some("proto\"name".into());
            event.stream_range = Some((0, 12));
            event.related_events = vec![1, 2];
            event.evidence = sample_evidence();
            event.extensions = vec![("extra_field", Json::string("ext"))];

            let expected = event
                .json("run-1", i as u64 + 1)
                .expect("json")
                .encode_bounded(1024 * 1024)
                .expect("encode");
            let mut actual = String::new();
            event
                .encode_into("run-1", i as u64 + 1, &mut actual, expected.len())
                .expect("encode_into exact limit");
            assert_eq!(actual, expected);

            let err = event
                .encode_into("run-1", i as u64 + 1, &mut actual, expected.len() - 1)
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::LimitExceeded);
            assert!(actual.is_empty(), "a refused event leaves no partial text");
        }

        // Extension collision must fail identically in both paths.
        let mut colliding = Event::new(
            EvidenceStatus::Observed,
            Payload::Open(
                EventKind::Metadata,
                Json::object([("proto", Json::string("tcp"))]),
            ),
        );
        colliding.extensions = vec![("proto", Json::string("dup"))];
        assert_eq!(
            colliding.json("run-1", 1).unwrap_err().code,
            ErrorCode::Invariant
        );
        let mut buf = String::new();
        assert_eq!(
            colliding
                .encode_into("run-1", 1, &mut buf, 1024 * 1024)
                .unwrap_err()
                .code,
            ErrorCode::Invariant
        );
    }
}
