//! Stream engine (`pcap_evidence_stream::analyze_reader`) reduced to the shared view.
//!
//! The engine's result is its event sequence. `Event::data` is a `Json` tree; the
//! accessors below read it by key and panic on a missing key or a wrong type, so a
//! change to the event layout fails this test instead of silently dropping a fact.
use super::view::*;
use pcap_evidence_core::json::Json;
use pcap_evidence_stream::{
    analyze_reader, Event, EventKind, EventSink, EvidenceStatus, Registry, Result, StreamConfig,
};
use std::collections::BTreeMap;

/// An event with its `data` member as the v1 output renders it. The view
/// reads the rendered data, which is what a consumer of the stream sees.
struct Recorded {
    event: Event,
    data: Json,
}
impl std::ops::Deref for Recorded {
    type Target = Event;
    fn deref(&self) -> &Event {
        &self.event
    }
}

#[derive(Default)]
struct Collect {
    events: Vec<Recorded>,
}
impl EventSink for Collect {
    fn run_id(&self) -> &str {
        "parity"
    }
    fn emit(&mut self, event: &Event) -> Result<u64> {
        self.events.push(Recorded {
            event: event.clone(),
            data: event.data_json(),
        });
        Ok(self.events.len() as u64)
    }
}

fn find<'a>(json: &'a Json, key: &str) -> Option<&'a Json> {
    match json {
        Json::Object(fields) => fields.iter().find(|(name, _)| *name == key).map(|(_, v)| v),
        _ => None,
    }
}
fn field<'a>(json: &'a Json, key: &str) -> &'a Json {
    find(json, key).unwrap_or_else(|| panic!("stream view: no `{key}` in {}", json.encode()))
}
fn text<'a>(json: &'a Json, key: &str) -> &'a str {
    match field(json, key) {
        Json::String(value) => value,
        other => panic!("stream view: `{key}` is {other:?}, not a string"),
    }
}
fn number(json: &Json, key: &str) -> u64 {
    match field(json, key) {
        Json::Number(value) => *value,
        other => panic!("stream view: `{key}` is {other:?}, not a number"),
    }
}
fn narrow<T: TryFrom<u64>>(json: &Json, key: &str) -> T {
    T::try_from(number(json, key))
        .unwrap_or_else(|_| panic!("stream view: `{key}` is out of range"))
}
fn flag(json: &Json, key: &str) -> bool {
    match field(json, key) {
        Json::Bool(value) => *value,
        other => panic!("stream view: `{key}` is {other:?}, not a boolean"),
    }
}
fn list<'a>(json: &'a Json, key: &str) -> &'a [Json] {
    match field(json, key) {
        Json::Array(items) => items,
        other => panic!("stream view: `{key}` is {other:?}, not an array"),
    }
}
/// Wide integers are decimal strings in events.
fn decimal<T: std::str::FromStr>(value: &str) -> T {
    value
        .parse()
        .unwrap_or_else(|_| panic!("stream view: `{value}` is not a decimal integer"))
}
fn optional_decimal<T: std::str::FromStr>(json: &Json, key: &str) -> Option<T> {
    match field(json, key) {
        Json::Null => None,
        Json::String(value) => Some(decimal(value)),
        other => panic!("stream view: `{key}` is {other:?}"),
    }
}
/// The `error` member as `(code, field)`, when present and not null.
fn error_parts(json: &Json) -> Option<(&str, &str)> {
    match find(json, "error") {
        None | Some(Json::Null) => None,
        Some(error) => Some((text(error, "code"), text(error, "field"))),
    }
}
fn sha_from_hex(hex: &str) -> Sha {
    assert_eq!(hex.len(), 64, "stream view: `{hex}` is not a SHA-256");
    let mut out = [0; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * index..2 * index + 2], 16)
            .unwrap_or_else(|_| panic!("stream view: `{hex}` is not hexadecimal"));
    }
    out
}
fn peer(json: &Json, prefix: &str) -> Peer {
    Peer {
        address: decimal_address(text(json, &format!("{prefix}_ip"))),
        port: narrow(json, &format!("{prefix}_port")),
    }
}
fn decimal_address(value: &str) -> std::net::IpAddr {
    value
        .parse()
        .unwrap_or_else(|_| panic!("stream view: `{value}` is not an IP address"))
}
fn frames(event: &Recorded) -> Frames {
    event.evidence.packets.iter().map(|p| p.frame).collect()
}
fn evidence_sha(event: &Recorded) -> Sha {
    event
        .evidence
        .reconstructed_sha256
        .unwrap_or_else(|| panic!("stream view: {:?} without a byte hash", event.kind()))
}
fn message_ref(event: &Recorded) -> MessageRef {
    MessageRef {
        direction: direction(event),
        first_byte: event
            .evidence
            .spans
            .first()
            .map(|span| (span.packet.frame, span.packet_start)),
        sha256: evidence_sha(event),
    }
}
fn session(event: &Recorded) -> u64 {
    event
        .session
        .unwrap_or_else(|| panic!("stream view: {:?} without a session", event.kind()))
}
fn direction(event: &Recorded) -> u8 {
    event
        .direction
        .unwrap_or_else(|| panic!("stream view: {:?} without a direction", event.kind()))
}
fn range(event: &Recorded) -> (i64, i64) {
    event
        .stream_range
        .unwrap_or_else(|| panic!("stream view: {:?} without a stream range", event.kind()))
}
fn put(facts: &mut Facts, facet: Facet, subject: Subject, value: Value) {
    let previous = facts.insert((facet, subject.clone()), value);
    assert!(
        previous.is_none(),
        "stream view: two {facet:?} facts for {subject:?}"
    );
}

/// Sessions resolved to view identities.
#[derive(Default)]
struct Sessions {
    /// TCP session to generation.
    tcp: BTreeMap<u64, FlowId>,
    /// UDP session to the frames of its most recent datagram. The engine emits a
    /// datagram's protocol events immediately after its network event.
    udp: BTreeMap<u64, Frames>,
}
impl Sessions {
    fn flow(&self, event: &Recorded) -> FlowId {
        self.tcp
            .get(&session(event))
            .unwrap_or_else(|| panic!("stream view: {:?} outside a TCP session", event.kind()))
            .clone()
    }
    fn scope(&self, event: &Recorded) -> Scope {
        let id = session(event);
        match (self.tcp.get(&id), self.udp.get(&id)) {
            (Some(flow), _) => Scope::Tcp(flow.clone(), direction(event)),
            (None, Some(datagram)) => Scope::Udp(datagram.clone()),
            (None, None) => panic!("stream view: {:?} in unknown session {id}", event.kind()),
        }
    }
}

/// Append to a list-valued fact, creating it when absent.
fn append<T>(
    facts: &mut Facts,
    facet: Facet,
    subject: Subject,
    item: T,
    wrap: fn(Vec<T>) -> Value,
    unwrap: fn(&mut Value) -> Option<&mut Vec<T>>,
) {
    let value = facts
        .entry((facet, subject))
        .or_insert_with(|| wrap(Vec::new()));
    unwrap(value)
        .unwrap_or_else(|| panic!("stream view: {facet:?} holds another type"))
        .push(item);
}
macro_rules! push {
    ($facts:expr, $facet:expr, $subject:expr, $variant:ident, $item:expr) => {
        append(
            $facts,
            $facet,
            $subject,
            $item,
            Value::$variant,
            |value| match value {
                Value::$variant(items) => Some(items),
                _ => None,
            },
        )
    };
}

/// The reason of each transaction, window by window.
pub(super) fn reasons(input: &[u8], config: &StreamConfig) -> Vec<String> {
    let registry = Registry::builtins(config).expect("built-in registry");
    let mut sink = Collect::default();
    analyze_reader(input, config.clone(), &registry, &mut sink).expect("an analysis");
    let transactions = sink.events.iter();
    transactions
        .filter(|event| event.kind() == EventKind::Transaction)
        .map(|event| text(&event.data, "reason").to_owned())
        .collect()
}

pub(super) fn reduce(input: &[u8], config: &StreamConfig) -> Facts {
    let registry = Registry::builtins(config).expect("built-in registry");
    let mut sink = Collect::default();
    let mut facts = Facts::new();
    let summary = match analyze_reader(input, config.clone(), &registry, &mut sink) {
        Ok(summary) => summary,
        Err(error) => {
            // Events emitted before the abort are provisional and not compared.
            let outcome = Outcome::Rejected {
                code: error.code,
                field: error.field,
            };
            put(
                &mut facts,
                Facet::Outcome,
                Subject::Capture,
                Value::Outcome(outcome),
            );
            return facts;
        }
    };
    let events = &sink.events;
    assert_eq!(
        events.last().map(|event| event.kind()),
        Some(EventKind::CaptureComplete),
        "stream view: a successful run ends with capture.complete"
    );
    let capture = Subject::Capture;
    put(
        &mut facts,
        Facet::Outcome,
        capture.clone(),
        Value::Outcome(Outcome::Accepted),
    );
    put(
        &mut facts,
        Facet::Source,
        capture.clone(),
        Value::Source(Source {
            bytes: summary.source_bytes,
            sha256: summary.source_sha256,
        }),
    );
    let count = |kind| events.iter().filter(|event| event.kind() == kind).count() as u64;
    put(
        &mut facts,
        Facet::Counts,
        capture.clone(),
        Value::Counts(Counts {
            records: summary.records,
            packets: summary.packets,
            metadata_records: count(EventKind::Metadata),
        }),
    );

    // Every packet identifier of a run carries one namespace value. Which value is the
    // engine's business; the view records only whether it is the capture hash.
    let mut namespaces = events
        .iter()
        .flat_map(|event| event.evidence.packets.iter().map(|packet| packet.capture));
    if let Some(namespace) = namespaces.next() {
        assert!(
            namespaces.all(|other| other == namespace),
            "stream view: packet identifiers of one run use several namespaces"
        );
        let binding = if namespace == summary.source_sha256 {
            PacketNamespace::SourceSha256
        } else {
            PacketNamespace::RunLocal
        };
        put(
            &mut facts,
            Facet::PacketNamespace,
            capture.clone(),
            Value::PacketNamespace(binding),
        );
    }

    // First pass: session identities. A TCP session is named at flow.start and gets its
    // generation, and its uncertain-payload finding, at or before flow.end.
    let mut keys: BTreeMap<u64, &Json> = BTreeMap::new();
    let mut uncertain: BTreeMap<u64, u64> = BTreeMap::new();
    let mut sessions = Sessions::default();
    for event in events {
        match event.kind() {
            EventKind::FlowStart => {
                keys.insert(session(event), field(&event.data, "key"));
            }
            EventKind::Diagnostic
                if text(&event.data, "reason") == "tcp_generation_payload_uncertain" =>
            {
                let frame = event.evidence.packets[0].frame;
                assert!(uncertain.insert(session(event), frame).is_none());
            }
            EventKind::FlowEnd if find(&event.data, "local_generation").is_some() => {
                let id = session(event);
                let key = keys[&id];
                let flow = FlowId {
                    section: narrow(key, "section"),
                    interface: narrow(key, "interface"),
                    link_interface: match field(key, "link_interface") {
                        Json::Null => None,
                        _ => Some(narrow(key, "link_interface")),
                    },
                    vlans: list(key, "vlans")
                        .iter()
                        .map(|vlan| match vlan {
                            Json::Number(n) => *n as u16,
                            other => panic!("stream view: VLAN {other:?}"),
                        })
                        .collect(),
                    tunnel_path: list(key, "tunnel_path")
                        .iter()
                        .map(|hop| match hop {
                            Json::String(hop) => hop.clone(),
                            other => panic!("stream view: tunnel hop {other:?}"),
                        })
                        .collect(),
                    a: peer(key, "source"),
                    b: peer(key, "destination"),
                    generation: decimal(text(&event.data, "local_generation")),
                };
                let subject = Subject::Flow(flow.clone());
                put(
                    &mut facts,
                    Facet::TcpFlow,
                    subject.clone(),
                    Value::TcpFlow(TcpFlow {
                        closed: flag(&event.data, "closed_observed"),
                        midstream: flag(&event.data, "midstream"),
                        first_ns: optional_decimal(&event.data, "first_timestamp_ns"),
                        last_ns: optional_decimal(&event.data, "last_timestamp_ns"),
                        uncertain_payload: uncertain.get(&id).copied(),
                    }),
                );
                put(
                    &mut facts,
                    Facet::TcpPackets,
                    subject,
                    Value::Frames(frames(event)),
                );
                sessions.tcp.insert(id, flow);
            }
            _ => {}
        }
    }

    // Second pass: everything else, in emission order.
    let mut messages: BTreeMap<u64, MessageRef> = BTreeMap::new();
    for (index, event) in events.iter().enumerate() {
        let data = &event.data;
        match event.kind() {
            // Counted or resolved above, or without a snapshot counterpart
            // (`network.reassembled` restates a completed IP reassembly).
            EventKind::CaptureStart
            | EventKind::CaptureComplete
            | EventKind::CaptureAborted
            | EventKind::Metadata
            | EventKind::FlowStart
            | EventKind::FlowEnd
            | EventKind::Reassembled => {}
            EventKind::Packet => {
                let frame = decimal(text(data, "frame"));
                put(
                    &mut facts,
                    Facet::Packet,
                    Subject::Frame(frame),
                    Value::Packet(Packet {
                        record_offset: decimal(text(data, "record_offset")),
                        sha256: sha_from_hex(text(data, "packet_sha256")),
                    }),
                );
                for warning in list(data, "warnings") {
                    let Json::String(code) = warning else {
                        panic!("stream view: warning {warning:?}");
                    };
                    observe(&mut facts, frame, Observation::Diagnostic(code.clone()));
                }
            }
            EventKind::Network => network(&mut facts, &mut sessions, event),
            EventKind::Diagnostic => {
                let reason = text(data, "reason");
                if reason == "tcp_generation_payload_uncertain" {
                    continue; // carried by the TcpFlow fact
                }
                let kind = named(reason, error_parts(data));
                if event.evidence.packets.is_empty() {
                    add_name(&mut facts, Facet::CaptureDiagnostics, capture.clone(), kind);
                } else {
                    for frame in frames(event) {
                        observe(&mut facts, frame, Observation::Diagnostic(kind.clone()));
                    }
                }
            }
            EventKind::Boundary => {
                let reason = text(data, "reason");
                if reason != "eof" {
                    add_name(&mut facts, Facet::WindowCuts, capture.clone(), reason);
                }
            }
            EventKind::StreamChunk => {
                let subject = Subject::Scope(sessions.scope(event));
                let chunk = Chunk {
                    offset: range(event).0,
                    length: event.evidence.byte_length,
                    sha256: evidence_sha(event),
                    base_sequence: match field(data, "base_sequence") {
                        Json::Null => None,
                        _ => Some(narrow(data, "base_sequence")),
                    },
                    anchored_by_syn: flag(data, "anchored_by_observed_syn"),
                    spans: event
                        .evidence
                        .spans
                        .iter()
                        .map(|span| Span {
                            start: span.start,
                            end: span.end,
                            frame: span.packet.frame,
                            packet_start: span.packet_start,
                        })
                        .collect(),
                };
                push!(&mut facts, Facet::TcpChunks, subject, Chunks, chunk);
            }
            EventKind::StreamGap => {
                let subject = Subject::Scope(sessions.scope(event));
                let (start, end) = range(event);
                let gap = Gap {
                    start,
                    end,
                    reason: text(data, "reason").to_owned(),
                };
                push!(&mut facts, Facet::TcpGaps, subject, Gaps, gap);
            }
            EventKind::StreamConflict => {
                let subject = Subject::Scope(sessions.scope(event));
                let (start, end) = range(event);
                let conflict = Conflict {
                    start,
                    end,
                    frames: frames(event),
                };
                push!(
                    &mut facts,
                    Facet::TcpConflicts,
                    subject,
                    Conflicts,
                    conflict
                );
            }
            EventKind::Detection => {
                let subject = Subject::Scope(sessions.scope(event));
                for selected in list(data, "selected") {
                    let Json::String(protocol) = selected else {
                        panic!("stream view: selection {selected:?}");
                    };
                    add_name(&mut facts, Facet::Selection, subject.clone(), protocol);
                }
            }
            EventKind::Message => {
                message(&mut facts, &sessions, event);
                if event.evidence.reconstructed_sha256.is_some() {
                    messages.insert(index as u64 + 1, message_ref(event));
                }
            }
            EventKind::ProtocolIssue => {
                let reason = text(data, "reason");
                let protocol = event.protocol.as_deref().expect("issue protocol");
                let error = error_parts(data);
                if reason == "dnp3_confirmation_fragment_unverified" {
                    let (_, cause) = error.expect("an unverified fragment carries its error");
                    let subject = Subject::Flow(sessions.flow(event));
                    let key = (Facet::Dnp3UnverifiedFragments, subject);
                    match facts.entry(key).or_insert_with(|| Value::List(Vec::new())) {
                        Value::List(reasons) => {
                            reasons.push(cause.to_owned());
                            reasons.sort();
                        }
                        other => panic!("stream view: {other:?}"),
                    }
                } else {
                    // An analyzer failure is the error alone, as the snapshot
                    // engine's failed application is.
                    let kind = match (reason, error) {
                        (pcap_evidence_stream::plugin::ANALYZER_REJECTED, Some((code, field))) => {
                            format!("{code}({field})")
                        }
                        _ => named(reason, error),
                    };
                    add_name(
                        &mut facts,
                        Facet::ProtocolIssues,
                        Subject::Scope(sessions.scope(event)),
                        format!("{protocol}:{kind}"),
                    );
                }
            }
            EventKind::Transaction => {
                // Protocols only this engine decodes (DNS) have no snapshot pair to
                // compare with; the Selection facet already reports them.
                let facet = match event.protocol.as_deref() {
                    Some("modbus") => Facet::ModbusPair,
                    Some("dnp3") => Facet::Dnp3Pair,
                    Some("iec104") => Facet::Iec104Pair,
                    _ => continue,
                };
                let side = |key: &str| -> Vec<MessageRef> {
                    list(data, key)
                        .iter()
                        .map(|id| match id {
                            Json::String(id) => messages[&decimal::<u64>(id)].clone(),
                            other => panic!("stream view: event reference {other:?}"),
                        })
                        .collect()
                };
                put(
                    &mut facts,
                    facet,
                    Subject::Pair {
                        flow: sessions.flow(event),
                        key: text(data, "correlation_key").to_owned(),
                        requests: side("requests"),
                        responses: side("responses"),
                        // Present only when not empty.
                        unclassified: match data {
                            Json::Object(fields)
                                if fields.iter().any(|(k, _)| *k == "unclassified_messages") =>
                            {
                                side("unclassified_messages")
                            }
                            _ => Vec::new(),
                        },
                    },
                    Value::Verdict(verdict(event)),
                );
            }
            EventKind::Dnp3Confirmation => confirmation(&mut facts, &sessions, event),
        }
    }
    facts
}

fn verdict(event: &Recorded) -> Verdict {
    Verdict {
        status: event.status.as_str().to_owned(),
        reason: text(&event.data, "reason").to_owned(),
    }
}

fn network(facts: &mut Facts, sessions: &mut Sessions, event: &Recorded) {
    let data = &event.data;
    let observation = if let Some(Json::String(transport)) = find(data, "transport") {
        let (source, destination) = (peer(data, "source"), peer(data, "destination"));
        match transport.as_str() {
            "tcp" => {
                // An unassigned segment also gets a diagnostic naming the reason; an
                // ambiguous one is reported only through this field.
                if text(data, "disposition") == "ambiguous_generation" {
                    for frame in frames(event) {
                        observe(
                            facts,
                            frame,
                            Observation::Diagnostic("ambiguous_generation".into()),
                        );
                    }
                }
                Observation::Tcp {
                    source,
                    destination,
                }
            }
            "udp" => {
                let datagram = frames(event);
                put(
                    facts,
                    Facet::UdpDatagram,
                    Subject::Scope(Scope::Udp(datagram.clone())),
                    Value::Datagram(Datagram {
                        source,
                        destination,
                        length: event.evidence.byte_length,
                        sha256: evidence_sha(event),
                    }),
                );
                sessions.udp.insert(session(event), datagram);
                Observation::Udp {
                    source,
                    destination,
                }
            }
            other => panic!("stream view: transport {other}"),
        }
    } else if let Some(Json::String(hop)) = find(data, "encapsulation") {
        Observation::Tunnel(hop.clone())
    } else {
        Observation::Metadata {
            protocol: event.protocol.clone().expect("metadata protocol"),
            supported: event.status == EvidenceStatus::Observed,
        }
    };
    for frame in frames(event) {
        observe(facts, frame, observation.clone());
    }
}

fn message(facts: &mut Facts, sessions: &Sessions, event: &Recorded) {
    let data = &event.data;
    let subject = Subject::Scope(sessions.scope(event));
    match event.protocol.as_deref() {
        Some("modbus") => {
            let message = ModbusMessage {
                offset: range(event).0,
                sha256: evidence_sha(event),
                transaction: narrow(data, "transaction_id"),
                unit: narrow(data, "unit"),
                function: narrow(data, "function"),
                boundary_verified: flag(data, "boundary_verified"),
            };
            let role = match text(data, "role") {
                "request" => Role::Request,
                "response" => Role::Response,
                "unknown" => Role::Unknown,
                other => panic!("stream view: Modbus role {other}"),
            };
            push!(
                facts,
                Facet::ModbusMessages,
                subject.clone(),
                ModbusMessages,
                message
            );
            push!(facts, Facet::ModbusRoles, subject, Roles, role);
        }
        Some("dnp3") => match find(data, "layer") {
            Some(Json::String(layer)) if layer == "link" => {
                let link = Dnp3Link {
                    offset: range(event).0,
                    sha256: evidence_sha(event),
                    control: narrow(data, "control"),
                    source: narrow(data, "source"),
                    destination: narrow(data, "destination"),
                };
                push!(facts, Facet::Dnp3Link, subject, Dnp3Link, link);
            }
            Some(Json::String(layer)) if layer == "application_message" => {
                let objects = field(data, "application_object_evidence");
                let message = Dnp3Message {
                    source: narrow(data, "source"),
                    destination: narrow(data, "destination"),
                    function: narrow(data, "function"),
                    sequence: narrow(data, "sequence"),
                    class: text(data, "class").to_owned(),
                    complete: flag(data, "complete"),
                    objects_sha256: sha_from_hex(text(objects, "reconstructed_sha256")),
                };
                push!(facts, Facet::Dnp3Messages, subject, Dnp3Messages, message);
            }
            // Unassembled fragments and the confirmation projection's fragment events
            // restate bytes the link and confirmation facets already cover.
            _ => {}
        },
        Some("iec104") => {
            let opt_u8 = |k: &str| match find(data, k) {
                Some(Json::Number(n)) => Some(u8::try_from(*n).expect("u8")),
                Some(Json::Null) | None => None,
                other => panic!("stream view: {k} = {other:?}"),
            };
            let opt_u16 = |k: &str| match find(data, k) {
                Some(Json::Number(n)) => Some(u16::try_from(*n).expect("u16")),
                Some(Json::Null) | None => None,
                other => panic!("stream view: {k} = {other:?}"),
            };
            let message = Iec104Message {
                offset: range(event).0,
                sha256: evidence_sha(event),
                format: text(data, "format").to_owned(),
                type_id: opt_u8("type_id"),
                cause: opt_u8("cause"),
                common_address: opt_u16("common_address"),
                class: text(data, "class").to_owned(),
                boundary_verified: flag(data, "boundary_verified"),
            };
            push!(
                facts,
                Facet::Iec104Messages,
                subject,
                Iec104Messages,
                message
            );
        }
        // Protocols only this engine decodes: reported by the Selection facet.
        _ => {}
    }
}

fn confirmation(facts: &mut Facts, sessions: &Sessions, event: &Recorded) {
    let data = &event.data;
    let participant = |json: &Json| Participant {
        direction: narrow(json, "direction"),
        source: narrow(json, "source"),
        destination: narrow(json, "destination"),
        function: narrow(json, "function"),
        sequence: narrow(json, "sequence"),
        unsolicited: flag(json, "unsolicited_namespace"),
        confirm_requested: flag(json, "confirmation_requested"),
        link_direction: flag(json, "link_direction"),
        sha256: sha_from_hex(text(field(json, "evidence"), "reconstructed_sha256")),
    };
    let sorted = |key: &str| {
        let mut items: Vec<_> = list(data, key).iter().map(participant).collect();
        items.sort();
        items
    };
    let confirms = sorted("confirms");
    let first = confirms.first().expect("a candidate has a confirm").clone();
    let mut excluded: Vec<_> = list(data, "excluded_targets")
        .iter()
        .map(|target| {
            (
                participant(field(target, "participant")),
                text(target, "reason").to_owned(),
            )
        })
        .collect();
    excluded.sort();
    let subject = Subject::Confirmation {
        flow: sessions.flow(event),
        source: first.source,
        destination: first.destination,
        sequence: first.sequence,
        unsolicited: first.unsolicited,
    };
    put(
        facts,
        Facet::Dnp3Confirmation,
        subject.clone(),
        Value::Confirmation(Confirmation {
            confirms,
            targets: sorted("targets"),
            excluded,
            unclassified: decimal(text(data, "unverified_fragments")),
        }),
    );
    put(
        facts,
        Facet::Dnp3ConfirmationVerdict,
        subject,
        Value::Verdict(verdict(event)),
    );
}
