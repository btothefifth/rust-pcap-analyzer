//! The built-in analyzers: DNP3, Modbus, DNS, HTTP/1, TLS, QUIC, DHCP, DHCPv6, SMB2.
use super::{
    correlate::transaction_event, dnp_workflow, AnalyzerLimits, AnalyzerPlugin, Context,
    CorrelationHint, DatagramAnalyzer, DatagramInput, Deferred, IssueEvidence, Output,
    ProtocolDetector, Retained, Role, Spent, StreamAnalyzer, StreamInput,
};
use crate::{
    config::StreamConfig,
    events::{EventSink, EvidenceStatus, Iec104, Message, Modbus, TlsRecord, TransactionDetail},
    malformed, protocols, Error, Result,
};
use pcap_evidence_core::{
    json::Json,
    provenance::EvidenceBytes,
    tcp::{StreamChunk, StreamResult},
    Limits,
};
use pcap_evidence_protocols::{
    iec104::{self, pairing::Iec104Pairing, ApduFramer, Control as Iec104Control, Iec104Message},
    modbus::{self, mbap, pairing::ModbusPairing, ModbusMessage},
    transaction::{self, Budget, Competitor, Input, Verdict},
    Framer as WireFramer, Framing, ProbeInput, ProbeResult, ProbeStrength, ProbeTransport,
    ProtocolId,
};
use std::collections::BTreeMap;

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Dnp3,
    Modbus,
    Iec104,
    Dns,
    Http,
    Tls,
    Quic,
    Dhcp,
    Dhcpv6,
    Smb,
}
pub(super) struct Builtin(pub(super) Kind);
impl Builtin {
    fn name(&self) -> &'static str {
        self.0.name()
    }
}
impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Dnp3 => ProtocolId::Dnp3.as_str(),
            Kind::Modbus => ProtocolId::Modbus.as_str(),
            Kind::Iec104 => ProtocolId::Iec104.as_str(),
            Kind::Dns => "dns",
            Kind::Http => "http1",
            Kind::Tls => "tls",
            Kind::Quic => "quic",
            Kind::Dhcp => "dhcp",
            Kind::Dhcpv6 => "dhcpv6",
            Kind::Smb => "smb2",
        }
    }
}
fn matched(protocol: &'static str, examined_bytes: usize) -> ProbeResult {
    ProbeResult::Match {
        protocol,
        strength: ProbeStrength::HeaderStructure,
        examined_bytes,
        reason: "bounded_structural_candidate_not_authenticated_identity",
    }
}
/// An HTTP/1 status line, or a request line that ends in an HTTP/1 version: a
/// SIP request (`OPTIONS sip:x SIP/2.0`) shares the method but not the version.
fn http_probe(b: &[u8]) -> ProbeResult {
    const METHODS: [&[u8]; 9] = [
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"CONNECT ",
        b"TRACE ",
        b"PATCH ",
    ];
    if b.len() < 8 {
        return ProbeResult::NeedMore { minimum_total: 8 };
    }
    if b.starts_with(b"HTTP/1.") {
        if b.len() < 9 {
            return ProbeResult::NeedMore { minimum_total: 9 };
        }
        return if b.starts_with(b"HTTP/1.0 ") || b.starts_with(b"HTTP/1.1 ") {
            matched("http1", 9)
        } else {
            ProbeResult::NoMatch
        };
    }
    if !METHODS.iter().any(|m| b.starts_with(m)) {
        return ProbeResult::NoMatch;
    }
    // The request line is printable up to its CRLF.
    let Some(end) = b
        .iter()
        .position(|&c| c == b'\r' || !(c == b' ' || c.is_ascii_graphic()))
    else {
        return ProbeResult::NeedMore {
            minimum_total: b.len() + 1,
        };
    };
    if b[end] != b'\r' {
        return ProbeResult::NoMatch;
    }
    if b.len() < end + 2 {
        return ProbeResult::NeedMore {
            minimum_total: end + 2,
        };
    }
    let line = &b[..end];
    if b[end + 1] == b'\n' && (line.ends_with(b" HTTP/1.0") || line.ends_with(b" HTTP/1.1")) {
        matched("http1", end + 2)
    } else {
        ProbeResult::NoMatch
    }
}
impl ProtocolDetector for Builtin {
    fn protocol(&self) -> &'static str {
        self.name()
    }
    fn detect(&self, i: &ProbeInput<'_>) -> ProbeResult {
        let b = i.prefix;
        let tcp = i.transport == ProbeTransport::Tcp;
        match self.0 {
            Kind::Dnp3 => ProtocolId::Dnp3.detect(i),
            Kind::Modbus => ProtocolId::Modbus.detect(i),
            Kind::Iec104 => ProtocolId::Iec104.detect(i),
            Kind::Dns => {
                let (body, n) = if tcp {
                    if b.len() < 2 {
                        return ProbeResult::NeedMore { minimum_total: 2 };
                    }
                    let n = usize::from(protocols::be16(b, 0));
                    if n < 12 {
                        return ProbeResult::NoMatch;
                    }
                    if b.len() < n + 2 {
                        return ProbeResult::NeedMore {
                            minimum_total: n + 2,
                        };
                    }
                    (&b[2..2 + n], n + 2)
                } else {
                    (b, b.len())
                };
                if body.len() < 12 {
                    return ProbeResult::NeedMore {
                        minimum_total: if tcp { 14 } else { 12 },
                    };
                }
                if body[3] & 0x40 != 0 || (body[2] & 0x78) > 0x30 {
                    return ProbeResult::NoMatch;
                }
                if protocols::dns(body).is_ok() {
                    matched("dns", n)
                } else {
                    ProbeResult::NoMatch
                }
            }
            Kind::Http => {
                if !tcp {
                    return ProbeResult::NoMatch;
                }
                http_probe(b)
            }
            Kind::Tls => {
                if !tcp {
                    return ProbeResult::NoMatch;
                }
                if b.len() < 5 {
                    return ProbeResult::NeedMore { minimum_total: 5 };
                }
                let n = protocols::be16(b, 3);
                if (20..=24).contains(&b[0]) && b[1] == 3 && b[2] <= 4 && n <= 18432 {
                    matched("tls", 5)
                } else {
                    ProbeResult::NoMatch
                }
            }
            Kind::Quic => {
                if !tcp && protocols::quic(b).is_ok() {
                    matched("quic", b.len().min(47))
                } else {
                    ProbeResult::NoMatch
                }
            }
            Kind::Dhcp => {
                if !tcp && b.len() >= 240 && protocols::dhcp(b).is_ok() {
                    matched("dhcp", b.len())
                } else {
                    ProbeResult::NoMatch
                }
            }
            Kind::Dhcpv6 => {
                // Require at least one option. Small type/transaction fields alone
                // are far too weak a discriminator for arbitrary UDP payloads.
                if !tcp && b.len() >= 8 && protocols::dhcpv6(b).is_ok() {
                    matched("dhcpv6", b.len())
                } else {
                    ProbeResult::NoMatch
                }
            }
            Kind::Smb => {
                if !tcp || b.len() < 8 || b[0] != 0 {
                    return ProbeResult::NoMatch;
                }
                if [0xfe, 0xfd, 0xfc].contains(&b[4]) && b[5..8] == *b"SMB" {
                    matched("smb2", 8)
                } else {
                    ProbeResult::NoMatch
                }
            }
        }
    }
}
impl AnalyzerPlugin for Builtin {
    fn stream(&self, limits: AnalyzerLimits) -> Option<Box<dyn StreamAnalyzer>> {
        match self.0 {
            Kind::Dnp3
            | Kind::Modbus
            | Kind::Iec104
            | Kind::Dns
            | Kind::Http
            | Kind::Tls
            | Kind::Smb => Some(Box::new(Framer {
                kind: self.0,
                buffer: EvidenceBytes::default(),
                offset: 0,
                boundary: false,
                next: None,
                limits,
                work: 0,
                http_done: false,
                handshake: EvidenceBytes::default(),
            })),
            _ => None,
        }
    }
    fn datagram(&self, limits: AnalyzerLimits) -> Option<Box<dyn DatagramAnalyzer>> {
        match self.0 {
            Kind::Dnp3 | Kind::Dns | Kind::Quic | Kind::Dhcp | Kind::Dhcpv6 => {
                Some(Box::new(UdpBuiltin {
                    kind: self.0,
                    limits,
                }))
            }
            _ => None,
        }
    }
    fn issue_key(&self, code: &str, bytes: &EvidenceBytes, out: &Output<'_>) -> Option<String> {
        match self.0 {
            Kind::Modbus => modbus_issue_key(code, bytes, out),
            Kind::Iec104 => matches!(
                code,
                "truncated_iec104_apdu"
                    | "iec104_application_bytes"
                    | "invalid_iec104_apci"
                    | "invalid_iec104_control"
                    | "truncated_iec104_asdu"
                    | super::ANALYZER_REJECTED
            )
            .then(String::new),
            // A failed DNP3 analyzer leaves the flow's other messages unknown;
            // its window-close correlation makes that flow's context ambiguous.
            Kind::Dnp3 => (code == super::ANALYZER_REJECTED).then(String::new),
            _ => None,
        }
    }
    fn emit_deferred(
        &self,
        unit: &Deferred,
        admitted: bool,
        limits: &AnalyzerLimits,
        out: &mut Output<'_>,
    ) -> Result<()> {
        match self.0 {
            Kind::Modbus if admitted => {
                emit_modbus(&unit.raw, unit.offset, unit.boundary, out, limits)
            }
            Kind::Modbus => out.issue(self.name(), "modbus_protocol_messages", &unit.raw),
            _ => Err(malformed("plugin", "deferred unit without an emitter")),
        }
    }
    fn close_window(
        &self,
        retained: &[&Retained],
        sink: &mut dyn EventSink,
        config: &StreamConfig,
        spent: &mut Spent,
    ) -> Result<()> {
        match self.0 {
            Kind::Dnp3 => dnp_workflow::close_window(retained, sink, config, spent),
            Kind::Modbus => modbus_close_window(retained, sink, config, spent),
            Kind::Iec104 => iec104_close_window(retained, sink, config, spent),
            _ => Ok(()),
        }
    }
}

/// The key under which a Modbus issue competes with the transactions of its
/// window: an incomplete or refused unit by its captured transaction prefix,
/// any other issue (a framing failure) with every transaction of the flow.
fn modbus_issue_key(code: &str, bytes: &EvidenceBytes, out: &Output<'_>) -> Option<String> {
    match code {
        "truncated_modbus_mbap"
        | "truncated_modbus_adu"
        | "modbus_application_bytes"
        | "modbus_protocol_messages" => {}
        // Informational: the unit is still a message of the window.
        "modbus_start_boundary_unverified"
        | "unsupported_modbus_function_or_role"
        | "invalid_modbus_pdu_shape" => return None,
        _ => return Some(String::new()),
    }
    let role = if out.ports.contains(&out.context.source.port)
        && !out.ports.contains(&out.context.destination.port)
    {
        modbus::Role::Response
    } else {
        modbus::Role::Unknown
    };
    Some(modbus::observation_prefix(bytes.data(), role))
}

/// One Modbus ADU of a window, retained for the transaction correlator.
struct ModbusUnit {
    context: Context,
    message: ModbusMessage,
}

fn retained_state(detail: &'static str) -> Error {
    Error::new(
        crate::ErrorCode::Invariant,
        0,
        "modbus_retained_state",
        detail,
    )
}

/// The Modbus plugin's window-close projection: the one transaction correlator
/// over the window's ADUs, with its issues as competing evidence, under the
/// configured limits. One flow is one session, window and TCP generation.
/// Every transaction is computed before any event is emitted.
fn modbus_close_window(
    retained: &[&Retained],
    sink: &mut dyn EventSink,
    config: &StreamConfig,
    spent: &mut Spent,
) -> Result<()> {
    type FlowKey = (u64, u64, Option<usize>);
    let flow_key = |c: &Context| (c.session, c.window, c.generation);
    let mut flows: BTreeMap<FlowKey, usize> = BTreeMap::new();
    let mut units = Vec::new();
    let mut issues = Vec::new();
    for item in retained {
        let event = *item
            .events()
            .first()
            .ok_or_else(|| retained_state("retained Modbus state without its event"))?;
        if let Some(unit) = item.state::<ModbusUnit>() {
            flows.insert(flow_key(&unit.context), 0);
            units.push((unit, event));
        } else if let Some(issue) = item.state::<IssueEvidence>() {
            flows.insert(flow_key(&issue.context), 0);
            issues.push((issue, event));
        } else {
            return Err(retained_state("Modbus state of another type"));
        }
    }
    let mut sessions = Vec::with_capacity(flows.len());
    for (index, (key, flow)) in flows.iter_mut().enumerate() {
        *flow = index;
        sessions.push(key.0);
    }
    let inputs: Vec<Input<'_, ModbusPairing, u64>> = units
        .iter()
        .map(|(unit, event)| Input {
            context: transaction::Context {
                flow: flows[&flow_key(&unit.context)],
                direction: usize::from(unit.context.direction),
                ambiguous: unit.context.ambiguous,
                transport_loss: unit.context.transport_loss,
                boundary_verified: unit.context.boundary_verified,
            },
            message: &unit.message,
            reference: *event,
        })
        .collect();
    // An issue without capture-bound bytes marks a gap, where transport loss
    // already keeps every message of the flow out of pairing.
    let competitors: Vec<_> = issues
        .iter()
        .filter_map(|(issue, event)| {
            Some(Competitor {
                flow: flows[&flow_key(&issue.context)],
                capture: issue.capture?,
                prefix: issue.key.clone(),
                witness: Some(*event),
            })
        })
        .collect();
    let mut budget = Budget::competitors_as_work(&config.base.limits).with_spent(*spent);
    let transactions = transaction::correlate(
        &ModbusPairing,
        &inputs,
        &competitors,
        |event| *event,
        &mut budget,
    )?;
    *spent = budget.spent();
    let messages: BTreeMap<u64, &ModbusMessage> = units
        .iter()
        .map(|(unit, event)| (*event, &unit.message))
        .collect();
    let mut events = Vec::with_capacity(transactions.len());
    for t in &transactions {
        let fields = match (t.requests.as_slice(), t.responses.as_slice()) {
            ([request], [response]) => {
                modbus_pair_fields(t.verdict, *request, *response, &messages)
            }
            _ => TransactionDetail::None,
        };
        events.push(transaction_event(
            sessions[t.flow],
            "modbus",
            t.key.to_string(),
            t,
            fields,
        ));
    }
    for event in &events {
        sink.emit(event)?;
    }
    Ok(())
}

/// The read mapping of a candidate pair, or the disagreeing fields of an
/// inconsistent one.
fn modbus_pair_fields(
    verdict: Verdict,
    request: u64,
    response: u64,
    messages: &BTreeMap<u64, &ModbusMessage>,
) -> TransactionDetail {
    let Some((a, b)) = messages
        .get(&request)
        .zip(messages.get(&response))
        .and_then(|(q, r)| modbus::pair_summaries(q, r))
    else {
        return TransactionDetail::None;
    };
    let detail = match verdict {
        Verdict::Pair | Verdict::PairUnverifiedBoundary => a
            .read_mapping(
                &b,
                verdict,
                request.to_string().into(),
                response.to_string().into(),
            )
            .map(TransactionDetail::ReadMapping),
        Verdict::Inconsistent => a
            .disagreeing_fields(&b)
            .map(TransactionDetail::DisagreeingFields),
        _ => None,
    };
    detail.unwrap_or(TransactionDetail::None)
}

struct UdpBuiltin {
    kind: Kind,
    limits: AnalyzerLimits,
}
impl DatagramAnalyzer for UdpBuiltin {
    fn analyze(&mut self, input: &DatagramInput<'_>, out: &mut Output<'_>) -> Result<()> {
        let b = input.bytes;
        if b.len() > self.limits.max_buffer_bytes {
            return Err(Error::limit("datagram_analyzer"));
        }
        match self.kind {
            Kind::Dnp3 => decode_dnp(b, 0, false, out, &self.limits),
            Kind::Dns => emit_dns(b, None, out),
            Kind::Quic => {
                out.message("quic", b, None, protocols::quic(b.data())?, None, true)?;
                Ok(())
            }
            Kind::Dhcp => {
                out.message("dhcp", b, None, protocols::dhcp(b.data())?, None, true)?;
                Ok(())
            }
            Kind::Dhcpv6 => {
                out.message("dhcpv6", b, None, protocols::dhcpv6(b.data())?, None, true)?;
                Ok(())
            }
            _ => Err(malformed("datagram_analyzer", "unsupported transport")),
        }
    }
    fn retained_bytes(&self) -> usize {
        0
    }
}
fn emit_dns(raw: &EvidenceBytes, range: Option<(i64, i64)>, out: &mut Output<'_>) -> Result<()> {
    let d = protocols::dns(raw.data())?;
    let hint = if d.truncated || d.questions.is_empty() {
        None
    } else {
        Some(CorrelationHint {
            key: protocols::dns_key(&d),
            role: if d.response {
                Role::Response
            } else {
                Role::Request
            },
            compatibility: String::new(),
        })
    };
    out.message("dns", raw, range, d.metadata, hint, !d.truncated)?;
    Ok(())
}
struct Framer {
    kind: Kind,
    buffer: EvidenceBytes,
    offset: i64,
    boundary: bool,
    /// The offset that continues the current run of input, if any.
    next: Option<i64>,
    limits: AnalyzerLimits,
    work: usize,
    http_done: bool,
    handshake: EvidenceBytes,
}
impl Framer {
    fn charge(&mut self, n: usize) -> Result<()> {
        self.work = self
            .work
            .checked_add(n)
            .ok_or_else(|| Error::limit("analyzer_work"))?;
        if self.work > self.limits.max_work_bytes {
            return Err(Error::limit("analyzer_work"));
        }
        Ok(())
    }
    fn parse(&mut self, out: &mut Output<'_>) -> Result<()> {
        if matches!(self.kind, Kind::Dnp3) {
            return Ok(());
        }
        if matches!(self.kind, Kind::Http) {
            if self.http_done {
                self.buffer = EvidenceBytes::default();
                return Ok(());
            }
            if !self.buffer.data().windows(4).any(|w| w == b"\r\n\r\n") {
                return Ok(());
            }
            let (metadata, n) = protocols::http_header(self.buffer.data())?;
            let raw = self.buffer.slice(0..n)?;
            let ambiguous = match &metadata {
                Json::Object(fields) => fields
                    .iter()
                    .any(|(key, value)| *key == "framing_ambiguous" && *value == Json::Bool(true)),
                _ => false,
            };
            if ambiguous {
                out.issue("http1", "ambiguous_http_message_framing", &raw)?;
            }
            out.message(
                "http1",
                &raw,
                Some((self.offset, self.offset + n as i64)),
                metadata,
                None,
                !ambiguous,
            )?;
            // Deliberately do not mistake opaque/chunked body bytes for requests.
            self.http_done = true;
            self.buffer = EvidenceBytes::default();
            return Ok(());
        }
        let mut p = 0usize;
        while p < self.buffer.len() {
            let b = &self.buffer.data()[p..];
            let (header, n): (usize, usize) = match self.kind {
                Kind::Dns => {
                    if b.len() < 2 {
                        break;
                    }
                    let n = usize::from(protocols::be16(b, 0));
                    if n < 12 {
                        return Err(malformed("dns_tcp", "short message length"));
                    }
                    (2, n)
                }
                Kind::Modbus => match mbap::frame(b) {
                    Framing::NeedMore { .. } if b.len() < mbap::HEADER_LEN => break,
                    Framing::Invalid(_) => return Err(malformed("modbus", "invalid MBAP framing")),
                    Framing::NeedMore { minimum_total: n } | Framing::Unit { length: n } => (0, n),
                },
                Kind::Iec104 => match ApduFramer.frame(b) {
                    Framing::NeedMore { .. } => break,
                    Framing::Invalid(_) => {
                        let tail = self.buffer.slice(p..self.buffer.len())?;
                        out.issue("iec104", "invalid_iec104_apci", &tail)?;
                        p = self.buffer.len();
                        break;
                    }
                    Framing::Unit { length: n } => (0, n),
                },
                Kind::Tls => {
                    if b.len() < 5 {
                        break;
                    }
                    let n = usize::from(protocols::be16(b, 3));
                    if !(20..=24).contains(&b[0]) || b[1] != 3 || b[2] > 4 || n > 18432 {
                        return Err(malformed("tls", "invalid record header"));
                    }
                    (0, 5 + n)
                }
                Kind::Smb => {
                    if b.len() < 4 {
                        break;
                    }
                    if b[0] != 0 {
                        return Err(malformed("smb", "non-session-message NBSS type"));
                    }
                    let n =
                        (usize::from(b[1]) << 16) | (usize::from(b[2]) << 8) | usize::from(b[3]);
                    (4, n)
                }
                _ => return Err(malformed("framer", "invalid kind")),
            };
            let total = header
                .checked_add(n)
                .ok_or_else(|| Error::limit("frame_length"))?;
            if total > self.limits.max_buffer_bytes {
                // The frame cannot be held within the plugin budget, so this
                // stream's framing ends here; the claim itself is the finding.
                let tail = self.buffer.slice(p..self.buffer.len())?;
                out.issue(
                    self.kind.name(),
                    "application_frame_exceeds_plugin_bytes",
                    &tail,
                )?;
                p = self.buffer.len();
                break;
            }
            if b.len() < total {
                break;
            }
            let raw = self.buffer.slice(p + header..p + total)?;
            let at = self
                .offset
                .checked_add((p + header) as i64)
                .ok_or_else(|| Error::limit("stream_offset"))?;
            let range = Some((at, at + raw.len() as i64));
            match self.kind {
                Kind::Dns => emit_dns(&raw, range, out)?,
                Kind::Modbus => {
                    if raw.len() > out.native().max_application_bytes {
                        out.issue("modbus", "modbus_application_bytes", &raw)?;
                    } else if out.deferring() {
                        out.defer(Deferred {
                            raw,
                            offset: at,
                            boundary: self.boundary,
                        })?;
                    } else {
                        emit_modbus(&raw, at, self.boundary, out, &self.limits)?;
                    }
                }
                Kind::Iec104 => {
                    if raw.len() > out.native().max_application_bytes {
                        out.issue("iec104", "iec104_application_bytes", &raw)?;
                    } else {
                        emit_iec104(&raw, at, self.boundary, out, &self.limits)?;
                    }
                }
                Kind::Smb => {
                    out.message(
                        "smb2",
                        &raw,
                        range,
                        protocols::smb2(raw.data())?,
                        None,
                        true,
                    )?;
                }
                Kind::Tls => {
                    let bytes = raw.data();
                    out.message(
                        "tls",
                        &raw,
                        range,
                        Message::TlsRecord(TlsRecord {
                            record_type: bytes[0],
                            legacy_record_version: protocols::be16(bytes, 1),
                            record_length: protocols::be16(bytes, 3),
                        }),
                        None,
                        true,
                    )?;
                    if bytes[0] == 22 {
                        self.handshake
                            .append(&raw.slice(5..raw.len())?, self.limits.max_buffer_bytes)?;
                        let mut used = 0;
                        while self.handshake.len() - used >= 4 {
                            let h = &self.handshake.data()[used..];
                            let length = (usize::from(h[1]) << 16)
                                | (usize::from(h[2]) << 8)
                                | usize::from(h[3]);
                            if length + 4 > self.limits.max_buffer_bytes {
                                out.issue(
                                    "tls",
                                    "handshake_exceeds_plugin_bytes",
                                    &self.handshake,
                                )?;
                                self.handshake = EvidenceBytes::default();
                                used = 0;
                                break;
                            }
                            if h.len() < length + 4 {
                                break;
                            }
                            if h[0] == 1 {
                                let hello = self.handshake.slice(used..used + length + 4)?;
                                out.message(
                                    "tls",
                                    &hello,
                                    None,
                                    protocols::tls_client_hello(&hello.data()[4..])?,
                                    None,
                                    true,
                                )?;
                            }
                            used += length + 4;
                        }
                        if used > 0 {
                            self.handshake = self.handshake.slice(used..self.handshake.len())?;
                        }
                    } else if !self.handshake.is_empty() {
                        out.issue(
                            "tls",
                            "non_handshake_record_interrupts_incomplete_handshake",
                            &self.handshake,
                        )?;
                        self.handshake = EvidenceBytes::default();
                    }
                }
                _ => {}
            }
            p += total;
        }
        if p > 0 {
            self.buffer = self.buffer.slice(p..self.buffer.len())?;
            self.offset = self
                .offset
                .checked_add(p as i64)
                .ok_or_else(|| Error::limit("stream_offset"))?;
        }
        Ok(())
    }
}
impl StreamAnalyzer for Framer {
    fn push(&mut self, input: &StreamInput<'_>, out: &mut Output<'_>) -> Result<()> {
        let extent =
            i64::try_from(input.bytes.len()).map_err(|_| Error::limit("plugin_stream_offset"))?;
        if input.offset.checked_add(extent).is_none() {
            return Err(Error::limit("plugin_stream_offset"));
        }
        self.charge(input.bytes.len())?;
        if self.http_done {
            return Ok(());
        }
        let new_run = self.next != Some(input.offset);
        if self.buffer.is_empty() {
            self.offset = input.offset;
            if !matches!(self.kind, Kind::Modbus) {
                self.boundary = input.boundary_verified;
            }
        } else if self.offset.checked_add(self.buffer.len() as i64) != Some(input.offset) {
            self.gap("noncontiguous_plugin_input", out)?;
            self.offset = input.offset;
            self.boundary = false;
        }
        self.next = input.offset.checked_add(extent);
        if new_run && matches!(self.kind, Kind::Modbus) {
            // Alignment belongs to the contiguous run. A later gap still
            // prevents pairing throughout the flow via Context::transport_loss.
            self.boundary = input.start_anchored;
            if !self.boundary {
                out.issue("modbus", "modbus_start_boundary_unverified", input.bytes)?;
            }
        }
        self.buffer
            .append(input.bytes, self.limits.max_buffer_bytes)?;
        self.charge(self.buffer.len())?;
        self.parse(out)
    }
    fn gap(&mut self, reason: &str, out: &mut Output<'_>) -> Result<()> {
        self.finish(out)?;
        self.http_done = false;
        self.boundary = false;
        self.next = None;
        out.issue(Builtin(self.kind).name(), reason, &EvidenceBytes::default())
    }
    fn finish(&mut self, out: &mut Output<'_>) -> Result<()> {
        if matches!(self.kind, Kind::Dnp3) && !self.buffer.is_empty() {
            decode_dnp(&self.buffer, self.offset, self.boundary, out, &self.limits)?;
            self.buffer = EvidenceBytes::default();
        } else if matches!(self.kind, Kind::Modbus) && !self.buffer.is_empty() {
            // The snapshot decoder's names; the stream also records that the
            // run ended at a gap or at the end of its analysis window.
            // Seven bytes: the MBAP header with its unit identifier, the
            // snapshot decoder's bound.
            let code = if self.buffer.len() < 7 {
                "truncated_modbus_mbap"
            } else {
                "truncated_modbus_adu"
            };
            out.issue_with(
                "modbus",
                code,
                &self.buffer,
                vec![("cut_at", "gap_or_window_end".into())],
            )?;
            self.buffer = EvidenceBytes::default();
        } else if matches!(self.kind, Kind::Iec104) && !self.buffer.is_empty() {
            out.issue_with(
                "iec104",
                "truncated_iec104_apdu",
                &self.buffer,
                vec![("cut_at", "gap_or_window_end".into())],
            )?;
            self.buffer = EvidenceBytes::default();
        } else if !self.buffer.is_empty() {
            out.issue(
                Builtin(self.kind).name(),
                "incomplete_application_at_gap_or_window_end",
                &self.buffer,
            )?;
            self.buffer = EvidenceBytes::default();
        }
        if !self.handshake.is_empty() {
            out.issue(
                "tls",
                "incomplete_handshake_at_gap_or_window_end",
                &self.handshake,
            )?;
            self.handshake = EvidenceBytes::default();
        }
        Ok(())
    }
    fn retained_bytes(&self) -> usize {
        self.buffer.len() + self.handshake.len()
    }
}
/// The configured native limits, narrowed to the analyzer's byte and message
/// budgets; an analyzer budget never raises a configured limit.
pub(super) fn native_limits(l: &AnalyzerLimits, configured: &Limits) -> Limits {
    Limits {
        max_application_bytes: configured.max_application_bytes.min(l.max_buffer_bytes),
        max_protocol_messages: configured.max_protocol_messages.min(l.max_messages),
        ..configured.clone()
    }
}
pub(super) fn one_stream(raw: &EvidenceBytes, at: i64, boundary: bool) -> StreamResult {
    StreamResult {
        base_sequence: None,
        anchored_by_syn: boundary,
        chunks: vec![StreamChunk {
            offset: at,
            bytes: raw.clone(),
        }],
        gaps: vec![],
        conflicts: vec![],
        duplicate_observed_bytes: 0,
    }
}
fn decode_dnp(
    raw: &EvidenceBytes,
    at: i64,
    boundary: bool,
    out: &mut Output<'_>,
    l: &AnalyzerLimits,
) -> Result<()> {
    dnp_workflow::decode(raw, at, boundary, out, l)
}
fn emit_modbus(
    raw: &EvidenceBytes,
    at: i64,
    boundary: bool,
    out: &mut Output<'_>,
    l: &AnalyzerLimits,
) -> Result<()> {
    let mut native = out.native().clone();
    native.max_application_bytes = native.max_application_bytes.min(l.max_buffer_bytes);
    native.max_protocol_messages = native.max_protocol_messages.min(l.max_messages);
    let parsed = pcap_evidence_protocols::modbus::fields::FramedAdu::new(raw)?;
    let (request_valid, response_valid) = parsed.shapes();
    let supported = parsed.supported();
    let bytes = raw.data();
    let transaction = protocols::be16(bytes, 0);
    let unit = bytes[6];
    let function = bytes[7];
    let source_server = out.ports.contains(&out.context.source.port);
    let destination_server = out.ports.contains(&out.context.destination.port);
    // A role comes from the configured server port only, never from the PDU shape.
    let configured = source_server != destination_server;
    let role = match (configured, source_server) {
        (false, _) => Role::Unknown,
        (true, true) => Role::Response,
        (true, false) => Role::Request,
    };
    let valid = match role {
        Role::Request => request_valid,
        Role::Response => response_valid,
        Role::Unknown => request_valid || response_valid,
    };
    let decoded_role = match role {
        Role::Request => modbus::Role::Request,
        Role::Response => modbus::Role::Response,
        Role::Unknown => modbus::Role::Unknown,
    };
    let status = if valid {
        EvidenceStatus::Candidate
    } else if supported && matches!(function & 0x7f, 20..=24 | 43) {
        EvidenceStatus::Rejected
    } else {
        EvidenceStatus::Incomplete
    };
    let id = out.emit_message(
        "modbus",
        raw,
        Some((at, at + raw.len() as i64)),
        Message::Modbus(Modbus {
            transaction_id: transaction,
            unit,
            function,
            role,
            role_from_configuration: configured,
            request_shape_valid: request_valid,
            response_shape_valid: response_valid,
            semantics_supported: supported,
            boundary_verified: boundary,
            semantic_subset: parsed.fields(
                decoded_role,
                pcap_evidence_protocols::report::Limits::from_capture(&native),
            ),
        }),
        None,
        status,
    )?;
    let message = ModbusMessage::from_adu(raw.clone(), decoded_role, at, boundary)?;
    // The snapshot decoder's issues for the same message.
    if !message.semantics_supported() {
        out.issue("modbus", "unsupported_modbus_function_or_role", raw)?;
    }
    if !message.shape_valid() {
        out.issue("modbus", "invalid_modbus_pdu_shape", raw)?;
    }
    let unit = ModbusUnit {
        context: out.context.clone(),
        message,
    };
    out.retain(vec![id], Box::new(unit));
    Ok(())
}

struct Iec104Unit {
    context: Context,
    message: Iec104Message,
}

fn emit_iec104(
    raw: &EvidenceBytes,
    at: i64,
    boundary: bool,
    out: &mut Output<'_>,
    l: &AnalyzerLimits,
) -> Result<()> {
    let mut native = out.native().clone();
    native.max_application_bytes = native.max_application_bytes.min(l.max_buffer_bytes);
    native.max_protocol_messages = native.max_protocol_messages.min(l.max_messages);
    let message = match iec104::decode_apdu(raw.clone(), at, boundary) {
        Ok(m) => m,
        Err(err) => {
            out.issue("iec104", err.field, raw)?;
            return Ok(());
        }
    };
    let (send_sequence, receive_sequence, u_function, u_function_name) = match message.control() {
        Iec104Control::I { send, receive } => (Some(send), Some(receive), None, None),
        Iec104Control::S { receive } => (None, Some(receive), None, None),
        Iec104Control::U { function } => (
            None,
            None,
            Some(function),
            Some(iec104::u_function_name(function)),
        ),
    };
    let asdu = message.asdu();
    let semantic_subset = message.semantic_subset(
        pcap_evidence_protocols::report::Limits::from_capture(&native),
    );
    let id = out.emit_message(
        "iec104",
        raw,
        Some((at, at + raw.len() as i64)),
        Message::Iec104(Iec104 {
            format: message.format(),
            send_sequence,
            receive_sequence,
            u_function,
            u_function_name,
            type_id: asdu.map(|a| a.type_id),
            type_name: asdu.map(|a| iec104::type_name(a.type_id)),
            cause: asdu.map(|a| a.cause),
            cause_name: asdu.map(|a| iec104::cause_name(a.cause)),
            negative_confirm: asdu.map(|a| a.negative_confirm),
            test: asdu.map(|a| a.test),
            originator: asdu.map(|a| a.originator),
            common_address: asdu.map(|a| a.common_address),
            object_count: asdu.map(|a| a.object_count),
            sequential: asdu.map(|a| a.sequential),
            class: message.class().as_str(),
            boundary_verified: boundary,
            semantic_subset,
        }),
        None,
        EvidenceStatus::Observed,
    )?;
    let unit = Iec104Unit {
        context: out.context.clone(),
        message,
    };
    out.retain(vec![id], Box::new(unit));
    Ok(())
}

fn iec104_close_window(
    retained: &[&Retained],
    sink: &mut dyn EventSink,
    config: &StreamConfig,
    spent: &mut Spent,
) -> Result<()> {
    type FlowKey = (u64, u64, Option<usize>);
    let flow_key = |c: &Context| (c.session, c.window, c.generation);
    let mut flows: BTreeMap<FlowKey, usize> = BTreeMap::new();
    let mut units = Vec::new();
    let mut issues = Vec::new();
    for item in retained {
        let event = *item
            .events()
            .first()
            .ok_or_else(|| retained_state("retained IEC 104 state without its event"))?;
        if let Some(unit) = item.state::<Iec104Unit>() {
            flows.insert(flow_key(&unit.context), 0);
            units.push((unit, event));
        } else if let Some(issue) = item.state::<IssueEvidence>() {
            flows.insert(flow_key(&issue.context), 0);
            issues.push((issue, event));
        } else {
            return Err(retained_state("IEC 104 state of another type"));
        }
    }
    let mut sessions = Vec::with_capacity(flows.len());
    for (index, (key, flow)) in flows.iter_mut().enumerate() {
        *flow = index;
        sessions.push(key.0);
    }
    let inputs: Vec<Input<'_, Iec104Pairing, u64>> = units
        .iter()
        .map(|(unit, event)| Input {
            context: transaction::Context {
                flow: flows[&flow_key(&unit.context)],
                direction: usize::from(unit.context.direction),
                ambiguous: unit.context.ambiguous,
                transport_loss: unit.context.transport_loss,
                boundary_verified: unit.context.boundary_verified,
            },
            message: &unit.message,
            reference: *event,
        })
        .collect();
    let competitors: Vec<_> = issues
        .iter()
        .filter_map(|(issue, event)| {
            Some(Competitor {
                flow: flows[&flow_key(&issue.context)],
                capture: issue.capture?,
                prefix: issue.key.clone(),
                witness: Some(*event),
            })
        })
        .collect();
    let mut budget = Budget::competitors_as_work(&config.base.limits).with_spent(*spent);
    let transactions = transaction::correlate(
        &Iec104Pairing,
        &inputs,
        &competitors,
        |event| *event,
        &mut budget,
    )?;
    *spent = budget.spent();
    for t in &transactions {
        let event = transaction_event(
            sessions[t.flow],
            "iec104",
            t.key.to_string(),
            t,
            TransactionDetail::None,
        );
        sink.emit(&event)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_http(bytes: &[u8]) -> Option<bool> {
        match http_probe(bytes) {
            ProbeResult::Match { .. } => Some(true),
            ProbeResult::NoMatch => Some(false),
            _ => None,
        }
    }

    #[test]
    fn the_http_probe_needs_an_http_version_on_the_request_line() {
        assert_eq!(is_http(b"GET /x HTTP/1.1\r\nHost: a\r\n"), Some(true));
        assert_eq!(is_http(b"HTTP/1.0 200 OK\r\n"), Some(true));
        assert_eq!(
            is_http(b"OPTIONS sip:example.test SIP/2.0\r\nVia: x\r\n"),
            Some(false)
        );
        assert_eq!(is_http(b"GET /x HTTP/1.1\nHost"), Some(false));
        assert_eq!(is_http(b"GET /x\x00 HTTP/1.1\r\n"), Some(false));
        // Until the line ends, the probe cannot tell.
        assert_eq!(is_http(b"GET /x HTTP/1."), None);
        assert_eq!(is_http(b"GET /x HTTP/1.1\r"), None);
        assert_eq!(is_http(b"GET /"), None);
    }
}
