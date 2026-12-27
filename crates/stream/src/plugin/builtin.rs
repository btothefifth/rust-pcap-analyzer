//! Adapters for the built-in stream and datagram analyzers.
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
    provenance::EvidenceBytes,
    tcp::{StreamChunk, StreamResult},
    Limits,
};
use pcap_evidence_protocols::{
    dns, http,
    iec104::{
        self, pairing::Iec104Pairing, ApduFramer, Control as Iec104Control, Doubt, Iec104Message,
    },
    modbus::{
        self,
        framing::{self, Piece},
        pairing::ModbusPairing,
        ModbusMessage,
    },
    smb2, tls,
    transaction::{self, Budget, Competitor, Input, Verdict},
    Framer as WireFramer, Framing, ProbeInput, ProbeResult, ProtocolId,
};
use std::collections::{BTreeMap, BTreeSet};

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
    Ntp,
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
            Kind::Ntp => "ntp",
        }
    }
}
impl ProtocolDetector for Builtin {
    fn protocol(&self) -> &'static str {
        self.name()
    }
    fn detect(&self, i: &ProbeInput<'_>) -> ProbeResult {
        match self.0 {
            Kind::Dnp3 => ProtocolId::Dnp3.detect(i),
            Kind::Modbus => ProtocolId::Modbus.detect(i),
            Kind::Iec104 => ProtocolId::Iec104.detect(i),
            Kind::Dns => dns::probe(i),
            Kind::Ntp => pcap_evidence_protocols::ntp::probe(i),
            Kind::Http => http::probe(i),
            Kind::Tls => tls::probe(i),
            Kind::Quic => pcap_evidence_protocols::quic::probe(i),
            Kind::Dhcp => pcap_evidence_protocols::dhcp::probe_v4(i),
            Kind::Dhcpv6 => pcap_evidence_protocols::dhcp::probe_v6(i),
            Kind::Smb => smb2::probe(i),
        }
    }
}
impl AnalyzerPlugin for Builtin {
    fn resumes(&self) -> bool {
        matches!(self.0, Kind::Dnp3 | Kind::Modbus | Kind::Iec104)
    }
    fn names_itself(&self) -> bool {
        matches!(self.0, Kind::Http | Kind::Tls | Kind::Smb)
    }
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
                http_response: None,
                hellos: CleartextHellos::default(),
                doubt: Doubt::default(),
            })),
            _ => None,
        }
    }
    fn datagram(&self, limits: AnalyzerLimits) -> Option<Box<dyn DatagramAnalyzer>> {
        match self.0 {
            Kind::Dnp3 | Kind::Dns | Kind::Quic | Kind::Dhcp | Kind::Dhcpv6 | Kind::Ntp => {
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
                    | "iec104_apdu_holds_others"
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
        // Judged as transport loss of the flow ([`ModbusSkipped`]).
        framing::SKIPPED => return None,
        // Informational: the unit is still a message of the window.
        "modbus_start_boundary_unverified"
        | "unsupported_modbus_function_or_role"
        | "invalid_modbus_pdu_shape" => return None,
        _ => return Some(String::new()),
    }
    Some(modbus::observation_prefix(bytes.data(), modbus_role(out)))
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
    // Flows with unread bytes, which may hold the missing side of any transaction
    // in either direction, like lost bytes.
    let mut unread = BTreeSet::new();
    for item in retained {
        if let Some(run) = item.state::<ModbusUnread>() {
            unread.insert(flow_key(&run.context));
            continue;
        }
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
        .map(|(unit, event)| {
            let (context, message) = (&unit.context, &unit.message);
            let unread = unread.contains(&flow_key(context));
            let direction = usize::from(context.direction);
            let acknowledged = message.acknowledged(&context.acknowledgements);
            let missing = context.missing.as_ref().filter(|_| !unread);
            Input {
                context: transaction::Context {
                    flow: flows[&flow_key(context)],
                    direction,
                    // Transport loss qualifies a pair instead of preventing it. A
                    // clock that ran backwards only leaves the message order open.
                    ambiguous: context.competing_analyzers || context.untimed,
                    order_uncertain: context.ambiguous_beyond_loss,
                    acknowledged,
                    silent: context.generation.is_some() && acknowledged.is_none(),
                    missing: missing
                        .and_then(|missing| message.missing(missing, direction, acknowledged)),
                    transport_loss: context.transport_loss || unread,
                    boundary_verified: context.boundary_verified,
                    next_unseen: transaction::next_unseen(
                        message.place(),
                        &context.acknowledgements,
                        context.goes_on[0],
                    ),
                    goes_on: context.goes_on,
                },
                message,
                reference: *event,
            }
        })
        .collect();
    // An issue without capture-bound bytes marks a gap, which transport loss
    // already accounts for.
    let competitors: Vec<_> = issues
        .iter()
        .filter_map(|(issue, event)| {
            Some(Competitor {
                flow: flows[&flow_key(&issue.context)],
                capture: issue.capture?,
                prefix: issue.key.clone(),
                at: None,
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
        verdict if verdict.is_pair() => a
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
            Kind::Ntp => {
                let packet = pcap_evidence_protocols::ntp::decode(b.data())?;
                let hint = packet.exchange_key().map(|key| CorrelationHint {
                    key: format!("{key:016x}"),
                    role: if packet.mode() == 3 {
                        Role::Request
                    } else {
                        Role::Response
                    },
                    compatibility: String::new(),
                });
                out.message("ntp", b, None, packet.json(), hint, true)?;
                Ok(())
            }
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
    // Once the frame boundary is known a malformed body is local to that
    // message. Its issue must neither absorb nor discard coalesced siblings.
    let decoded = match dns::decode(raw.data()) {
        Ok(message) => message,
        Err(error) if error.code == crate::ErrorCode::ProtocolFraming => {
            return out.error_issue("dns", &error, raw);
        }
        Err(error) => return Err(error),
    };
    let complete = !decoded.truncated() && !decoded.invalid_question_count();
    let hint = if decoded.truncated() || decoded.questions().is_empty() || decoded.opcode() != 0 {
        None
    } else {
        let key = protocols::dns_question_key(
            decoded.id(),
            decoded
                .questions()
                .iter()
                .map(|q| (q.name.text(), q.kind, q.class)),
        );
        if key.len() > super::MAX_HINT_BYTES {
            let error = malformed("correlation_hint", "DNS key exceeds plugin limit");
            return out.error_issue("dns", &error, raw);
        }
        complete.then_some(CorrelationHint {
            key,
            role: if decoded.response() {
                Role::Response
            } else {
                Role::Request
            },
            compatibility: String::new(),
        })
    };
    out.message("dns", raw, range, decoded.json(), hint, complete)?;
    Ok(())
}

/// One direction within one contiguous run. Retain handshake fragments with
/// their source spans, leaving the intervening TLS record headers out.
#[derive(Default)]
struct CleartextHellos {
    pending: EvidenceBytes,
    opaque: bool,
}

impl CleartextHellos {
    fn stop(&mut self) {
        self.pending = EvidenceBytes::default();
        self.opaque = true;
    }

    fn record(
        &mut self,
        record: tls::RecordHeader,
        raw: &EvidenceBytes,
        limit: usize,
        out: &mut Output<'_>,
    ) -> Result<()> {
        if self.opaque {
            return Ok(());
        }
        if record.kind != tls::RecordType::Handshake {
            if !self.pending.is_empty() {
                out.issue(
                    "tls",
                    "non_handshake_record_interrupts_incomplete_handshake",
                    &self.pending,
                )?;
                self.stop();
            }
            // A TLS 1.2 protected record can still use type Handshake.
            // With no association state, even a compatibility CCS is a cut.
            if matches!(
                record.kind,
                tls::RecordType::ChangeCipherSpec | tls::RecordType::ApplicationData
            ) {
                self.stop();
            }
            return Ok(());
        }
        if let Err(error) = record.check_plaintext_handshake() {
            out.error_issue("tls", &error, raw)?;
            if !self.pending.is_empty() {
                out.issue(
                    "tls",
                    "invalid_record_interrupts_incomplete_handshake",
                    &self.pending,
                )?;
            }
            self.stop();
            return Ok(());
        }

        self.pending
            .append(&raw.slice(tls::RECORD_HEADER..raw.len())?, limit)?;
        let mut used = 0;
        while let Some(size) = tls::handshake_size(&self.pending.data()[used..]) {
            if size > limit {
                let tail = self.pending.slice(used..self.pending.len())?;
                out.issue("tls", "handshake_exceeds_plugin_bytes", &tail)?;
                self.stop();
                return Ok(());
            }
            if size > self.pending.len() - used {
                break;
            }
            let end = used + size;
            match tls::handshake_hello(&self.pending.data()[used..end]) {
                Ok(None) => {}
                Ok(Some(hello)) => {
                    let bytes = self.pending.slice(used..end)?;
                    let ends_cleartext = hello.ends_cleartext();
                    let aligned = !ends_cleartext || end == self.pending.len();
                    out.message("tls", &bytes, None, hello.handshake_json(), None, aligned)?;
                    if ends_cleartext {
                        if !aligned {
                            let tail = self.pending.slice(end..self.pending.len())?;
                            out.issue("tls", "tls13_server_hello_not_record_aligned", &tail)?;
                        }
                        self.stop();
                        return Ok(());
                    }
                }
                Err(error) if error.code == crate::ErrorCode::ProtocolFraming => {
                    out.error_issue("tls", &error, &self.pending.slice(used..end)?)?;
                }
                Err(error) => return Err(error),
            }
            used = end;
        }
        if used != 0 {
            self.pending = self.pending.slice(used..self.pending.len())?;
        }
        Ok(())
    }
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
    http_response: Option<bool>,
    hellos: CleartextHellos,
    /// IEC 104 messages of the run that did not decode.
    doubt: Doubt,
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
    fn parse_http(&mut self, out: &mut Output<'_>, at_end: bool) -> Result<()> {
        let mut p = 0;
        while p < self.buffer.len() && !self.http_done {
            // Directions are analyzed independently, so no request method can
            // be assigned to a response from the other stream.
            let tail = &self.buffer.data()[p..];
            let message = match http::frame(tail, http::ResponseTo::Unknown) {
                Ok(Some(message)) => message,
                Ok(None) => break,
                Err(error) if error.code == crate::ErrorCode::ProtocolFraming => {
                    out.error_issue("http1", &error, &self.buffer.slice(p..self.buffer.len())?)?;
                    self.http_done = true;
                    break;
                }
                Err(error) => return Err(error),
            };
            let response = message.header().response();
            if self
                .http_response
                .is_some_and(|previous| response != previous)
            {
                out.issue(
                    "http1",
                    "http_direction_changed",
                    &self.buffer.slice(p..self.buffer.len())?,
                )?;
                self.http_done = true;
                break;
            }
            self.http_response = Some(response);
            if message.body() == http::Body::Incomplete && !at_end {
                break;
            }
            let end = p + message.wire_size();
            let raw = self.buffer.slice(p..end)?;
            if let Some(issue) = message.issue() {
                if message.body() == http::Body::Incomplete {
                    out.issue("http1", issue, &self.buffer.slice(p..self.buffer.len())?)?;
                } else {
                    out.issue("http1", issue, &raw)?;
                }
            }
            // push has already checked the input extent and contiguity.
            out.message(
                "http1",
                &raw,
                Some((self.offset + p as i64, self.offset + end as i64)),
                message.json(),
                None,
                message.issue().is_none(),
            )?;
            p = end;
            self.http_done = message.terminal();
        }
        if self.http_done {
            self.buffer = EvidenceBytes::default();
        } else if p != 0 {
            self.buffer = self.buffer.slice(p..self.buffer.len())?;
            self.offset += p as i64;
        }
        Ok(())
    }
    fn parse(&mut self, out: &mut Output<'_>) -> Result<()> {
        // These need the whole run, which `finish` has.
        if matches!(self.kind, Kind::Dnp3 | Kind::Modbus) {
            return Ok(());
        }
        if matches!(self.kind, Kind::Http) {
            return self.parse_http(out, false);
        }
        let mut p = 0usize;
        while p < self.buffer.len() {
            let b = &self.buffer.data()[p..];
            let mut tls_header = None;
            let (header, n): (usize, usize) = match self.kind {
                Kind::Dns | Kind::Smb => {
                    let (frame, prefix) = if matches!(self.kind, Kind::Dns) {
                        (dns::TcpFramer.frame(b), dns::TCP_PREFIX)
                    } else {
                        (smb2::TcpFramer.frame(b), smb2::TCP_PREFIX)
                    };
                    match frame {
                        Framing::NeedMore { .. } if b.len() < prefix => break,
                        Framing::Invalid(error) => {
                            let tail = self.buffer.slice(p..self.buffer.len())?;
                            out.error_issue(self.kind.name(), &error, &tail)?;
                            p = self.buffer.len();
                            break;
                        }
                        Framing::NeedMore {
                            minimum_total: length,
                        }
                        | Framing::Unit { length } => (prefix, length - prefix),
                    }
                }
                Kind::Iec104 => match ApduFramer.frame(b) {
                    Framing::NeedMore { .. } => break,
                    Framing::Invalid(_) => {
                        let tail = self.buffer.slice(p..self.buffer.len())?;
                        let since = self.doubt.since(self.offset.saturating_add(p as i64));
                        out.issue_at("iec104", "invalid_iec104_apci", &tail, since, Vec::new())?;
                        p = self.buffer.len();
                        break;
                    }
                    Framing::Unit { length: n } => (0, n),
                },
                Kind::Tls => {
                    if b.len() < tls::RECORD_HEADER {
                        break;
                    }
                    match tls::RecordHeader::read(b) {
                        Ok(record) => {
                            tls_header = Some(record);
                            (0, record.wire_size())
                        }
                        Err(error) => {
                            let tail = self.buffer.slice(p..self.buffer.len())?;
                            out.error_issue("tls", &error, &tail)?;
                            p = self.buffer.len();
                            break;
                        }
                    }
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
            match (self.kind, tls_header) {
                (Kind::Dns, _) => emit_dns(&raw, range, out)?,
                (Kind::Iec104, _) => {
                    let complete = if raw.len() > out.native().max_application_bytes {
                        out.issue_at("iec104", "iec104_application_bytes", &raw, at, Vec::new())?;
                        false
                    } else {
                        emit_iec104(&raw, at, self.boundary, self.doubt, out, &self.limits)?
                    };
                    self.doubt.note(at, complete);
                }
                (Kind::Smb, _) => match protocols::smb2(raw.data()) {
                    Ok(message) => {
                        out.message("smb2", &raw, range, message, None, true)?;
                    }
                    Err(error) if error.code == crate::ErrorCode::ProtocolFraming => {
                        out.error_issue("smb2", &error, &raw)?;
                    }
                    Err(error) => return Err(error),
                },
                (Kind::Tls, Some(record)) => {
                    out.message(
                        "tls",
                        &raw,
                        range,
                        Message::TlsRecord(TlsRecord {
                            record_type: record.kind as u8,
                            legacy_record_version: record.legacy_version,
                            record_length: record.length,
                        }),
                        None,
                        true,
                    )?;
                    self.hellos
                        .record(record, &raw, self.limits.max_buffer_bytes, out)?;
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
        if new_run && self.buffer.is_empty() && !self.hellos.pending.is_empty() {
            self.gap("noncontiguous_plugin_input", out)?;
        }
        if self.buffer.is_empty() {
            self.offset = input.offset;
            self.boundary = match self.kind {
                Kind::Modbus => self.boundary,
                // A later gap leaves the messages before it as they are.
                Kind::Iec104 => input.start_anchored,
                _ => input.boundary_verified,
            };
        } else if self.offset.checked_add(self.buffer.len() as i64) != Some(input.offset) {
            self.gap("noncontiguous_plugin_input", out)?;
            self.offset = input.offset;
            self.boundary = false;
        }
        self.next = input.offset.checked_add(extent);
        if new_run && matches!(self.kind, Kind::Modbus) {
            // Alignment belongs to the contiguous run. A later gap still
            // qualifies the pairs after it, via Context::missing.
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
        self.http_response = None;
        self.hellos = CleartextHellos::default();
        self.doubt = Doubt::default();
        self.boundary = false;
        self.next = None;
        out.issue(Builtin(self.kind).name(), reason, &EvidenceBytes::default())
    }
    fn finish(&mut self, out: &mut Output<'_>) -> Result<()> {
        if matches!(self.kind, Kind::Http) && !self.buffer.is_empty() {
            self.parse_http(out, true)?;
        }
        if matches!(self.kind, Kind::Dnp3) && !self.buffer.is_empty() {
            decode_dnp(&self.buffer, self.offset, self.boundary, out, &self.limits)?;
            self.buffer = EvidenceBytes::default();
        } else if matches!(self.kind, Kind::Modbus) && !self.buffer.is_empty() {
            let run = std::mem::take(&mut self.buffer);
            frame_modbus(&run, self.offset, self.boundary, out, &self.limits)?;
        } else if matches!(self.kind, Kind::Iec104) && !self.buffer.is_empty() {
            out.issue_at(
                "iec104",
                "truncated_iec104_apdu",
                &self.buffer,
                self.doubt.since(self.offset),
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
        if !self.hellos.pending.is_empty() {
            out.issue(
                "tls",
                "incomplete_handshake_at_gap_or_window_end",
                &self.hellos.pending,
            )?;
            self.hellos.pending = EvidenceBytes::default();
        }
        Ok(())
    }
    fn retained_bytes(&self) -> usize {
        self.buffer.len() + self.hellos.pending.len()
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
        anchored: boundary,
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
/// The role of a direction. It comes from the configured server port only, never
/// from the PDU shape.
fn modbus_role(out: &Output<'_>) -> modbus::Role {
    match (
        out.ports.contains(&out.context.source.port),
        out.ports.contains(&out.context.destination.port),
    ) {
        (true, false) => modbus::Role::Response,
        (false, true) => modbus::Role::Request,
        _ => modbus::Role::Unknown,
    }
}
/// A run of a flow with bytes that may be part of a message it does not show.
struct ModbusUnread {
    context: Context,
}
/// Frames one contiguous run as the snapshot decoder does, and raises its issues.
fn frame_modbus(
    run: &EvidenceBytes,
    offset: i64,
    boundary: bool,
    out: &mut Output<'_>,
    l: &AnalyzerLimits,
) -> Result<()> {
    let extent = i64::try_from(run.len()).map_err(|_| Error::limit("stream_offset"))?;
    offset
        .checked_add(extent)
        .ok_or_else(|| Error::limit("stream_offset"))?;
    let mut cursor = 0;
    let mut pieces = framing::Run::new(run.data(), modbus_role(out), boundary);
    for piece in pieces.by_ref() {
        let (Piece::Adu(range) | Piece::Skipped(range) | Piece::Cut(range) | Piece::Lost(range)) =
            &piece;
        let at = offset + range.start as i64;
        let raw = run.slice_sequential(range.clone(), &mut cursor)?;
        match piece {
            Piece::Adu(_) if raw.len() > out.native().max_application_bytes => {
                out.issue("modbus", "modbus_application_bytes", &raw)?;
            }
            Piece::Adu(_) if out.deferring() => out.defer(Deferred {
                raw,
                offset: at,
                boundary,
            })?,
            Piece::Adu(_) => emit_modbus(&raw, at, boundary, out, l)?,
            Piece::Skipped(_) => {
                out.issue_event("modbus", framing::SKIPPED, &raw, Vec::new())?;
            }
            Piece::Lost(_) => out.issue("modbus", framing::LOST, &raw)?,
            // The stream also records that the run ended at a gap or at the end
            // of its analysis window.
            Piece::Cut(_) => out.issue_with(
                "modbus",
                framing::cut_code(raw.len()),
                &raw,
                vec![("cut_at", "gap_or_window_end".into())],
            )?,
        }
    }
    if pieces.unread() {
        let context = out.context.clone();
        out.retain(Vec::new(), Box::new(ModbusUnread { context }));
    }
    Ok(())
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
    let decoded_role = modbus_role(out);
    let (role, valid) = match decoded_role {
        modbus::Role::Request => (Role::Request, request_valid),
        modbus::Role::Response => (Role::Response, response_valid),
        modbus::Role::Unknown => (Role::Unknown, request_valid || response_valid),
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
            role_from_configuration: role != Role::Unknown,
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

/// Whether the message decoded completely.
fn emit_iec104(
    raw: &EvidenceBytes,
    at: i64,
    boundary: bool,
    doubt: Doubt,
    out: &mut Output<'_>,
    l: &AnalyzerLimits,
) -> Result<bool> {
    let mut native = out.native().clone();
    native.max_application_bytes = native.max_application_bytes.min(l.max_buffer_bytes);
    native.max_protocol_messages = native.max_protocol_messages.min(l.max_messages);
    let message = match iec104::decode_apdu(raw.clone(), at, boundary) {
        Ok(m) => m,
        Err(err) => {
            out.issue_at("iec104", err.field, raw, doubt.since(at), Vec::new())?;
            return Ok(false);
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
    let complete = message.complete();
    let unit = Iec104Unit {
        context: out.context.clone(),
        message,
    };
    out.retain(vec![id], Box::new(unit));
    Ok(complete)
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
        .map(|(unit, event)| {
            let (context, message) = (&unit.context, &unit.message);
            let direction = usize::from(context.direction);
            let packets = message.raw().spans().iter().map(|span| span.packet);
            let acknowledged = transaction::acknowledged(packets, &context.acknowledgements);
            let missing = context.missing.as_ref().zip(message.place());
            Input {
                context: transaction::Context {
                    flow: flows[&flow_key(context)],
                    direction,
                    ambiguous: context.ambiguous_beyond_loss,
                    order_uncertain: context.ambiguous_beyond_loss,
                    acknowledged,
                    silent: context.generation.is_some() && acknowledged.is_none(),
                    missing: missing.and_then(|(missing, place)| {
                        transaction::missing(missing, direction, place.end, acknowledged)
                    }),
                    transport_loss: context.transport_loss,
                    boundary_verified: context.boundary_verified,
                    next_unseen: transaction::next_unseen(
                        message.place(),
                        &context.acknowledgements,
                        context.goes_on[0],
                    ),
                    goes_on: context.goes_on,
                },
                message,
                reference: *event,
            }
        })
        .collect();
    let competitors: Vec<_> = issues
        .iter()
        .filter_map(|(issue, event)| {
            Some(Competitor {
                flow: flows[&flow_key(&issue.context)],
                capture: issue.capture?,
                prefix: issue.key.clone(),
                at: issue.at.map(|at| (issue.context.direction.into(), at)),
                witness: Some(*event),
            })
        })
        .collect();
    let mut budget = Budget::competitors_as_work(&config.base.limits).with_spent(*spent);
    let transactions = transaction::correlate(
        &Iec104Pairing::over(&inputs),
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
    use pcap_evidence_protocols::ProbeTransport;

    fn is_http(bytes: &[u8]) -> Option<bool> {
        match http::probe(&ProbeInput {
            transport: ProbeTransport::Tcp,
            source_port: 8000,
            destination_port: 8001,
            prefix: bytes,
        }) {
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
