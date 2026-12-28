//! Modbus/TCP MBAP framing with bounded common-function validation.
//! Roles are explicit configuration, not guesses based on TCP initiator.
pub mod fields;
pub mod framing;
#[cfg(feature = "test-instrumentation")]
pub mod instrumentation {
    //! Grammar runs on this thread, for tests that must show a PDU is parsed
    //! once per role however many times it is projected or correlated.
    std::thread_local! {
        pub(super) static PARSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }
    /// PDU grammar runs on this thread since the last call; resets the count.
    pub fn take_pdu_parses() -> usize {
        PARSES.with(|n| n.replace(0))
    }
}
pub mod mbap;
pub mod pairing;
pub(crate) mod pdu;
pub mod probe;
pub mod registers;
pub mod transaction;
use crate::continuity::{self, Start};
use crate::dnp3::ProtocolIssue;
use crate::provenance::EvidenceBytes;
use crate::tcp::StreamResult;
use crate::{Error, ErrorCode, Limits, ProtocolId, Result};
use framing::Piece;
pub use transaction::{correlation_token, mismatch_fields, pair_projection};
pub(crate) use transaction::{form, forms_fit, partner_sizes, reads};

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
/// One decoded MBAP frame. Its fields are read-only: they, the raw bytes and
/// the cached PDU interpretations are fixed together by [`ModbusMessage::from_adu`],
/// so no caller can pair a message's fields with bytes they were not read from.
#[derive(Clone, Debug)]
pub struct ModbusMessage {
    stream_offset: i64,
    transaction: u16,
    unit: u8,
    function: u8,
    role: Role,
    shape_valid: bool,
    semantics_supported: bool,
    boundary_verified: bool,
    /// An earlier request that is not here can have the same identifiers.
    contested: bool,
    raw: EvidenceBytes,
    parsed: std::sync::Arc<Interpretation>,
}
#[derive(Debug)]
struct Interpretation {
    role: Role,
    bytes: Box<[u8]>,
    pdu: Result<pdu::Pdu>,
    other_role: Option<Result<pdu::Pdu>>,
}
impl ModbusMessage {
    /// The offset of the frame's first byte in its direction's stream.
    pub fn stream_offset(&self) -> i64 {
        self.stream_offset
    }
    /// The MBAP transaction identifier.
    pub fn transaction(&self) -> u16 {
        self.transaction
    }
    /// The MBAP unit identifier.
    pub fn unit(&self) -> u8 {
        self.unit
    }
    /// The PDU function code (with the exception bit, as on the wire).
    pub fn function(&self) -> u8 {
        self.function
    }
    /// The role the caller supplied.
    pub fn role(&self) -> Role {
        self.role
    }
    /// Whether the PDU parses completely under the role (or, for an unknown
    /// role, under either role).
    pub fn shape_valid(&self) -> bool {
        self.shape_valid
    }
    /// Whether the function has a supported grammar and the role is known.
    pub fn semantics_supported(&self) -> bool {
        self.semantics_supported
    }
    /// Whether the frame's start was observed at a verified stream boundary.
    pub fn boundary_verified(&self) -> bool {
        self.boundary_verified
    }
    /// The frame's bytes with their source spans.
    pub fn raw(&self) -> &EvidenceBytes {
        &self.raw
    }
    /// How many times this message's PDU grammar ran when it was decoded: once
    /// for a configured role, twice when the role is unknown. Later projection
    /// and correlation reuse these interpretations.
    pub fn pdu_parses(&self) -> usize {
        1 + usize::from(self.parsed.other_role.is_some())
    }
    /// Decode one complete MBAP frame. The caller supplies the direction and
    /// the observed alignment. A malformed PDU retains its raw frame.
    ///
    /// ```
    /// use pcap_evidence_core::provenance::{EvidenceBytes, PacketId};
    /// use pcap_evidence_protocols::modbus::{ModbusMessage, ModbusResult, Role};
    ///
    /// let source = PacketId { capture: [7; 32], frame: 1, record_offset: 24 };
    /// let raw = EvidenceBytes::from_packet(&[0, 1, 0, 0, 0, 6, 1, 3, 0, 8, 0, 1], source, 54);
    /// let message = ModbusMessage::from_adu(raw, Role::Request, 0, true)?;
    /// assert_eq!((message.transaction(), message.function()), (1, 3));
    /// let mut result = ModbusResult::default();
    /// result.messages.push(message);
    /// # Ok::<(), pcap_evidence_core::Error>(())
    /// ```
    pub fn from_adu(
        raw: EvidenceBytes,
        role: Role,
        stream_offset: i64,
        boundary_verified: bool,
    ) -> Result<Self> {
        let bytes = raw.data();
        if !raw.validate() {
            return Err(Error::new(
                ErrorCode::Invariant,
                0,
                "provenance",
                "invalid Modbus source spans",
            ));
        }
        fields::envelope(bytes)?;
        stream_offset
            .checked_add(bytes.len() as i64)
            .ok_or_else(|| Error::limit("stream_offset"))?;
        let parse_role = if role == Role::Unknown {
            Role::Request
        } else {
            role
        };
        let pdu = pdu::parse(&bytes[7..], parse_role);
        let other_role = (role == Role::Unknown).then(|| pdu::parse(&bytes[7..], Role::Response));
        let valid = pdu.as_ref().is_ok_and(pdu::Pdu::complete)
            || other_role
                .as_ref()
                .is_some_and(|r| r.as_ref().is_ok_and(pdu::Pdu::complete));
        let parsed = std::sync::Arc::new(Interpretation {
            role: parse_role,
            bytes: bytes.into(),
            pdu,
            other_role,
        });
        let supported = pdu::supported(&bytes[7..]) && role != Role::Unknown;
        Ok(Self {
            parsed,
            stream_offset,
            transaction: be16(&bytes[..2]),
            unit: bytes[6],
            function: bytes[7],
            role,
            shape_valid: valid,
            semantics_supported: supported,
            boundary_verified,
            contested: false,
            raw,
        })
    }
    fn cached_interpretation(&self, role: Role) -> Option<&Result<pdu::Pdu>> {
        if self.raw.data() != self.parsed.bytes.as_ref() {
            return None;
        }
        if self.parsed.role == role {
            Some(&self.parsed.pdu)
        } else if role == Role::Response {
            self.parsed.other_role.as_ref()
        } else {
            None
        }
    }

    pub(crate) fn interpretation(&self, role: Role) -> Result<pdu::Pdu> {
        self.cached_interpretation(role)
            .cloned()
            .unwrap_or_else(|| pdu::parse(self.raw.data().get(7..).unwrap_or_default(), role))
    }

    pub fn pairable_pdu(&self) -> bool {
        let bytes = self.raw.data().get(7..).unwrap_or_default();
        if self.role == Role::Unknown || !pdu::supported(bytes) {
            return false;
        }
        match self.cached_interpretation(self.role) {
            Some(result) => result.as_ref().is_ok_and(pdu::Pdu::complete),
            None => pdu::parse(bytes, self.role)
                .as_ref()
                .is_ok_and(pdu::Pdu::complete),
        }
    }

    /// Whether other messages of its direction can lie in this one.
    pub fn hides(&self) -> bool {
        self.role != Role::Unknown && hides(self.raw.data(), || self.pairable_pdu())
    }

    pub fn binding(&self) -> MessageBinding {
        MessageBinding {
            parsed: self.parsed.clone(),
            spans: self.raw.spans().into(),
            boundary: self.boundary_verified,
            stream_offset: self.stream_offset,
        }
    }
}
#[derive(Clone, Debug)]
pub struct MessageBinding {
    parsed: std::sync::Arc<Interpretation>,
    spans: Box<[crate::provenance::SourceSpan]>,
    boundary: bool,
    stream_offset: i64,
}
impl MessageBinding {
    pub fn matches(&self, message: &ModbusMessage) -> bool {
        let raw = message.raw.data();
        std::sync::Arc::ptr_eq(&self.parsed, &message.parsed)
            && self.parsed.bytes.as_ref() == raw
            && self.spans.as_ref() == message.raw.spans()
            && message.role == self.parsed.role
            && message.stream_offset == self.stream_offset
            && message.boundary_verified == self.boundary
            && message.shape_valid
            && message.semantics_supported
            && message.transaction == be16(&raw[..2])
            && message.unit == raw[6]
            && message.function == raw[7]
    }
}
#[derive(Clone, Debug, Default)]
pub struct ModbusResult {
    pub messages: Vec<ModbusMessage>,
    pub issues: Vec<ProtocolIssue>,
    pub unfinished: Vec<([u8; 32], String, usize)>,
    /// Some bytes from this stream offset on may be part of a message that is not
    /// here ([`framing::Run::unread`]). It is the last such place. The flow is
    /// judged like one that lost transport bytes.
    pub unread: Option<i64>,
    stats: DecodeStats,
}
/// Work done by one [`decode`] call.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DecodeStats {
    /// PDU grammar runs; see [`ModbusMessage::pdu_parses`].
    pub pdu_parses: usize,
}
impl ModbusResult {
    pub fn stats(&self) -> DecodeStats {
        self.stats
    }

    /// The caller left out what the connection carried before `stream` begins
    /// (`resumes`) or after it ends (`continues`). A message cut off there is not a
    /// lost one. It says nothing about the messages between. But if the other side sent
    /// something after it had got a part of the last one (`answered`), a wrong length can hide
    /// requests in there.
    pub fn cut_by_caller(
        &mut self,
        stream: &StreamResult,
        resumes: bool,
        continues: bool,
        answered: Option<i64>,
    ) {
        let (Some(first), Some(last)) = (stream.chunks.first(), stream.chunks.last()) else {
            return;
        };
        if resumes && self.unread == Some(first.offset) {
            self.unread = None;
        }
        if continues {
            let issues = &self.issues;
            self.unfinished.retain(|&(_, _, issue)| {
                let issue = &issues[issue];
                let hides = answered.is_some_and(|to| to > issue.stream_offset);
                issue.stream_offset < last.offset || issue.code == framing::LOST || hides
            });
        }
    }

    /// The caller left out packets before `start`. Some requests in them have no response yet,
    /// so messages with their identifiers do not say which request a response belongs to.
    pub fn after(&mut self, start: &Start) {
        let other = start.protocol != ProtocolId::Modbus;
        for message in &mut self.messages {
            let key = continuity::Key::Modbus(pairing::Key::of(message));
            message.contested = other || start.open.contains(&key);
        }
    }
}
/// The fewest bytes that a message has: those before its function, and the function.
const LEAST: usize = mbap::HEADER_LEN + 2;

/// Whether other messages can lie in this one, because its length is wrong: it has room for one,
/// and its content is not what its function says. Of a function that this program does not know,
/// only whole messages up to its end show that.
pub(crate) fn hides(adu: &[u8], fits: impl FnOnce() -> bool) -> bool {
    if adu.len() < 2 * LEAST {
        return false;
    }
    if pdu::supported(&adu[LEAST - 1..]) {
        return !fits();
    }
    // Whether whole messages lead from each place to the end.
    let mut leads = vec![false; adu.len()];
    for at in (LEAST..adu.len()).rev() {
        if let crate::Framing::Unit { length } = mbap::frame(&adu[at..]) {
            leads[at] = at + length == adu.len() || leads[at + length];
        }
    }
    leads.contains(&true)
}
/// Captured portion of a transaction key. Unreadable MBAP framing leaves the
/// entire connection in scope; a known function narrows it to one group.
pub fn transaction_prefix(header: &[u8]) -> String {
    if header.get(2).is_some_and(|v| *v != 0)
        || header.get(3).is_some_and(|v| *v != 0)
        || header.get(4).is_some_and(|v| *v != 0)
        || header.get(5).is_some_and(|n| !(2..=254).contains(n))
    {
        return String::new();
    }
    match header {
        [] => String::new(),
        [hi] => format!("hi-{hi}"),
        [hi, lo, ..] => {
            let tx = u16::from_be_bytes([*hi, *lo]);
            match (header.get(6), header.get(7)) {
                (Some(unit), Some(function)) => format!("{tx}:{unit}:{}", function & 0x7f),
                (Some(unit), None) => format!("{tx}:{unit}"),
                _ => tx.to_string(),
            }
        }
    }
}

/// A non-device MEI cannot explain a device-identification response. An
/// exception omits the MEI and can still belong to an opaque request.
pub fn observation_prefix(header: &[u8], role: Role) -> String {
    let mut key = transaction_prefix(header);
    if !key.is_empty() && header.get(7) == Some(&43) && header.get(8).is_some_and(|mei| *mei != 14)
    {
        key.push_str(if role == Role::Response {
            ":opaque-response"
        } else {
            ":opaque-request"
        });
    }
    key
}

/// Unpairable Modbus observations of one flow by transaction prefix.
pub struct CompetingEvidence<W>(crate::transaction::Evidence<W>);
impl<W> Default for CompetingEvidence<W> {
    fn default() -> Self {
        Self(Default::default())
    }
}
impl<W: Copy> CompetingEvidence<W> {
    pub fn record(&mut self, key: String, witness: W) {
        self.0.record(key, witness);
    }
    /// Expand only matching observations and charge every emitted reference.
    pub fn witnesses(&self, key: &str, exception: bool, remaining: &mut usize) -> Result<Vec<W>> {
        competing_witnesses(&self.0, key, exception, remaining)
    }
}
/// The observations in `evidence` that compete with the transaction `key`
/// (`transaction:unit:function`): every observation whose captured prefix
/// could still belong to it, and for an exception response also the opaque
/// requests of the key. Charges every emitted reference to `remaining`.
pub fn competing_witnesses<W: Copy>(
    evidence: &crate::transaction::Evidence<W>,
    key: &str,
    exception: bool,
    remaining: &mut usize,
) -> Result<Vec<W>> {
    let mut witnesses = Vec::new();
    let mut add = |prefix: &str| -> Result<()> {
        let items = evidence.get(prefix);
        *remaining = remaining
            .checked_sub(items.len())
            .ok_or_else(|| Error::limit("modbus_competing_references"))?;
        witnesses.extend_from_slice(items);
        Ok(())
    };
    add(key)?;
    if let Some((tx_unit, _)) = key.rsplit_once(':') {
        if let Some((tx, _)) = tx_unit.split_once(':') {
            add(tx_unit)?;
            add(tx)?;
            if let Ok(id) = tx.parse::<u16>() {
                add(&format!("hi-{}", id >> 8))?;
            }
        }
    }
    add("")?;
    if exception {
        add(&format!("{key}:opaque-request"))?;
    }
    Ok(witnesses)
}
fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}
fn capacity(out: &ModbusResult, additions: usize, limits: &Limits) -> Result<()> {
    let used = out
        .messages
        .len()
        .checked_add(out.issues.len())
        .and_then(|n| n.checked_add(additions))
        .ok_or_else(|| Error::limit("modbus_messages"))?;
    if used > limits.max_protocol_messages {
        return Err(Error::limit("modbus_messages"));
    }
    Ok(())
}
fn add_issue(
    out: &mut ModbusResult,
    code: &'static str,
    bytes: &EvidenceBytes,
    at: i64,
    limits: &Limits,
) -> Result<()> {
    capacity(out, 1, limits)?;
    out.issues.push(ProtocolIssue {
        code,
        packets: bytes.packets(),
        stream_offset: at,
    });
    Ok(())
}
fn incomplete(
    out: &mut ModbusResult,
    code: &'static str,
    bytes: &EvidenceBytes,
    at: i64,
    limits: &Limits,
    role: Role,
) -> Result<()> {
    let index = out.issues.len();
    add_issue(out, code, bytes, at, limits)?;
    if let Some(capture) = bytes.capture_scope() {
        let key = if code == framing::LOST {
            String::new()
        } else {
            observation_prefix(bytes.data(), role)
        };
        out.unfinished.push((capture, key, index));
    }
    Ok(())
}
pub fn decode(stream: &StreamResult, role: Role, limits: &Limits) -> Result<ModbusResult> {
    limits.validate()?;
    let mut out = ModbusResult::default();
    for chunk in &stream.chunks {
        let len = i64::try_from(chunk.bytes.len()).map_err(|_| Error::limit("stream_offset"))?;
        chunk
            .offset
            .checked_add(len)
            .ok_or_else(|| Error::limit("stream_offset"))?;
        if !chunk.bytes.validate() {
            return Err(Error::new(
                ErrorCode::Invariant,
                0,
                "provenance",
                "invalid Modbus source spans",
            ));
        }
        let verified = stream.anchored && chunk.offset == 0;
        if !verified {
            add_issue(
                &mut out,
                "modbus_start_boundary_unverified",
                &chunk.bytes,
                chunk.offset,
                limits,
            )?;
        }
        let mut run = framing::Run::new(chunk.bytes.data(), role, verified);
        for piece in run.by_ref() {
            let (code, range) = match piece {
                Piece::Adu(range) => {
                    if range.len() > limits.max_application_bytes {
                        return Err(Error::limit("modbus_adu_bytes"));
                    }
                    let at = chunk.offset + range.start as i64;
                    let raw = chunk.bytes.slice(range)?;
                    decode_adu(&mut out, raw, role, at, verified, limits)?;
                    continue;
                }
                Piece::Skipped(range) => (framing::SKIPPED, range),
                Piece::Lost(range) => (framing::LOST, range),
                Piece::Cut(range) => (framing::cut_code(range.len()), range),
            };
            let at = chunk.offset + range.start as i64;
            let bytes = chunk.bytes.slice(range)?;
            if code == framing::SKIPPED {
                add_issue(&mut out, code, &bytes, at, limits)?;
            } else {
                incomplete(&mut out, code, &bytes, at, limits, role)?;
            }
        }
        let unread = run.unread_at().map(|at| chunk.offset + at as i64);
        out.unread = unread.or(out.unread);
        out.stats.pdu_parses += run.pdu_parses();
    }
    Ok(out)
}
fn decode_adu(
    out: &mut ModbusResult,
    raw: EvidenceBytes,
    role: Role,
    at: i64,
    verified: bool,
    limits: &Limits,
) -> Result<()> {
    let message = ModbusMessage::from_adu(raw, role, at, verified)?;
    capacity(
        out,
        1 + usize::from(!message.semantics_supported) + usize::from(!message.shape_valid),
        limits,
    )?;
    if !message.semantics_supported {
        add_issue(
            out,
            "unsupported_modbus_function_or_role",
            &message.raw,
            at,
            limits,
        )?;
    }
    if !message.shape_valid {
        add_issue(out, "invalid_modbus_pdu_shape", &message.raw, at, limits)?;
    }
    out.stats.pdu_parses += message.pdu_parses();
    out.messages.push(message);
    Ok(())
}

/// Validates common-function request/response consistency without asserting
/// causality. Requires valid framed messages; unknown functions return false.
/// Identifier reuse, capture ordering, and device semantics remain caller-owned.
pub fn response_matches(request: &ModbusMessage, response: &ModbusMessage) -> bool {
    pair_summaries(request, response).is_some_and(|(a, b)| a.agrees(&b))
}

pub fn pair_summaries(
    request: &ModbusMessage,
    response: &ModbusMessage,
) -> Option<(transaction::Summary, transaction::Summary)> {
    if !request.raw.validate()
        || !response.raw.validate()
        || request.role != Role::Request
        || response.role != Role::Response
        || request.transaction != response.transaction
        || request.unit != response.unit
        || request.function != (response.function & 0x7f)
    {
        return None;
    }
    let req = request.raw.data();
    let rsp = response.raw.data();
    if !pdu::supported(&req[7..]) || !pdu::supported(&rsp[7..]) {
        return None;
    }
    Some((
        transaction::Summary::from_pdu(&req[7..], &request.interpretation(Role::Request).ok()?)?,
        transaction::Summary::from_pdu(&rsp[7..], &response.interpretation(Role::Response).ok()?)?,
    ))
}
