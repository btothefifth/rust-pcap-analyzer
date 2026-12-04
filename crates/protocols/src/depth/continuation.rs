//! Stateful application framing across arbitrary source/query page boundaries.
//! A real gap/conflict resets state; a page boundary does not. Use after final
//! history adjudication so a late TCP conflict cannot invalidate earlier output.
use super::{model::*, reassembly::StreamBuffer, Context};
use crate::{
    cip::{EncapsulationFramer, ENCAPSULATION_LEN},
    dnp3::link::LinkFramer,
    iec104::ApduFramer,
    iso::{TpktDefect, TpktFramer, TPKT_HEADER_LEN},
    modbus::mbap,
    opcua::{self, ChunkDefect, ChunkFramer},
    Framer, Framing,
};
use pcap_evidence_core::{json::Json, provenance::EvidenceBytes, Error, Result};
use std::collections::BTreeMap;

struct DnpTransport {
    last: u8,
    last_bytes: Vec<u8>,
    pending: EvidenceBytes,
    wire: EvidenceBytes,
    direction: bool,
}
#[derive(Clone, Debug)]
pub struct Completed {
    pub stream_start: i64,
    pub stream_end: i64,
    pub available_at_frame: u64,
    pub report: Report,
}
struct UaAssembly {
    token: u32,
    pending: EvidenceBytes,
}
pub struct Parser {
    protocol: String,
    buffer: StreamBuffer,
    limits: Limits,
    context: Context,
    // A non-final DT can have no payload and still leave a TSDU pending.
    cotp: Option<EvidenceBytes>,
    dnp: BTreeMap<(u16, u16), DnpTransport>,
    ua: BTreeMap<(u32, u32), UaAssembly>,
    ua_last: BTreeMap<u32, u32>,
    last_frame: u64,
    requires_cut: bool,
}
impl Parser {
    pub fn new(protocol: &str, limits: Limits, context: Context) -> Result<Self> {
        if !matches!(
            protocol,
            "modbus" | "dnp3" | "iso_cotp" | "s7" | "iec104" | "enip_cip" | "opcua_tcp"
        ) {
            return Err(bad("continuation_protocol", 0, "unsupported stream framer"));
        }
        limits.validate()?;
        Ok(Self {
            protocol: protocol.into(),
            buffer: StreamBuffer::new(limits.input_bytes, limits.spans)?,
            limits,
            context,
            cotp: None,
            dnp: BTreeMap::new(),
            ua: BTreeMap::new(),
            ua_last: BTreeMap::new(),
            last_frame: 0,
            requires_cut: false,
        })
    }
    fn length(&self, consumed: usize) -> Result<Option<usize>> {
        let b = &self.buffer.bytes().data()[consumed..];
        let n = match self.protocol.as_str() {
            "modbus" => match mbap::frame(b) {
                Framing::NeedMore { .. } if b.len() < mbap::HEADER_LEN => return Ok(None),
                Framing::Invalid(mbap::Defect::ProtocolId) => {
                    return Err(bad("modbus_framing", 0, "nonzero protocol ID"))
                }
                Framing::Invalid(mbap::Defect::Length) => {
                    return Err(bad("modbus_framing", 4, "length outside ADU limits"))
                }
                Framing::NeedMore { minimum_total: n } | Framing::Unit { length: n } => n,
            },
            "dnp3" => match LinkFramer.frame(b) {
                Framing::NeedMore { .. } if b.len() < 10 => return Ok(None),
                Framing::Invalid(_) => {
                    return Err(bad("dnp3_link", 0, "invalid link boundary/CRC"))
                }
                Framing::NeedMore { minimum_total: n } | Framing::Unit { length: n } => n,
            },
            "s7" | "iso_cotp" => match TpktFramer.frame(b) {
                Framing::NeedMore { .. } if b.len() < TPKT_HEADER_LEN => return Ok(None),
                Framing::Invalid(TpktDefect::Header) => {
                    return Err(bad("tpkt", 0, "lost TPKT boundary"))
                }
                Framing::Invalid(TpktDefect::Short) => return Err(bad("tpkt", 2, "short TPKT")),
                Framing::NeedMore { minimum_total: n } | Framing::Unit { length: n } => n,
            },
            "iec104" => match ApduFramer.frame(b) {
                Framing::NeedMore { .. } if b.len() < 2 => return Ok(None),
                Framing::Invalid(_) => return Err(bad("iec104", 0, "lost APCI boundary")),
                Framing::NeedMore { minimum_total: n } | Framing::Unit { length: n } => n,
            },
            "enip_cip" => match EncapsulationFramer.frame(b) {
                Framing::NeedMore { .. } if b.len() < ENCAPSULATION_LEN => return Ok(None),
                Framing::NeedMore { minimum_total: n } | Framing::Unit { length: n } => n,
                Framing::Invalid(never) => match never {},
            },
            "opcua_tcp" => match ChunkFramer.frame(b) {
                Framing::NeedMore { .. } if b.len() < opcua::HEADER_LEN => return Ok(None),
                Framing::Invalid(ChunkDefect::Unaddressable) => {
                    return Err(Error::limit("ua_frame"))
                }
                Framing::Invalid(ChunkDefect::Short) => {
                    return Err(bad("ua_size", 4, "message smaller than header"))
                }
                Framing::NeedMore { minimum_total: n } | Framing::Unit { length: n } => n,
            },
            _ => return Err(bad("continuation", 0, "unknown protocol")),
        };
        if n > self.limits.input_bytes {
            return Err(Error::limit("application_message_bytes"));
        }
        Ok(if b.len() >= n { Some(n) } else { None })
    }
    pub fn feed(
        &mut self,
        offset: i64,
        bytes: &EvidenceBytes,
        emit: &mut dyn FnMut(Completed) -> Result<()>,
    ) -> Result<()> {
        let mut remaining = self.limits.elements;
        self.feed_with_quota(offset, bytes, &mut remaining, emit)
    }

    /// Share a frame allowance across all pieces of a logical input range.
    pub fn feed_with_quota(
        &mut self,
        offset: i64,
        bytes: &EvidenceBytes,
        remaining: &mut usize,
        emit: &mut dyn FnMut(Completed) -> Result<()>,
    ) -> Result<()> {
        let result = self.feed_inner(offset, bytes, remaining, emit);
        if result.is_err() {
            self.requires_cut = true;
            // Rejected continuation cannot retain an assembly for a later feed.
            // DNP keeps its rejected witnesses for its existing cut report.
            self.cotp = None;
            self.ua.clear();
            self.ua_last.clear();
        }
        result
    }
    fn feed_inner(
        &mut self,
        offset: i64,
        bytes: &EvidenceBytes,
        remaining: &mut usize,
        emit: &mut dyn FnMut(Completed) -> Result<()>,
    ) -> Result<()> {
        if self.requires_cut {
            return Err(bad(
                if self.protocol == "dnp3" {
                    "dnp_continuation_requires_cut"
                } else {
                    "continuation_requires_cut"
                },
                0,
                "explicit cut required after rejected evidence",
            ));
        }
        if *remaining > self.limits.elements {
            return Err(Error::limit("frame_quota"));
        }
        if !bytes.validate() {
            return Err(bad("continuation_provenance", 0, "invalid input"));
        }
        let mut p = 0;
        let mut input_span = 0;

        while p < bytes.len() {
            let room = self
                .limits
                .input_bytes
                .saturating_sub(self.buffer.bytes().len());
            if room == 0 {
                return Err(Error::limit("application_buffer"));
            }
            let end = self
                .buffer
                .span_limited_end(bytes, p, input_span)?
                .min(p + room.min(bytes.len() - p));
            let chunk = bytes.slice_sequential(p..end, &mut input_span)?;
            self.buffer.push(
                offset
                    .checked_add(p as i64)
                    .ok_or_else(|| Error::limit("stream_offset"))?,
                &chunk,
            )?;
            p = end;
            let mut consumed = 0;
            let result = self.emit_buffered(&mut consumed, remaining, emit);
            self.buffer.discard_prefix(consumed)?;
            result?;
        }
        Ok(())
    }
    fn emit_buffered(
        &mut self,
        consumed: &mut usize,
        remaining: &mut usize,
        emit: &mut dyn FnMut(Completed) -> Result<()>,
    ) -> Result<()> {
        let mut span_cursor = 0;
        while let Some(n) = self.length(*consumed)? {
            *remaining = remaining
                .checked_sub(1)
                .ok_or_else(|| Error::limit("messages_per_feed"))?;
            let at = self.buffer.offset() + *consumed as i64;
            let end = *consumed + n;
            let raw = self
                .buffer
                .bytes()
                .slice_sequential(*consumed..end, &mut span_cursor)?;
            *consumed = end;
            self.last_frame = self.last_frame.max(
                raw.spans()
                    .iter()
                    .map(|s| s.packet.frame)
                    .max()
                    .unwrap_or(0),
            );
            let report = match self.unit(&raw) {
                Ok(report) => report,
                Err(e) => {
                    if self.protocol == "dnp3" {
                        self.requires_cut = true;
                        let mut rejected = Report::new("dnp3.rejected", &raw, &self.limits)?;
                        rejected.note(
                            match e.code {
                                pcap_evidence_core::ErrorCode::LimitExceeded => Status::Limited,
                                pcap_evidence_core::ErrorCode::Truncated => Status::Incomplete,
                                pcap_evidence_core::ErrorCode::UnsupportedTransport
                                | pcap_evidence_core::ErrorCode::UnsupportedVersion => {
                                    Status::Unsupported
                                }
                                _ => Status::Rejected,
                            },
                            e.field,
                            0,
                            raw.len(),
                        )?;
                        emit(Completed {
                            stream_start: at,
                            stream_end: at
                                .checked_add(n as i64)
                                .ok_or_else(|| Error::limit("stream_offset"))?,
                            available_at_frame: self.last_frame,
                            report: rejected,
                        })?;
                    }
                    return Err(e);
                }
            };
            if let Some(report) = report {
                emit(Completed {
                    stream_start: at,
                    stream_end: at
                        .checked_add(n as i64)
                        .ok_or_else(|| Error::limit("stream_offset"))?,
                    available_at_frame: self.last_frame,
                    report,
                })?;
            }
        }
        Ok(())
    }
    fn unit(&mut self, raw: &EvidenceBytes) -> Result<Option<Report>> {
        match self.protocol.as_str() {
            "modbus" => {
                let mut r = Report::new("modbus", raw, &self.limits)?;
                let value = crate::modbus::fields::alternatives_json(
                    raw,
                    crate::modbus::Role::Unknown,
                    self.semantic_limits(),
                );
                r.add(
                    "wire_semantic_alternatives",
                    value,
                    0..raw.len(),
                    "same_root_decoder_role_not_guessed",
                )?;
                Ok(Some(r))
            }
            "dnp3" => {
                let (frame, _) = crate::dnp3::parse_link(raw, 0, 0)?;
                let key = (frame.source(), frame.destination());
                if let Some((code, field)) = crate::dnp3::workflow::link_issue(
                    frame.control(),
                    frame.source(),
                    frame.destination(),
                    frame.user_data().len(),
                ) {
                    return Err(pcap_evidence_core::Error::new(
                        code,
                        0,
                        field,
                        "link metadata cannot authorize application bytes",
                    ));
                }
                if frame.user_data().is_empty() {
                    let mut report = Report::new("dnp3.link", raw, &self.limits)?;
                    report.add(
                        "link_workflow",
                        crate::report::as_json(crate::dnp3::workflow::link(
                            raw,
                            self.semantic_limits(),
                        )),
                        0..raw.len(),
                        "shared_root_link_decoder",
                    )?;
                    return Ok(Some(report));
                }
                // Account all active DNP state, not merely this address pair.
                let retained = self.dnp.values().try_fold(0usize, |n, s| {
                    n.checked_add(s.pending.len())
                        .and_then(|n| n.checked_add(s.wire.len()))
                        .and_then(|n| n.checked_add(s.last_bytes.len()))
                        .ok_or_else(|| Error::limit("dnp_retained_bytes"))
                })?;
                let additional = raw
                    .len()
                    .checked_add(frame.user_data().len().saturating_mul(2))
                    .ok_or_else(|| Error::limit("dnp_retained_bytes"))?;
                if retained
                    .checked_add(additional)
                    .is_none_or(|n| n > self.limits.retained_bytes)
                {
                    return Err(Error::limit("dnp_retained_bytes"));
                }
                let b = frame.user_data().data();
                let ctl = b[0];
                let seq = ctl & 63;
                if let Some(state) = self.dnp.get_mut(&key) {
                    if state.direction != frame.link_control().direction {
                        return Err(bad(
                            "dnp_link_direction_conflict",
                            0,
                            "direction changed within transport assembly",
                        ));
                    }
                    if seq == state.last && state.last_bytes.as_slice() == b {
                        if state.wire.spans().len().saturating_add(raw.spans().len())
                            > self.limits.spans
                        {
                            return Err(Error::limit("dnp_transport_spans"));
                        }
                        state.wire.append(raw, self.limits.input_bytes)?;
                        let mut duplicate =
                            Report::new("dnp3.transport_duplicate", raw, &self.limits)?;
                        duplicate.note(
                            Status::Observed,
                            "duplicate_transport_segment_not_appended",
                            0,
                            raw.len(),
                        )?;
                        return Ok(Some(duplicate));
                    }
                }
                if ctl & 64 != 0 {
                    if self.dnp.len() >= self.limits.active && !self.dnp.contains_key(&key) {
                        return Err(Error::limit("dnp_transport_sessions"));
                    }
                    if self.dnp.contains_key(&key) {
                        return Err(bad(
                            "dnp_transport",
                            0,
                            "new FIR interrupts unfinished transport fragment",
                        ));
                    }
                    self.dnp.insert(
                        key,
                        DnpTransport {
                            last: seq,
                            last_bytes: b.to_vec(),
                            pending: frame.user_data().slice(1..frame.user_data().len())?,
                            wire: raw.clone(),
                            direction: frame.link_control().direction,
                        },
                    );
                } else {
                    let Some(state) = self.dnp.get_mut(&key) else {
                        return Err(bad("dnp_transport", 0, "missing first transport segment"));
                    };
                    if seq != (state.last + 1) & 63 {
                        // Keep prior source witnesses for cut(), never silently
                        // discard them or use a later segment to fill the hole.
                        return Err(bad(
                            "dnp_transport_sequence_discontinuity",
                            0,
                            "missing/reordered/conflicting segment; cut required",
                        ));
                    }
                    if state.wire.spans().len().saturating_add(raw.spans().len())
                        > self.limits.spans
                    {
                        return Err(Error::limit("dnp_transport_spans"));
                    }
                    state.wire.append(raw, self.limits.input_bytes)?;
                    state.pending.append(
                        &frame.user_data().slice(1..frame.user_data().len())?,
                        self.limits.input_bytes,
                    )?;
                    if state.pending.spans().len() > self.limits.spans {
                        return Err(Error::limit("dnp_transport_spans"));
                    }
                    state.last = seq;
                    state.last_bytes = b.to_vec();
                }
                if ctl & 128 == 0 {
                    return Ok(None);
                }
                let state = self
                    .dnp
                    .get(&key)
                    .ok_or_else(|| bad("dnp_transport", 0, "missing completed state"))?;
                let b = state.pending.data();
                need(b, 2, "dnp_application")?;
                let function = b[1];
                let header = if matches!(function, 0x81 | 0x82) {
                    4
                } else {
                    2
                };
                need(b, header, "dnp_application")?;
                let objects = state.pending.slice(header..state.pending.len())?;
                let single = b[0] & 0xc0 == 0xc0;
                // Keep the separately declared deep file subset; standard objects
                // use the root decoder rather than a second layout table.
                let legacy_file = single
                    && function != 29
                    && (matches!(function, 25..=30) || objects.data().first() == Some(&70));
                let mut report = if legacy_file {
                    crate::dnp3::depth::objects(&objects, function, &self.limits)?
                } else {
                    Report::new("dnp3.objects", &objects, &self.limits)?
                };
                let root =
                    crate::dnp3::workflow::application(&state.pending, self.semantic_limits())?;
                let status = match root.status() {
                    crate::report::Status::DecodedSubset => Status::Observed,
                    crate::report::Status::Incomplete => Status::Incomplete,
                    crate::report::Status::Unsupported => Status::Unsupported,
                    crate::report::Status::Rejected => Status::Rejected,
                    crate::report::Status::Limited => Status::Limited,
                };
                if status != Status::Observed {
                    report.note(
                        status,
                        if single {
                            "root_workflow_subset_stopped"
                        } else {
                            "application_fragment_needs_verified_message_assembly"
                        },
                        0,
                        objects.len(),
                    )?;
                }
                report.add(
                    "root_application_workflow",
                    root.json()?,
                    0..0,
                    "shared_root_decoder_on_upstream_application_evidence",
                )?;
                report.add(
                    "application_evidence",
                    pcap_evidence_core::provenance::Evidence::bytes(&state.pending).json(),
                    0..0,
                    "exact_transport_reassembled_apdu_including_header",
                )?;
                report.add(
                    "link_frame_evidence",
                    pcap_evidence_core::provenance::Evidence::bytes(&state.wire).json(),
                    0..0,
                    "crc_validated_link_frames_including_duplicate_witnesses",
                )?;
                report.add(
                    "upstream_application_fragment",
                    Json::object([
                        ("source", key.0.into()),
                        ("destination", key.1.into()),
                        ("control", b[0].into()),
                        ("function", function.into()),
                        (
                            "header_evidence",
                            pcap_evidence_core::provenance::Evidence::bytes(
                                &state.pending.slice(0..header)?,
                            )
                            .json(),
                        ),
                    ]),
                    0..0,
                    "validated_transport_fragment_dependency",
                )?;
                self.dnp.remove(&key);
                Ok(Some(report))
            }
            "s7" | "iso_cotp" => {
                let c = crate::iso::depth::cotp(raw.data())?;
                if matches!(c.kind, 0xe0 | 0xd0 | 0x80 | 0xc0) && self.cotp.is_some() {
                    return Err(bad(
                        "cotp_connection_boundary",
                        5,
                        "connection control interrupted an unfinished TSDU",
                    ));
                }
                if c.kind != 0xf0 {
                    return Ok(Some(crate::iso::depth::tpkt(raw, &self.limits)?));
                }
                let part = raw.slice(c.payload)?;
                let spans = self
                    .cotp
                    .as_ref()
                    .map_or(0, |pending| pending.spans().len());
                if spans.saturating_add(part.spans().len()) > self.limits.spans {
                    return Err(Error::limit("cotp_spans"));
                }
                self.check_retained(part.len(), "cotp_retained_bytes")?;
                let mut pending = self.cotp.take().unwrap_or_default();
                pending.append(&part, self.limits.input_bytes)?;
                if !c.eot {
                    self.cotp = Some(pending);
                    return Ok(None);
                }
                let data = pending;
                let report = if data.data().first() == Some(&0x32) {
                    crate::iso::depth::s7(&data, &self.limits)?
                } else {
                    crate::iso::depth::session_presentation(&data, &self.limits)?
                };
                Ok(Some(report))
            }
            "opcua_tcp" if self.context.ua_security_none && raw.data().starts_with(b"MSG") => {
                let b = raw.data();
                need(b, 24, "ua_message")?;
                let key = (le32(b, 8)?, le32(b, 20)?);
                if !matches!(b[3], b'A' | b'C' | b'F') {
                    return Err(bad("ua_chunk", 3, "unknown chunk flag"));
                }
                let token = le32(b, 12)?;
                self.advance_ua_sequence(key.0, b, 16)?;
                if b[3] == b'A' {
                    if self.ua.get(&key).is_some_and(|s| s.token != token) {
                        return Err(bad("ua_token", 12, "token changed inside chunked message"));
                    }
                    self.ua.remove(&key);
                    return Ok(Some(crate::opcua::depth::decode(raw, true, &self.limits)?));
                }
                if !self.ua.contains_key(&key) && self.ua.len() >= self.limits.active {
                    return Err(Error::limit("ua_messages"));
                }
                let part = raw.slice(24..raw.len())?;
                self.check_retained(part.len(), "ua_retained_bytes")?;
                let assembly = self.ua.entry(key).or_insert_with(|| UaAssembly {
                    token,
                    pending: EvidenceBytes::default(),
                });
                if assembly.token != token {
                    return Err(bad("ua_token", 12, "token changed inside chunked message"));
                }
                let pending = &mut assembly.pending;
                if pending.spans().len().saturating_add(part.spans().len()) > self.limits.spans {
                    return Err(Error::limit("ua_spans"));
                }
                pending.append(&part, self.limits.input_bytes)?;
                if b[3] == b'C' {
                    return Ok(None);
                }
                let body = self
                    .ua
                    .remove(&key)
                    .ok_or_else(|| bad("ua_chunks", 0, "missing body"))?;
                Ok(Some(crate::opcua::depth::service(
                    &body.pending,
                    &self.limits,
                )?))
            }
            "opcua_tcp"
                if self.context.ua_security_none
                    && matches!(raw.data().get(..3), Some(b"OPN" | b"CLO")) =>
            {
                let b = raw.data();
                // OPN has three variable-length asymmetric header fields. Use
                // the same bounded Binary reader as the stateless decoder and
                // never interpret a non-None policy's payload as a sequence.
                need(b, 12, "ua_channel")?;
                let sequence_at = if b.starts_with(b"OPN") {
                    let mut header = crate::opcua::depth::Binary::new(&b[12..], &self.limits)?;
                    let policy = header.string(true)?;
                    header.string(false)?; // SenderCertificate
                    header.string(false)?; // ReceiverCertificateThumbprint
                    if policy
                        != Json::String("http://opcfoundation.org/UA/SecurityPolicy#None".into())
                    {
                        return Ok(Some(crate::opcua::depth::decode(raw, true, &self.limits)?));
                    }
                    12 + header.at
                } else {
                    16 // CLO uses the symmetric TokenId header, like MSG.
                };
                let report = crate::opcua::depth::decode(raw, true, &self.limits)?;
                self.advance_ua_sequence(le32(b, 8)?, b, sequence_at)?;
                // Channel chronology is shared; MSG body assembly remains
                // keyed separately by channel/request and is not changed here.
                Ok(Some(report))
            }
            protocol => Ok(Some(super::decode(
                protocol,
                raw,
                &self.context,
                &self.limits,
            )?)),
        }
    }
    /// Part 6 section 6.7.2.4 assigns one sequence to every MessageChunk,
    /// including OPN renewal and CLO; a new TokenId does not reset it.
    fn advance_ua_sequence(&mut self, channel: u32, bytes: &[u8], at: usize) -> Result<()> {
        let sequence = le32(bytes, at)?;
        if self.ua_last.len() >= self.limits.active && !self.ua_last.contains_key(&channel) {
            return Err(Error::limit("ua_channels"));
        }
        if self.ua_last.get(&channel).is_some_and(|previous| {
            sequence != previous.wrapping_add(1)
                && !(*previous > u32::MAX - 1024 && sequence < 1024)
        }) {
            return Err(bad(
                "ua_sequence",
                at,
                "gap/reorder/reuse in secure-channel sequence",
            ));
        }
        self.ua_last.insert(channel, sequence);
        Ok(())
    }
    /// Logical retained payload across all concurrently open assemblies. Final
    /// removal, abort, cut and rejected-feed cleanup release this budget.
    fn check_retained(&self, additional: usize, field: &'static str) -> Result<()> {
        let cotp_bytes = self.cotp.as_ref().map_or(0, EvidenceBytes::len);
        let retained = self.ua.values().try_fold(cotp_bytes, |n, assembly| {
            n.checked_add(assembly.pending.len())
                .ok_or_else(|| Error::limit(field))
        })?;
        if retained
            .checked_add(additional)
            .is_none_or(|n| n > self.limits.retained_bytes)
        {
            return Err(Error::limit(field));
        }
        Ok(())
    }
    fn semantic_limits(&self) -> crate::report::Limits {
        let d = crate::report::Limits::default();
        crate::report::Limits {
            max_input_bytes: d.max_input_bytes.min(self.limits.input_bytes),
            max_records: d.max_records.min(self.limits.elements),
            max_fields: d.max_fields.min(self.limits.fields),
            max_source_spans: d.max_source_spans.min(self.limits.spans),
            max_work: d.max_work.min(self.limits.work),
            max_json_bytes: d.max_json_bytes.min(self.limits.output_bytes),
        }
    }
    /// Discard stream and application state, then report the discarded evidence.
    /// A report error does not undo the cut.
    pub fn cut(&mut self, reason: &'static str) -> Result<Report> {
        let pending = self.buffer.gap();
        let cotp = self.cotp.take();
        let dnp = std::mem::take(&mut self.dnp);
        let ua = std::mem::take(&mut self.ua);
        self.ua_last.clear();
        self.requires_cut = false;

        let mut r = Report::new("application.boundary", &pending, &self.limits)?;
        let mut states = Vec::new();
        if let Some(pending) = cotp {
            states.push(pcap_evidence_core::provenance::Evidence::bytes(&pending).json());
        }
        for s in dnp.into_values() {
            states.push(pcap_evidence_core::provenance::Evidence::bytes(&s.pending).json());
            states.push(pcap_evidence_core::provenance::Evidence::bytes(&s.wire).json());
        }
        for s in ua.into_values() {
            states.push(pcap_evidence_core::provenance::Evidence::bytes(&s.pending).json());
        }
        r.add(
            "discarded_state_evidence",
            Json::Array(states),
            0..0,
            "explicit_application_state_boundary",
        )?;
        r.note(Status::Incomplete, reason, 0, pending.len())?;
        Ok(r)
    }
    pub fn finish(&mut self) -> Result<Option<Report>> {
        if self.requires_cut
            || !self.buffer.bytes().is_empty()
            || self.cotp.is_some()
            || !self.dnp.is_empty()
            || !self.ua.is_empty()
        {
            Ok(Some(
                self.cut("incomplete_application_at_selected_range_end")?,
            ))
        } else {
            Ok(None)
        }
    }
}
