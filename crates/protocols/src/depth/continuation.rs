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

#[derive(Clone, Debug)]
pub struct Completed {
    pub stream_start: i64,
    pub stream_end: i64,
    pub available_at_frame: u64,
    pub report: Report,
}
pub struct Parser {
    protocol: String,
    buffer: StreamBuffer,
    limits: Limits,
    context: Context,
    // One parser frames one protocol, so at most one of these holds state.
    cotp: crate::iso::continuation::Tsdu,
    dnp: crate::dnp3::continuation::Transports,
    ua: crate::opcua::continuation::Channels,
    last_frame: u64,
    requires_cut: bool,
}
/// The stream framers a [`Parser`] continues across a stored history range.
pub const PROTOCOLS: [&str; 7] = [
    "modbus",
    "dnp3",
    "iso_cotp",
    "s7",
    "iec104",
    "enip_cip",
    "opcua_tcp",
];

impl Parser {
    pub fn new(protocol: &str, limits: Limits, context: Context) -> Result<Self> {
        if !PROTOCOLS.contains(&protocol) {
            return Err(bad("continuation_protocol", 0, "unsupported stream framer"));
        }
        limits.validate()?;
        Ok(Self {
            protocol: protocol.into(),
            buffer: StreamBuffer::new(limits.input_bytes, limits.spans)?,
            limits,
            context,
            cotp: Default::default(),
            dnp: Default::default(),
            ua: Default::default(),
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
            self.cotp.take();
            self.ua.clear();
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
                    report_limits(&self.limits),
                );
                r.add(
                    "wire_semantic_alternatives",
                    value,
                    0..raw.len(),
                    "same_root_decoder_role_not_guessed",
                )?;
                Ok(Some(r))
            }
            "dnp3" => self.dnp.unit(raw, &self.limits),
            "s7" | "iso_cotp" => self.cotp.unit(raw, &self.limits),
            "opcua_tcp" if self.context.ua_security_none && raw.data().starts_with(b"MSG") => {
                self.ua.message(raw, &self.limits)
            }
            "opcua_tcp"
                if self.context.ua_security_none
                    && matches!(raw.data().get(..3), Some(b"OPN" | b"CLO")) =>
            {
                self.ua.control(raw, &self.limits)
            }
            protocol => Ok(Some(super::decode(
                protocol,
                raw,
                &self.context,
                &self.limits,
            )?)),
        }
    }
    /// Discard stream and application state, then report the discarded evidence.
    /// A report error does not undo the cut.
    pub fn cut(&mut self, reason: &'static str) -> Result<Report> {
        let pending = self.buffer.gap();
        let discarded: Vec<EvidenceBytes> = (self.cotp.take().into_iter())
            .chain(self.dnp.take_evidence())
            .chain(self.ua.take_evidence())
            .collect();
        self.requires_cut = false;

        let mut r = Report::new("application.boundary", &pending, &self.limits)?;
        let states: Vec<Json> = discarded
            .iter()
            .map(|bytes| pcap_evidence_core::provenance::Evidence::bytes(bytes).json())
            .collect();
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
            || self.cotp.is_pending()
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

/// The semantic-report limits no wider than the depth limits.
pub(crate) fn report_limits(l: &Limits) -> crate::report::Limits {
    let d = crate::report::Limits::default();
    crate::report::Limits {
        max_input_bytes: d.max_input_bytes.min(l.input_bytes),
        max_records: d.max_records.min(l.elements),
        max_fields: d.max_fields.min(l.fields),
        max_source_spans: d.max_source_spans.min(l.spans),
        max_work: d.max_work.min(l.work),
        max_json_bytes: d.max_json_bytes.min(l.output_bytes),
    }
}

/// Logical retained payload across all concurrently open assemblies. Final
/// removal, abort, cut and rejected-feed cleanup release this budget.
pub(crate) fn admit_retained(
    held: impl IntoIterator<Item = usize>,
    additional: usize,
    l: &Limits,
    field: &'static str,
) -> Result<()> {
    let retained = held.into_iter().try_fold(0usize, |n, bytes| {
        n.checked_add(bytes).ok_or_else(|| Error::limit(field))
    })?;
    if retained
        .checked_add(additional)
        .is_none_or(|n| n > l.retained_bytes)
    {
        return Err(Error::limit(field));
    }
    Ok(())
}
