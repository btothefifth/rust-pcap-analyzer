//! Byte-derived, non-secure DNP3 workflow observations. No endpoint state machine.
//!
//! A workflow observation says what the captured header/selectors encode, not
//! that an outstation received, accepted, executed, or confirmed an operation.
//! Object parsing is delegated to the reviewed root decoder, including its
//! stop-at-unknown-layout rule. Incomplete application fragments are not decoded
//! as standalone object regions by this API.
use crate::dnp3::{link_control, parse_link, Dnp3Result, FunctionCode, MessageClass};
use crate::provenance::EvidenceBytes;
use crate::report::{fail, need, uint, Field, Limits, Record, Report, Status, Value};
use crate::{ErrorCode, Result};

/// Address encoding only. Multiple addresses do not establish physical topology.
pub fn address_kind(address: u16) -> &'static str {
    match address {
        0..=0xffef => "individual",
        0xfff0..=0xfffb => "reserved",
        0xfffc => "self_address",
        _ => "broadcast",
    }
}

pub fn is_broadcast(address: u16) -> bool {
    address >= 0xfffd
}

/// The address's encoded application-confirm policy, not observed confirmation.
pub fn broadcast_confirm_policy(address: u16) -> Option<&'static str> {
    match address {
        0xfffd => Some("not_required"),
        0xfffe => Some("required"),
        0xffff => Some("optional"),
        _ => None,
    }
}

/// Validation of the declared link subset, after framing/CRC validation. The
/// legacy/reserved function space is unsupported rather than guessed. FCB when
/// FCV=0 is retained but is NOT used for duplicate or endpoint-state inference.
pub fn link_issue(
    control: u8,
    source: u16,
    destination: u16,
    user_length: usize,
) -> Option<(ErrorCode, &'static str)> {
    let c = link_control(control);
    if !c.primary && c.reserved == Some(true) {
        return Some((
            ErrorCode::ProtocolFraming,
            "dnp3_secondary_reserved_control_bit",
        ));
    }
    let supported = if c.primary {
        matches!(c.function, 0 | 2 | 3 | 4 | 9)
    } else {
        matches!(c.function, 0 | 1 | 11 | 15)
    };
    if !supported {
        return Some((
            ErrorCode::UnsupportedTransport,
            "dnp3_link_function_outside_subset",
        ));
    }
    if c.primary && c.fcv != Some(matches!(c.function, 2 | 3)) {
        return Some((
            ErrorCode::ProtocolFraming,
            "dnp3_link_fcv_function_conflict",
        ));
    }
    if address_kind(source) != "individual" {
        return Some((
            ErrorCode::ProtocolFraming,
            "dnp3_non_individual_source_address",
        ));
    }
    match address_kind(destination) {
        "reserved" => {
            return Some((
                ErrorCode::ProtocolFraming,
                "dnp3_reserved_destination_address",
            ));
        }
        "self_address" => {
            return Some((
                ErrorCode::UnsupportedTransport,
                "dnp3_self_address_not_resolved",
            ));
        }
        _ => {}
    }
    let user_function = c.primary && matches!(c.function, 3 | 4);
    if is_broadcast(destination) && (!c.direction || !user_function) {
        return Some((
            ErrorCode::ProtocolFraming,
            "dnp3_broadcast_direction_or_function_conflict",
        ));
    }
    if user_function == (user_length == 0) {
        return Some((
            ErrorCode::ProtocolFraming,
            "dnp3_link_function_length_conflict",
        ));
    }
    None
}

/// Source-bound link fields. All field offsets address the original link frame,
/// including its CRC bytes; user-data stripping never changes these offsets.
pub fn link(raw: &EvidenceBytes, limits: Limits) -> Result<Report<'_>> {
    let mut out = Report::new(raw, "dnp3", "link_workflow", limits)?;
    let result = (|| -> Result<()> {
        let (frame, used) = parse_link(raw, 0, 0)?;
        if used != raw.len() {
            return Err(fail(
                ErrorCode::ProtocolFraming,
                used,
                "dnp3_link_trailing_bytes",
            ));
        }
        let c = frame.link_control();
        let mut fields = vec![
            Field::new("raw_control", Value::Unsigned(frame.control().into()), 3..4),
            Field::bit_field("direction_bit", c.direction, 3, 7),
            Field::bit_field("primary", c.primary, 3, 6),
            Field::derived(
                "function",
                c.function.into(),
                3..4,
                "low_four_link_control_bits",
            ),
            Field::new("source", Value::Unsigned(frame.source().into()), 6..8),
            Field::new(
                "destination",
                Value::Unsigned(frame.destination().into()),
                4..6,
            ),
            Field::derived(
                "broadcast_address",
                u64::from(is_broadcast(frame.destination())),
                4..6,
                "encoded_address_not_physical_topology",
            ),
        ];
        if c.primary {
            fields.push(Field::bit_field("fcb", frame.control() & 0x20 != 0, 3, 5));
            fields.push(Field::bit_field("fcv", frame.control() & 0x10 != 0, 3, 4));
        } else {
            fields.push(Field::bit_field(
                "reserved",
                frame.control() & 0x20 != 0,
                3,
                5,
            ));
            fields.push(Field::bit_field("dfc", frame.control() & 0x10 != 0, 3, 4));
        }
        for field in &mut fields {
            if field.bit.is_some() {
                field.basis = "dnp3_link_control_bit_lsb_zero";
            }
        }
        out.add(Record::new(
            if c.primary {
                "primary_link_control"
            } else {
                "secondary_link_control"
            },
            3..8,
            fields,
        ))?;
        if let Some((code, field)) = link_issue(
            frame.control(),
            frame.source(),
            frame.destination(),
            frame.user_data().len(),
        ) {
            return Err(fail(code, 3, field));
        }
        out.advance(raw.len());
        Ok(())
    })();
    if let Err(e) = result {
        let at = usize::try_from(e.offset).unwrap_or(0).min(raw.len());
        out.stop(e, at);
    }
    Ok(out)
}

/// An application header that passed [`header`]; only that function builds one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header {
    control: u8,
    function: u8,
    length: usize,
}
impl Header {
    pub fn control(self) -> u8 {
        self.control
    }
    pub fn function(self) -> u8 {
        self.function
    }
    /// Header octets: 4 for a response (with IIN), otherwise 2.
    pub fn length(self) -> usize {
        self.length
    }
    pub fn sequence(self) -> u8 {
        self.control & 15
    }
    pub fn first(self) -> bool {
        self.control & 0x80 != 0
    }
    pub fn final_fragment(self) -> bool {
        self.control & 0x40 != 0
    }
    pub fn confirm_requested(self) -> bool {
        self.control & 0x20 != 0
    }
    pub fn unsolicited(self) -> bool {
        self.control & 0x10 != 0
    }
}

/// Byte-derived header validation, without requiring a whole application message.
/// This is also used for correlation: UNS is a separate sequence namespace.
pub fn header(raw: &EvidenceBytes) -> Result<Header> {
    if !raw.validate() {
        return Err(fail(ErrorCode::Invariant, 0, "dnp3_workflow_provenance"));
    }
    let b = raw.data();
    need(b, 0, 2, "dnp3_workflow_header_truncated")?;
    let code = FunctionCode::from_wire(b[1]);
    let h = Header {
        control: b[0],
        function: b[1],
        length: if code.is_response() { 4 } else { 2 },
    };
    need(b, 0, h.length, "dnp3_workflow_iin_truncated")?;
    if code.is_authentication() {
        return Err(fail(
            ErrorCode::UnsupportedTransport,
            1,
            "dnp3_authentication_workflow_opaque",
        ));
    }
    if matches!(code, FunctionCode::Unknown(_)) {
        return Err(fail(
            ErrorCode::UnsupportedTransport,
            1,
            "dnp3_reserved_application_function",
        ));
    }
    let unsolicited_response = code == FunctionCode::UnsolicitedResponse;
    if (unsolicited_response && !h.unsolicited())
        || (code != FunctionCode::Confirm && !unsolicited_response && h.unsolicited())
        || (!code.is_response() && h.confirm_requested())
    {
        return Err(fail(
            ErrorCode::ProtocolFraming,
            0,
            "dnp3_application_control_function_conflict",
        ));
    }
    if code.is_header_only() && (b.len() != 2 || !h.first() || !h.final_fragment()) {
        return Err(fail(
            ErrorCode::ProtocolFraming,
            0,
            "dnp3_header_only_workflow_shape",
        ));
    }
    Ok(h)
}

/// The workflow record kind of each function in the reviewed subset. Every other
/// function, including ACTIVATE_CONFIG (31), is outside the subset.
fn workflow_kind(code: FunctionCode) -> Option<&'static str> {
    use FunctionCode as F;
    Some(match code {
        F::Confirm => "confirm",
        F::Read => "read_scan",
        F::Write => "non_secure_write",
        F::Select | F::Operate | F::DirectOperate | F::DirectOperateNoResponse => {
            "control_request_observed"
        }
        F::OpenFile | F::CloseFile | F::DeleteFile | F::GetFileInfo | F::AbortFile => {
            "file_control"
        }
        F::EnableUnsolicited => "enable_unsolicited_classes",
        F::DisableUnsolicited => "disable_unsolicited_classes",
        F::ImmediateFreeze
        | F::ImmediateFreezeNoResponse
        | F::FreezeClear
        | F::FreezeClearNoResponse => "freeze_request",
        F::AssignClass => "assign_class",
        F::DelayMeasure => "delay_measure_request",
        F::RecordCurrentTime => "record_current_time_request",
        F::Response => "solicited_response",
        F::UnsolicitedResponse => "unsolicited_response",
        _ => return None,
    })
}

fn append_objects(out: &mut Report<'_>, objects: &Report<'_>, offset: usize) -> Result<()> {
    // The original parser owns qualifier/layout interpretation. Only translate
    // validated ranges into the parent APDU, retaining bit and basis metadata.
    for record in objects.records() {
        let mut fields = record.fields.clone();
        for field in &mut fields {
            field.range = field.range.start + offset..field.range.end + offset;
        }
        out.add(Record::new(
            record.kind,
            record.range.start + offset..record.range.end + offset,
            fields,
        ))?;
        if record.kind == "object_header" {
            let at = record.range.start;
            let b = objects.source().data();
            let (g, v) = (b[at], b[at + 1]);
            let kind = if g == 60 && (1..=4).contains(&v) {
                "class_selector"
            } else if matches!(g, 2 | 4 | 11 | 13 | 22 | 23 | 32 | 33 | 42 | 43 | 111) {
                "event_object_header"
            } else if matches!(g, 50..=52) {
                "time_object_header"
            } else {
                continue;
            };
            let mut fields = vec![
                Field::new(
                    "group",
                    Value::Unsigned(g.into()),
                    at + offset..at + offset + 1,
                ),
                Field::new(
                    "variation",
                    Value::Unsigned(v.into()),
                    at + offset + 1..at + offset + 2,
                ),
            ];
            if kind == "class_selector" {
                fields.push(Field::derived(
                    "class",
                    u64::from(v - 1),
                    at + offset + 1..at + offset + 2,
                    "group_60_variation_selects_class_not_observed_event_count",
                ));
            }
            out.add(Record::new(kind, at + offset..at + offset + 3, fields))?;
        }
    }
    let consumed = offset + objects.consumed();
    if objects.status() != Status::DecodedSubset {
        let code = match objects.status() {
            Status::Incomplete => ErrorCode::Truncated,
            Status::Unsupported => ErrorCode::UnsupportedTransport,
            Status::Limited => ErrorCode::LimitExceeded,
            _ => ErrorCode::ProtocolFraming,
        };
        let field = objects
            .issues()
            .last()
            .map_or("dnp3_object_subset_stopped", |i| i.code);
        out.stop(fail(code, consumed, field), consumed);
    } else {
        out.advance(consumed);
    }
    // Preserve every decoder diagnostic with its original range translated to
    // the APDU. A bounded duplicate terminal note is preferable to losing a
    // preceding warning; warn() makes diagnostic exhaustion explicitly limited.
    for issue in objects.issues() {
        out.warn(
            issue.code,
            issue.range.start + offset..issue.range.end + offset,
        );
    }
    Ok(())
}

/// Decode ONE complete APDU as workflow evidence. Non-final/orphan application
/// fragments explicitly remain incomplete; use the root message assembly for
/// object completion across fragments, never concatenate unverified regions here.
pub fn application(raw: &EvidenceBytes, limits: Limits) -> Result<Report<'_>> {
    let mut out = Report::new(raw, "dnp3", "application_workflow", limits.clone())?;
    let result = (|| -> Result<()> {
        let h = header(raw)?;
        let mut fields = vec![
            Field::new("raw_control", Value::Unsigned(h.control.into()), 0..1),
            Field::new("function", Value::Unsigned(h.function.into()), 1..2),
            Field::derived(
                "sequence",
                h.sequence().into(),
                0..1,
                "low_four_application_control_bits",
            ),
            Field::bit_field("first", h.first(), 0, 7),
            Field::bit_field("final", h.final_fragment(), 0, 6),
            Field::bit_field("confirmation_requested", h.confirm_requested(), 0, 5),
            Field::bit_field("unsolicited_namespace", h.unsolicited(), 0, 4),
        ];
        if h.length == 4 {
            fields.push(Field::new(
                "iin",
                Value::Unsigned(uint(raw.data(), 2, 2, true)),
                2..4,
            ));
        }
        for field in &mut fields {
            if field.bit.is_some() {
                field.basis = "dnp3_application_control_bit_lsb_zero";
            }
        }
        out.add(Record::new("application_header", 0..h.length, fields))?;
        if !h.first() || !h.final_fragment() {
            out.stop(
                fail(
                    ErrorCode::Truncated,
                    h.length,
                    "dnp3_workflow_requires_complete_message",
                ),
                h.length,
            );
            return Ok(());
        }
        let Some(kind) = workflow_kind(FunctionCode::from_wire(h.function)) else {
            return Err(fail(
                ErrorCode::UnsupportedTransport,
                h.length,
                "dnp3_workflow_outside_subset",
            ));
        };
        let context = (!FunctionCode::from_wire(h.function).is_header_only())
            .then(|| super::objects::Context::from_function(h.function));
        out.add(Record::new(
            kind,
            0..h.length,
            vec![Field::new(
                "function",
                Value::Unsigned(h.function.into()),
                1..2,
            )],
        ))?;
        if let Some(context) = context {
            let objects = raw.slice(h.length..raw.len())?;
            let decoded = super::objects::decode(&objects, context, limits)?;
            append_objects(&mut out, &decoded, h.length)?;
        } else {
            out.advance(h.length);
        }
        Ok(())
    })();
    if let Err(e) = result {
        let at = usize::try_from(e.offset).unwrap_or(0).min(raw.len());
        out.stop(e, at);
    }
    Ok(out)
}

fn charge(work: &mut usize, amount: usize, limit: usize) -> Result<()> {
    *work = work
        .checked_add(amount)
        .filter(|n| *n <= limit)
        .ok_or_else(|| crate::Error::limit("dnp3_correlation_work"))?;
    Ok(())
}

/// Whether one complete message travelled in the request direction (`true`:
/// request or confirm) or the response direction (`false`), for pairing.
///
/// The message, its fragments and their link frames were built by the decoder
/// (AD-5), so nothing is re-parsed. What this checks are the pairing rules: the
/// message is complete, both addresses are individual, its class is known and
/// every fragment's link DIR agrees with that class, every fragment passes
/// [`fragment_witness`], and all fragments share one capture. Work is charged
/// across the caller's entire query. This proves only a captured
/// identifier/direction relation, not endpoint state.
pub fn message_direction(
    result: &Dnp3Result,
    message: usize,
    limits: &crate::Limits,
    work: &mut usize,
) -> Result<bool> {
    let mismatch = || fail(ErrorCode::Invariant, 0, "dnp3_pairing_witness_mismatch");
    let message = result.messages().get(message).ok_or_else(mismatch)?;
    if !message.complete() || message.fragments().is_empty() {
        return Err(fail(
            ErrorCode::Truncated,
            0,
            "dnp3_pairing_incomplete_message",
        ));
    }
    if address_kind(message.source()) != "individual"
        || address_kind(message.destination()) != "individual"
    {
        return Err(fail(
            ErrorCode::UnsupportedTransport,
            0,
            "dnp3_pairing_non_individual_address",
        ));
    }
    let direction = match message.class() {
        MessageClass::Request | MessageClass::Confirm => true,
        MessageClass::Response | MessageClass::Unsolicited => false,
        MessageClass::Unknown => return Err(mismatch()),
    };
    let mut objects = 0usize;
    let mut capture = None;
    for &index in message.fragments() {
        charge(work, 1, limits.max_correlation_checks)?;
        let witness = fragment_witness(result, index, limits, work)?;
        let observed_capture = witness.packets[0].capture;
        if witness.link_direction != direction || capture.is_some_and(|c| c != observed_capture) {
            return Err(mismatch());
        }
        capture = Some(observed_capture);
        charge(work, witness.links.len(), limits.max_correlation_checks)?;
        // The assembled object bytes must fit the caller's budget, which can be
        // smaller than the one the stream was decoded with.
        objects = objects
            .checked_add(result.fragments()[index].objects().len())
            .filter(|n| *n <= limits.max_application_bytes)
            .ok_or_else(|| crate::Error::limit("evidence_bytes"))?;
    }
    charge(work, message.objects().len(), limits.max_correlation_checks)?;
    charge(
        work,
        message.objects().spans().len(),
        limits.max_correlation_checks,
    )?;
    charge(work, message.packets().len(), limits.max_correlation_checks)?;
    Ok(direction)
}

/// A CRC-checked link-frame dependency of one application fragment. Only
/// headers are copied here; the original frame remains in `Dnp3Result`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FragmentLinkWitness {
    frame: usize,
    control: u8,
    header: EvidenceBytes,
    transport_control: u8,
    transport_header: EvidenceBytes,
    frame_length: usize,
    frame_sha256: [u8; 32],
}
impl FragmentLinkWitness {
    /// Index of the frame in [`Dnp3Result::frames`].
    pub fn frame(&self) -> usize {
        self.frame
    }
    pub fn control(&self) -> u8 {
        self.control
    }
    /// The ten-octet link header, including its CRC.
    pub fn header(&self) -> &EvidenceBytes {
        &self.header
    }
    pub fn transport_control(&self) -> u8 {
        self.transport_control
    }
    pub fn transport_header(&self) -> &EvidenceBytes {
        &self.transport_header
    }
    pub fn frame_length(&self) -> usize {
        self.frame_length
    }
    pub fn frame_sha256(&self) -> [u8; 32] {
        self.frame_sha256
    }
}

/// Fragment identifiers, not a claim of receipt or device effects.
/// `header_bytes` includes IIN on responses. All ranges are local to each
/// EvidenceBytes value, with exact packet-relative source spans.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FragmentWitness {
    source: u16,
    destination: u16,
    link_direction: bool,
    header: Header,
    header_bytes: EvidenceBytes,
    packets: Vec<crate::provenance::PacketId>,
    links: Vec<FragmentLinkWitness>,
}
impl FragmentWitness {
    pub fn source(&self) -> u16 {
        self.source
    }
    pub fn destination(&self) -> u16 {
        self.destination
    }
    /// The observed link DIR bit; no role-to-DIR mapping is assumed.
    pub fn link_direction(&self) -> bool {
        self.link_direction
    }
    pub fn header(&self) -> Header {
        self.header
    }
    pub fn header_bytes(&self) -> &EvidenceBytes {
        &self.header_bytes
    }
    /// Every packet of every link frame, sorted; never empty.
    pub fn packets(&self) -> &[crate::provenance::PacketId] {
        &self.packets
    }
    pub fn links(&self) -> &[FragmentLinkWitness] {
        &self.links
    }
}

/// The confirmation identifiers of ONE transport-complete application fragment,
/// even when its application message is incomplete or absent. Object bytes are
/// not decoded and message metadata is not consulted. Flow identity and capture
/// direction are supplied by the caller, not derived from ports, timestamps or
/// DNP3 endpoint state.
///
/// The fragment and its link frames were built by the decoder (AD-5); they are
/// not re-parsed. A fragment is refused when its header is outside the workflow
/// subset ([`header`], ACTIVATE_CONFIG), either address is not individual, or its
/// link frames come from more than one capture. Work is charged before
/// traversal/copying across the caller's query. Unlike [`message_direction`],
/// this returns the observed DIR bit without assuming a role-to-DIR mapping. A
/// confirmation candidate must compare both DIRs.
pub fn fragment_witness(
    result: &Dnp3Result,
    fragment: usize,
    limits: &crate::Limits,
    work: &mut usize,
) -> Result<FragmentWitness> {
    let mismatch = || fail(ErrorCode::Invariant, 0, "dnp3_fragment_witness_mismatch");
    let fragment = result.fragments().get(fragment).ok_or_else(mismatch)?;
    let raw = fragment.raw();
    charge(work, 1, limits.max_correlation_checks)?;
    charge(work, raw.len(), limits.max_correlation_checks)?;
    charge(work, raw.spans().len(), limits.max_correlation_checks)?;
    charge(
        work,
        fragment.objects().len(),
        limits.max_correlation_checks,
    )?;
    charge(
        work,
        fragment.objects().spans().len(),
        limits.max_correlation_checks,
    )?;
    if raw.len() > limits.max_application_bytes {
        return Err(crate::Error::limit("dnp3_fragment_witness_bytes"));
    }
    let h = header(raw)?;
    if FunctionCode::from_wire(h.function) == FunctionCode::ActivateConfiguration {
        return Err(fail(
            ErrorCode::UnsupportedTransport,
            1,
            "dnp3_workflow_outside_subset",
        ));
    }
    if address_kind(fragment.source()) != "individual"
        || address_kind(fragment.destination()) != "individual"
    {
        return Err(fail(
            ErrorCode::UnsupportedTransport,
            0,
            "dnp3_confirmation_non_individual_address",
        ));
    }
    let capture = raw.spans().first().ok_or_else(mismatch)?.packet.capture;
    let mut packets = Vec::new();
    let mut links = Vec::new();
    for &index in fragment.frames() {
        charge(work, 1, limits.max_correlation_checks)?;
        let frame = &result.frames()[index];
        charge(work, frame.raw().len(), limits.max_correlation_checks)?;
        charge(
            work,
            frame.raw().spans().len(),
            limits.max_correlation_checks,
        )?;
        charge(work, frame.user_data().len(), limits.max_correlation_checks)?;
        charge(
            work,
            frame.user_data().spans().len(),
            limits.max_correlation_checks,
        )?;
        // One stream can join packets of several captures; a witness cannot.
        if frame
            .raw()
            .spans()
            .iter()
            .any(|s| s.packet.capture != capture)
        {
            return Err(mismatch());
        }
        packets.extend(frame.raw().packets());
        links.push(FragmentLinkWitness {
            frame: index,
            control: frame.control(),
            header: frame.raw().slice(0..10)?,
            transport_control: frame.user_data().data()[0],
            transport_header: frame.user_data().slice(0..1)?,
            frame_length: frame.raw().len(),
            frame_sha256: crate::sha256::digest(frame.raw().data()),
        });
    }
    packets.sort();
    packets.dedup();
    let first = fragment.frames().first().ok_or_else(mismatch)?;
    Ok(FragmentWitness {
        source: fragment.source(),
        destination: fragment.destination(),
        link_direction: result.frames()[*first].link_control().direction,
        header: h,
        header_bytes: raw.slice(0..h.length)?,
        packets,
        links,
    })
}
