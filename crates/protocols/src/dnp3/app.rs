//! DNP3 application layer: the function-code table, message classes, one
//! fragment's header and the assembly of fragments into messages.
use super::link::le16;
use super::{issue, Dnp3Result};
use crate::provenance::{EvidenceBytes, PacketId};
use crate::{Error, ErrorCode, Limits, Result};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum MessageClass {
    Request,
    Response,
    Unsolicited,
    Confirm,
    Unknown,
}
/// Application function codes: the one table for this crate. IEEE 1815-2012
/// Table 4-1 defines 0x00--0x21 and 0x81--0x83; every other value is reserved and
/// decodes as [`FunctionCode::Unknown`]. Function 31 (0x1F) is ACTIVATE_CONFIG,
/// a request (cross-checked against the Step Function I/O `FunctionCode` listing
/// cited in `docs/SOURCES.md`); the workflow subset leaves it unsupported.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FunctionCode {
    Confirm,
    Read,
    Write,
    Select,
    Operate,
    DirectOperate,
    DirectOperateNoResponse,
    ImmediateFreeze,
    ImmediateFreezeNoResponse,
    FreezeClear,
    FreezeClearNoResponse,
    FreezeAtTime,
    FreezeAtTimeNoResponse,
    ColdRestart,
    WarmRestart,
    InitializeData,
    InitializeApplication,
    StartApplication,
    StopApplication,
    SaveConfiguration,
    EnableUnsolicited,
    DisableUnsolicited,
    AssignClass,
    DelayMeasure,
    RecordCurrentTime,
    OpenFile,
    CloseFile,
    DeleteFile,
    GetFileInfo,
    AuthenticateFile,
    AbortFile,
    ActivateConfiguration,
    AuthRequest,
    AuthRequestNoAck,
    Response,
    UnsolicitedResponse,
    AuthResponse,
    Unknown(u8),
}

/// Wire value, function and output name of every defined function code.
const FUNCTIONS: [(u8, FunctionCode, &str); 37] = [
    (0x00, FunctionCode::Confirm, "confirm"),
    (0x01, FunctionCode::Read, "read"),
    (0x02, FunctionCode::Write, "write"),
    (0x03, FunctionCode::Select, "select"),
    (0x04, FunctionCode::Operate, "operate"),
    (0x05, FunctionCode::DirectOperate, "direct_operate"),
    (
        0x06,
        FunctionCode::DirectOperateNoResponse,
        "direct_operate_no_response",
    ),
    (0x07, FunctionCode::ImmediateFreeze, "immediate_freeze"),
    (
        0x08,
        FunctionCode::ImmediateFreezeNoResponse,
        "immediate_freeze_no_response",
    ),
    (0x09, FunctionCode::FreezeClear, "freeze_clear"),
    (
        0x0a,
        FunctionCode::FreezeClearNoResponse,
        "freeze_clear_no_response",
    ),
    (0x0b, FunctionCode::FreezeAtTime, "freeze_at_time"),
    (
        0x0c,
        FunctionCode::FreezeAtTimeNoResponse,
        "freeze_at_time_no_response",
    ),
    (0x0d, FunctionCode::ColdRestart, "cold_restart"),
    (0x0e, FunctionCode::WarmRestart, "warm_restart"),
    (0x0f, FunctionCode::InitializeData, "initialize_data"),
    (
        0x10,
        FunctionCode::InitializeApplication,
        "initialize_application",
    ),
    (0x11, FunctionCode::StartApplication, "start_application"),
    (0x12, FunctionCode::StopApplication, "stop_application"),
    (0x13, FunctionCode::SaveConfiguration, "save_configuration"),
    (0x14, FunctionCode::EnableUnsolicited, "enable_unsolicited"),
    (
        0x15,
        FunctionCode::DisableUnsolicited,
        "disable_unsolicited",
    ),
    (0x16, FunctionCode::AssignClass, "assign_class"),
    (0x17, FunctionCode::DelayMeasure, "delay_measure"),
    (0x18, FunctionCode::RecordCurrentTime, "record_current_time"),
    (0x19, FunctionCode::OpenFile, "open_file"),
    (0x1a, FunctionCode::CloseFile, "close_file"),
    (0x1b, FunctionCode::DeleteFile, "delete_file"),
    (0x1c, FunctionCode::GetFileInfo, "get_file_info"),
    (0x1d, FunctionCode::AuthenticateFile, "authenticate_file"),
    (0x1e, FunctionCode::AbortFile, "abort_file"),
    (
        0x1f,
        FunctionCode::ActivateConfiguration,
        "activate_configuration",
    ),
    (0x20, FunctionCode::AuthRequest, "auth_request"),
    (0x21, FunctionCode::AuthRequestNoAck, "auth_request_no_ack"),
    (0x81, FunctionCode::Response, "response"),
    (
        0x82,
        FunctionCode::UnsolicitedResponse,
        "unsolicited_response",
    ),
    (0x83, FunctionCode::AuthResponse, "auth_response"),
];

impl FunctionCode {
    pub fn from_wire(function: u8) -> Self {
        FUNCTIONS
            .iter()
            .find(|(wire, ..)| *wire == function)
            .map_or(Self::Unknown(function), |(_, code, _)| *code)
    }
    pub fn to_wire(self) -> u8 {
        match self {
            Self::Unknown(wire) => wire,
            known => FUNCTIONS
                .iter()
                .find(|(_, code, _)| *code == known)
                .map_or(0, |(wire, ..)| *wire),
        }
    }
    pub fn as_str(self) -> &'static str {
        FUNCTIONS
            .iter()
            .find(|(_, code, _)| *code == self)
            .map_or("unknown", |(.., name)| name)
    }
    /// Master-to-outstation request functions 0x01--0x1F, including
    /// ACTIVATE_CONFIG (31). The authentication requests 0x20/0x21 are not.
    pub fn is_request(self) -> bool {
        matches!(self.to_wire(), 0x01..=0x1f)
    }
    /// The response functions 0x81--0x83, whose header carries IIN.
    pub fn is_response(self) -> bool {
        matches!(
            self,
            Self::Response | Self::UnsolicitedResponse | Self::AuthResponse
        )
    }
    /// Secure-authentication functions; their bodies stay opaque.
    pub fn is_authentication(self) -> bool {
        matches!(
            self,
            Self::AuthenticateFile
                | Self::AuthRequest
                | Self::AuthRequestNoAck
                | Self::AuthResponse
        )
    }
    /// Requests whose function code itself says no response follows.
    pub fn suppresses_response(self) -> bool {
        matches!(
            self,
            Self::DirectOperateNoResponse
                | Self::ImmediateFreezeNoResponse
                | Self::FreezeClearNoResponse
                | Self::FreezeAtTimeNoResponse
        )
    }
    /// Functions whose complete APDU is the two-octet header alone.
    pub fn is_header_only(self) -> bool {
        matches!(
            self,
            Self::Confirm | Self::DelayMeasure | Self::RecordCurrentTime
        )
    }
    /// The reassembly class of a fragment with this function and UNS bit. A
    /// solicited/unsolicited mismatch, an authentication function and a
    /// reserved code are [`MessageClass::Unknown`].
    pub fn class(self, unsolicited: bool) -> MessageClass {
        match self {
            Self::Confirm => MessageClass::Confirm,
            code if code.is_request() && !unsolicited => MessageClass::Request,
            Self::Response if !unsolicited => MessageClass::Response,
            Self::UnsolicitedResponse if unsolicited => MessageClass::Unsolicited,
            _ => MessageClass::Unknown,
        }
    }
}
pub fn function_code(function: u8) -> FunctionCode {
    FunctionCode::from_wire(function)
}
impl MessageClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Response => "response",
            Self::Unsolicited => "unsolicited",
            Self::Confirm => "confirm",
            Self::Unknown => "unknown",
        }
    }
}
/// One transport-complete application fragment. The header fields are read
/// from `raw`, `objects` is `raw` after the header and `frames` index the link
/// frames that carried it in the same [`Dnp3Result`]; only the decoder builds it.
#[derive(Clone, Debug)]
pub struct ApplicationFragment {
    source: u16,
    destination: u16,
    control: u8,
    function: u8,
    sequence: u8,
    class: MessageClass,
    iin: Option<u16>,
    first: bool,
    final_fragment: bool,
    confirmation_requested: bool,
    frames: Vec<usize>,
    raw: EvidenceBytes,
    objects: EvidenceBytes,
}
impl ApplicationFragment {
    pub fn source(&self) -> u16 {
        self.source
    }
    pub fn destination(&self) -> u16 {
        self.destination
    }
    pub fn control(&self) -> u8 {
        self.control
    }
    pub fn function(&self) -> u8 {
        self.function
    }
    pub fn sequence(&self) -> u8 {
        self.sequence
    }
    pub fn class(&self) -> MessageClass {
        self.class
    }
    pub fn iin(&self) -> Option<u16> {
        self.iin
    }
    pub fn first(&self) -> bool {
        self.first
    }
    pub fn final_fragment(&self) -> bool {
        self.final_fragment
    }
    pub fn confirmation_requested(&self) -> bool {
        self.confirmation_requested
    }
    pub fn frames(&self) -> &[usize] {
        &self.frames
    }
    pub fn raw(&self) -> &EvidenceBytes {
        &self.raw
    }
    pub fn objects(&self) -> &EvidenceBytes {
        &self.objects
    }
}

/// Fragments of one address pair and class joined in FIR..FIN sequence order.
/// `objects` concatenates their object bytes and `packets` lists every packet
/// of every link frame involved; only the decoder builds it.
#[derive(Clone, Debug)]
pub struct ApplicationMessage {
    source: u16,
    destination: u16,
    function: u8,
    first_sequence: u8,
    class: MessageClass,
    complete: bool,
    fragments: Vec<usize>,
    packets: Vec<PacketId>,
    objects: EvidenceBytes,
}
impl ApplicationMessage {
    pub fn source(&self) -> u16 {
        self.source
    }
    pub fn destination(&self) -> u16 {
        self.destination
    }
    pub fn function(&self) -> u8 {
        self.function
    }
    pub fn first_sequence(&self) -> u8 {
        self.first_sequence
    }
    pub fn class(&self) -> MessageClass {
        self.class
    }
    pub fn complete(&self) -> bool {
        self.complete
    }
    pub fn fragments(&self) -> &[usize] {
        &self.fragments
    }
    pub fn packets(&self) -> &[PacketId] {
        &self.packets
    }
    pub fn objects(&self) -> &EvidenceBytes {
        &self.objects
    }
}

pub(super) fn app_fragment(
    bytes: EvidenceBytes,
    source: u16,
    destination: u16,
    frames: Vec<usize>,
) -> Result<ApplicationFragment> {
    let raw = bytes.data();
    if raw.len() < 2 {
        return Err(Error::new(
            ErrorCode::Truncated,
            0,
            "dnp3_application",
            "missing application control/function",
        ));
    }
    let control = raw[0];
    let function = raw[1];
    let code = FunctionCode::from_wire(function);
    let class = code.class(control & 0x10 != 0);
    // Reassembly separates IIN only for solicited and unsolicited responses. An
    // authentication response is class Unknown; its body stays one opaque region.
    let response = matches!(
        code,
        FunctionCode::Response | FunctionCode::UnsolicitedResponse
    );
    let header = if response { 4 } else { 2 };
    if raw.len() < header {
        return Err(Error::new(
            ErrorCode::Truncated,
            0,
            "dnp3_iin",
            "response is missing IIN",
        ));
    }
    let iin = if response {
        Some(le16(&raw[2..4]))
    } else {
        None
    };
    let objects = bytes.slice(header..bytes.len())?;
    Ok(ApplicationFragment {
        source,
        destination,
        control,
        function,
        sequence: control & 15,
        class,
        iin,
        first: control & 0x80 != 0,
        final_fragment: control & 0x40 != 0,
        confirmation_requested: control & 0x20 != 0,
        frames,
        raw: bytes,
        objects,
    })
}

struct Assembly {
    direction: bool,
    source: u16,
    destination: u16,
    function: u8,
    first_sequence: u8,
    last_sequence: u8,
    class: MessageClass,
    fragments: Vec<usize>,
    objects: EvidenceBytes,
    packets: Vec<PacketId>,
}

const CLASSES: [MessageClass; 5] = [
    MessageClass::Request,
    MessageClass::Response,
    MessageClass::Unsolicited,
    MessageClass::Confirm,
    MessageClass::Unknown,
];

fn emit(out: &mut Dnp3Result, app: Assembly, complete: bool, limits: &Limits) -> Result<()> {
    if out.messages.len() >= limits.max_protocol_messages {
        return Err(Error::limit("dnp3_messages"));
    }
    let mut packets = app.packets;
    packets.sort();
    packets.dedup();
    out.messages.push(ApplicationMessage {
        source: app.source,
        destination: app.destination,
        function: app.function,
        first_sequence: app.first_sequence,
        class: app.class,
        complete,
        fragments: app.fragments,
        packets,
        objects: app.objects,
    });
    Ok(())
}

/// Application-layer assembly of multi-fragment messages, keyed by link
/// addresses and message class. Each class has its own sequence namespace.
#[derive(Default)]
pub(super) struct Applications {
    pending: BTreeMap<(u16, u16, MessageClass), Assembly>,
}

impl Applications {
    pub(super) fn direction_changed(&self, key: (u16, u16), direction: bool) -> bool {
        CLASSES.iter().any(|class| {
            self.pending
                .get(&(key.0, key.1, *class))
                .is_some_and(|p| p.direction != direction)
        })
    }

    /// A discontinuity in one addressed transport cannot authorize joining older
    /// application fragments to later ones. Other address pairs remain independent.
    pub(super) fn interrupt(
        &mut self,
        out: &mut Dnp3Result,
        key: (u16, u16),
        limits: &Limits,
    ) -> Result<()> {
        for class in CLASSES {
            let key = (key.0, key.1, class);
            if let Some(pending) = self.pending.remove(&key) {
                emit(out, pending, false, limits)?;
            }
        }
        Ok(())
    }

    /// Emit every pending message as incomplete.
    pub(super) fn interrupt_all(&mut self, out: &mut Dnp3Result, limits: &Limits) -> Result<()> {
        for (_, pending) in std::mem::take(&mut self.pending) {
            emit(out, pending, false, limits)?;
        }
        Ok(())
    }

    pub(super) fn finish(mut self, out: &mut Dnp3Result, limits: &Limits) -> Result<()> {
        self.interrupt_all(out, limits)
    }

    /// Record one transport-complete fragment and continue, complete or
    /// interrupt the message it belongs to.
    pub(super) fn push(
        &mut self,
        out: &mut Dnp3Result,
        frag: ApplicationFragment,
        direction: bool,
        at: i64,
        limits: &Limits,
    ) -> Result<()> {
        if out.fragments.len() >= limits.max_protocol_messages {
            return Err(Error::limit("dnp3_fragments"));
        }
        let frag_id = out.fragments.len();
        let app_key = (frag.source, frag.destination, frag.class);
        let mut packets = Vec::new();
        for i in &frag.frames {
            packets.extend(out.frames[*i].raw().packets());
        }
        packets.sort();
        packets.dedup();
        if frag.class == MessageClass::Unknown {
            issue(
                out,
                "unsupported_or_inconsistent_dnp3_application_function",
                packets.clone(),
                at,
                limits,
            )?;
        }
        let mut completion = None;
        if frag.first {
            if let Some(old) = self.pending.remove(&app_key) {
                emit(out, old, false, limits)?;
            }
            self.pending.insert(
                app_key,
                Assembly {
                    direction,
                    source: frag.source,
                    destination: frag.destination,
                    function: frag.function,
                    first_sequence: frag.sequence,
                    last_sequence: frag.sequence,
                    class: frag.class,
                    fragments: vec![frag_id],
                    objects: frag.objects.clone(),
                    packets: packets.clone(),
                },
            );
        } else if let Some(previous) = self.pending.get_mut(&app_key) {
            if frag.sequence == ((previous.last_sequence + 1) & 15)
                && frag.function == previous.function
            {
                previous.last_sequence = frag.sequence;
                previous.fragments.push(frag_id);
                previous.packets.extend(packets.clone());
                previous
                    .objects
                    .append(&frag.objects, limits.max_application_bytes)?;
            } else {
                completion = self.pending.remove(&app_key);
                issue(
                    out,
                    "dnp3_application_sequence_gap_or_conflict",
                    packets.clone(),
                    at,
                    limits,
                )?;
            }
        } else {
            issue(
                out,
                "orphan_dnp3_application_fragment",
                packets.clone(),
                at,
                limits,
            )?;
        }
        if let Some(old) = completion {
            emit(out, old, false, limits)?;
        }
        let final_fragment = frag.final_fragment;
        out.fragments.push(frag);
        if final_fragment {
            if let Some(done) = self.pending.remove(&app_key) {
                emit(out, done, true, limits)?;
            }
        }
        Ok(())
    }
}
