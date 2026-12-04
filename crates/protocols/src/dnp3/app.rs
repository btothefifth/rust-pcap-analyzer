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
impl FunctionCode {
    pub fn from_wire(function: u8) -> Self {
        match function {
            0x00 => Self::Confirm,
            0x01 => Self::Read,
            0x02 => Self::Write,
            0x03 => Self::Select,
            0x04 => Self::Operate,
            0x05 => Self::DirectOperate,
            0x06 => Self::DirectOperateNoResponse,
            0x07 => Self::ImmediateFreeze,
            0x08 => Self::ImmediateFreezeNoResponse,
            0x09 => Self::FreezeClear,
            0x0a => Self::FreezeClearNoResponse,
            0x0b => Self::FreezeAtTime,
            0x0c => Self::FreezeAtTimeNoResponse,
            0x0d => Self::ColdRestart,
            0x0e => Self::WarmRestart,
            0x0f => Self::InitializeData,
            0x10 => Self::InitializeApplication,
            0x11 => Self::StartApplication,
            0x12 => Self::StopApplication,
            0x13 => Self::SaveConfiguration,
            0x14 => Self::EnableUnsolicited,
            0x15 => Self::DisableUnsolicited,
            0x16 => Self::AssignClass,
            0x17 => Self::DelayMeasure,
            0x18 => Self::RecordCurrentTime,
            0x19 => Self::OpenFile,
            0x1a => Self::CloseFile,
            0x1b => Self::DeleteFile,
            0x1c => Self::GetFileInfo,
            0x1d => Self::AuthenticateFile,
            0x1e => Self::AbortFile,
            0x1f => Self::ActivateConfiguration,
            0x20 => Self::AuthRequest,
            0x21 => Self::AuthRequestNoAck,
            0x81 => Self::Response,
            0x82 => Self::UnsolicitedResponse,
            0x83 => Self::AuthResponse,
            other => Self::Unknown(other),
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Confirm => "confirm",
            Self::Read => "read",
            Self::Write => "write",
            Self::Select => "select",
            Self::Operate => "operate",
            Self::DirectOperate => "direct_operate",
            Self::DirectOperateNoResponse => "direct_operate_no_response",
            Self::ImmediateFreeze => "immediate_freeze",
            Self::ImmediateFreezeNoResponse => "immediate_freeze_no_response",
            Self::FreezeClear => "freeze_clear",
            Self::FreezeClearNoResponse => "freeze_clear_no_response",
            Self::FreezeAtTime => "freeze_at_time",
            Self::FreezeAtTimeNoResponse => "freeze_at_time_no_response",
            Self::ColdRestart => "cold_restart",
            Self::WarmRestart => "warm_restart",
            Self::InitializeData => "initialize_data",
            Self::InitializeApplication => "initialize_application",
            Self::StartApplication => "start_application",
            Self::StopApplication => "stop_application",
            Self::SaveConfiguration => "save_configuration",
            Self::EnableUnsolicited => "enable_unsolicited",
            Self::DisableUnsolicited => "disable_unsolicited",
            Self::AssignClass => "assign_class",
            Self::DelayMeasure => "delay_measure",
            Self::RecordCurrentTime => "record_current_time",
            Self::OpenFile => "open_file",
            Self::CloseFile => "close_file",
            Self::DeleteFile => "delete_file",
            Self::GetFileInfo => "get_file_info",
            Self::AuthenticateFile => "authenticate_file",
            Self::AbortFile => "abort_file",
            Self::ActivateConfiguration => "activate_configuration",
            Self::AuthRequest => "auth_request",
            Self::AuthRequestNoAck => "auth_request_no_ack",
            Self::Response => "response",
            Self::UnsolicitedResponse => "unsolicited_response",
            Self::AuthResponse => "auth_response",
            Self::Unknown(_) => "unknown",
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
#[derive(Clone, Debug)]
pub struct ApplicationFragment {
    pub source: u16,
    pub destination: u16,
    pub control: u8,
    pub function: u8,
    pub sequence: u8,
    pub class: MessageClass,
    pub iin: Option<u16>,
    pub first: bool,
    pub final_fragment: bool,
    pub confirmation_requested: bool,
    pub frames: Vec<usize>,
    pub raw: EvidenceBytes,
    pub objects: EvidenceBytes,
}
#[derive(Clone, Debug)]
pub struct ApplicationMessage {
    pub source: u16,
    pub destination: u16,
    pub function: u8,
    pub first_sequence: u8,
    pub class: MessageClass,
    pub complete: bool,
    pub fragments: Vec<usize>,
    pub packets: Vec<PacketId>,
    pub objects: EvidenceBytes,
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
    let unsolicited = control & 0x10 != 0;
    let class = match function {
        0 => MessageClass::Confirm,
        1..=31 if !unsolicited => MessageClass::Request,
        0x81 if !unsolicited => MessageClass::Response,
        0x82 if unsolicited => MessageClass::Unsolicited,
        _ => MessageClass::Unknown,
    };
    let response = [0x81, 0x82].contains(&function);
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
    pub fn direction_changed(&self, key: (u16, u16), direction: bool) -> bool {
        CLASSES.iter().any(|class| {
            self.pending
                .get(&(key.0, key.1, *class))
                .is_some_and(|p| p.direction != direction)
        })
    }

    /// A discontinuity in one addressed transport cannot authorize joining older
    /// application fragments to later ones. Other address pairs remain independent.
    pub fn interrupt(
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
    pub fn interrupt_all(&mut self, out: &mut Dnp3Result, limits: &Limits) -> Result<()> {
        for (_, pending) in std::mem::take(&mut self.pending) {
            emit(out, pending, false, limits)?;
        }
        Ok(())
    }

    pub fn finish(mut self, out: &mut Dnp3Result, limits: &Limits) -> Result<()> {
        self.interrupt_all(out, limits)
    }

    /// Record one transport-complete fragment and continue, complete or
    /// interrupt the message it belongs to.
    pub fn push(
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
            packets.extend(out.frames[*i].raw.packets());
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
