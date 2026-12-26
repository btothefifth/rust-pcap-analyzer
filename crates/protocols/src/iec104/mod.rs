//! IEC 60870-5-104. One APCI grammar serves the stream framer
//! ([`ApduFramer`], used by the continuation parser), the core stream/snapshot
//! decoder ([`decode`], [`probe`], [`semantic`], [`pairing`]), the envelope
//! framer ([`frame`]), and the stateful depth decoder ([`depth`]).
pub mod depth;
pub mod frame;
pub mod pairing;
pub mod probe;
pub mod semantic;

use crate::continuity::{wire, Said, Start};
use crate::{Framer, Framing, ProtocolId};
use pcap_evidence_core::json::Json;
use pcap_evidence_core::provenance::EvidenceBytes;
use pcap_evidence_core::tcp::StreamResult;
use pcap_evidence_core::{Error, ErrorCode, Limits, Result};

/// The start octet of every APDU.
pub const START: u8 = 0x68;
/// Start octet, length octet and four control octets.
pub const APCI_LEN: usize = 6;
/// The U-format functions: STARTDT, STOPDT and TESTFR acts and confirmations.
const U_FUNCTIONS: [u8; 6] = [7, 11, 19, 35, 67, 131];

/// The control field of one APDU.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Control {
    I { send: u16, receive: u16 },
    S { receive: u16 },
    U { function: u8 },
}

/// Standard name for a U-format control byte.
pub fn u_function_name(function: u8) -> &'static str {
    match function {
        0x07 => "startdt_act",
        0x0b => "startdt_con",
        0x13 => "stopdt_act",
        0x23 => "stopdt_con",
        0x43 => "testfr_act",
        0x83 => "testfr_con",
        _ => "unknown",
    }
}

/// Standard IEC 60870-5-101/104 cause-of-transmission name (low 6 bits).
pub fn cause_name(cause: u8) -> &'static str {
    match cause & 0x3f {
        1 => "periodic",
        2 => "background",
        3 => "spontaneous",
        4 => "initialized",
        5 => "request",
        6 => "activation",
        7 => "activation_confirm",
        8 => "deactivation",
        9 => "deactivation_confirm",
        10 => "activation_termination",
        11 => "return_remote",
        12 => "return_local",
        13 => "file_transfer",
        20 => "interrogated_by_station",
        21..=36 => "interrogated_by_group",
        37 => "requested_by_general_counter",
        38..=41 => "requested_by_group_counter",
        44 => "unknown_type_id",
        45 => "unknown_cause",
        46 => "unknown_common_address",
        47 => "unknown_ioa",
        _ => "other",
    }
}

/// Standard IEC 60870-5-104 ASDU type mnemonic.
pub fn type_name(type_id: u8) -> &'static str {
    match type_id {
        1 => "M_SP_NA_1",
        2 => "M_SP_TA_1",
        3 => "M_DP_NA_1",
        4 => "M_DP_TA_1",
        5 => "M_ST_NA_1",
        6 => "M_ST_TA_1",
        7 => "M_BO_NA_1",
        8 => "M_BO_TA_1",
        9 => "M_ME_NA_1",
        10 => "M_ME_TA_1",
        11 => "M_ME_NB_1",
        12 => "M_ME_TB_1",
        13 => "M_ME_NC_1",
        14 => "M_ME_TC_1",
        15 => "M_IT_NA_1",
        16 => "M_IT_TA_1",
        17 => "M_EP_TA_1",
        18 => "M_EP_TB_1",
        19 => "M_EP_TC_1",
        20 => "M_PS_NA_1",
        21 => "M_ME_ND_1",
        30 => "M_SP_TB_1",
        31 => "M_DP_TB_1",
        32 => "M_ST_TB_1",
        33 => "M_BO_TB_1",
        34 => "M_ME_TD_1",
        35 => "M_ME_TE_1",
        36 => "M_ME_TF_1",
        37 => "M_IT_TB_1",
        38 => "M_EP_TD_1",
        39 => "M_EP_TE_1",
        40 => "M_EP_TF_1",
        45 => "C_SC_NA_1",
        46 => "C_DC_NA_1",
        47 => "C_RC_NA_1",
        48 => "C_SE_NA_1",
        49 => "C_SE_NB_1",
        50 => "C_SE_NC_1",
        51 => "C_BO_NA_1",
        58 => "C_SC_TA_1",
        59 => "C_DC_TA_1",
        60 => "C_RC_TA_1",
        61 => "C_SE_TA_1",
        62 => "C_SE_TB_1",
        63 => "C_SE_TC_1",
        64 => "C_BO_TA_1",
        70 => "M_EI_NA_1",
        100 => "C_IC_NA_1",
        101 => "C_CI_NA_1",
        102 => "C_RD_NA_1",
        103 => "C_CS_NA_1",
        104 => "C_TS_NA_1",
        105 => "C_RP_NA_1",
        106 => "C_CD_NA_1",
        107 => "C_TS_TA_1",
        110 => "P_ME_NA_1",
        111 => "P_ME_NB_1",
        112 => "P_ME_NC_1",
        113 => "P_AC_NA_1",
        _ => "unknown",
    }
}

/// The first two octets cannot start an APDU: a start octet other than 0x68,
/// or a length outside 4..=253.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LostBoundary;

/// APDU boundaries in a byte stream. The length octet counts the four control
/// octets and the ASDU.
#[derive(Clone, Copy, Debug, Default)]
pub struct ApduFramer;
impl Framer for ApduFramer {
    type Defect = LostBoundary;
    fn frame(&self, b: &[u8]) -> Framing<LostBoundary> {
        if b.len() < 2 {
            return Framing::NeedMore { minimum_total: 2 };
        }
        if b[0] != START || !(4..=253).contains(&b[1]) {
            return Framing::Invalid(LostBoundary);
        }
        let length = usize::from(b[1]) + 2;
        if b.len() < length {
            Framing::NeedMore {
                minimum_total: length,
            }
        } else {
            Framing::Unit { length }
        }
    }
}

/// The control-field rule an APDU broke.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlDefect {
    /// I-format with the low bit of the receive sequence set.
    OddReceive,
    /// S-format with other control bits set or an ASDU.
    SFormat,
    /// U-format with an unknown function, other control bits set or an ASDU.
    UFormat,
}

/// The control field of one complete APDU: `apdu` is exactly a unit
/// [`ApduFramer`] accepted, so at least [`APCI_LEN`] octets. Crate-private
/// because it indexes under that precondition; [`frame::iec104`],
/// [`depth::control`], [`probe::Iec104Probe`], and [`decode_apdu`] frame first.
pub(crate) fn control(apdu: &[u8]) -> std::result::Result<Control, ControlDefect> {
    let b = apdu;
    debug_assert!(b.len() >= APCI_LEN);
    let le16 = |at: usize| u16::from_le_bytes([b[at], b[at + 1]]);
    if b[2] & 1 == 0 {
        if b[4] & 1 != 0 {
            return Err(ControlDefect::OddReceive);
        }
        Ok(Control::I {
            send: le16(2) >> 1,
            receive: le16(4) >> 1,
        })
    } else if b[2] & 3 == 1 {
        if b.len() != APCI_LEN || b[2] != 1 || b[3] != 0 || b[4] & 1 != 0 {
            return Err(ControlDefect::SFormat);
        }
        Ok(Control::S {
            receive: le16(4) >> 1,
        })
    } else {
        if b.len() != APCI_LEN || !U_FUNCTIONS.contains(&b[2]) || b[3..6] != [0, 0, 0] {
            return Err(ControlDefect::UFormat);
        }
        Ok(Control::U { function: b[2] })
    }
}

/// Coarse message role derived strictly from wire control/COT fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MessageClass {
    Activation,
    Confirmation,
    Monitoring,
    Supervisory,
    Other,
}

impl MessageClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Activation => "activation",
            Self::Confirmation => "confirmation",
            Self::Monitoring => "monitoring",
            Self::Supervisory => "supervisory",
            Self::Other => "other",
        }
    }
}

/// Parsed 6-octet IEC 104 ASDU header (present on I-format APDUs with >= 12 bytes).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AsduHeader {
    pub type_id: u8,
    pub object_count: u8,
    pub sequential: bool,
    pub cause: u8,
    pub negative_confirm: bool,
    pub test: bool,
    pub originator: u8,
    pub common_address: u16,
    pub first_ioa: Option<u32>,
}

/// One validated IEC 104 APDU bound to its exact source bytes.
#[derive(Clone, Debug)]
pub struct Iec104Message {
    stream_offset: i64,
    boundary_verified: bool,
    /// See [`Iec104Result::after`].
    contested: bool,
    complete: bool,
    control: Control,
    asdu: Option<AsduHeader>,
    class: MessageClass,
    raw: EvidenceBytes,
}

impl Iec104Message {
    pub fn stream_offset(&self) -> i64 {
        self.stream_offset
    }
    pub fn boundary_verified(&self) -> bool {
        self.boundary_verified
    }
    /// Whether the APDU decodes completely: always for U and S formats, and
    /// for the I format when its ASDU has a known type and exactly the bytes
    /// its objects need.
    pub fn complete(&self) -> bool {
        self.complete
    }
    pub fn control(&self) -> Control {
        self.control
    }
    pub fn format(&self) -> &'static str {
        match self.control {
            Control::I { .. } => "I",
            Control::S { .. } => "S",
            Control::U { .. } => "U",
        }
    }
    pub fn asdu(&self) -> Option<AsduHeader> {
        self.asdu
    }
    pub fn class(&self) -> MessageClass {
        self.class
    }
    pub fn raw(&self) -> &EvidenceBytes {
        &self.raw
    }
    pub fn semantic_subset(&self, limits: crate::report::Limits) -> Json {
        semantic::as_json(&self.raw, limits)
    }
}

/// A malformed or truncated IEC 104 byte range retained without guessing.
#[derive(Clone, Debug)]
pub struct Iec104Issue {
    pub stream_offset: i64,
    /// Where messages can be hidden from ([`Doubt::since`]).
    pub since: i64,
    pub code: &'static str,
    pub raw: EvidenceBytes,
}

/// The first of the last APDUs that did not decode. The length of one of them can be wrong,
/// and then other APDUs lie in them. So a range that cannot be read hides messages from there on.
#[derive(Clone, Copy, Debug, Default)]
pub struct Doubt(Option<i64>);
impl Doubt {
    /// Whether the APDU at `offset` decoded completely.
    pub fn note(&mut self, offset: i64, complete: bool) {
        if complete {
            self.0 = None;
        } else {
            self.0.get_or_insert(offset);
        }
    }
    /// Where the doubt begins if the APDU at `offset` cannot be read.
    pub fn since(self, offset: i64) -> i64 {
        self.0.unwrap_or(offset)
    }
}

/// One direction's decoded IEC 104 messages and retained issues.
#[derive(Clone, Debug, Default)]
pub struct Iec104Result {
    pub messages: Vec<Iec104Message>,
    pub issues: Vec<Iec104Issue>,
    /// Unfinished or malformed ranges that could have completed a pair on this flow:
    /// `(capture_scope, issue_index)`.
    pub unfinished: Vec<([u8; 32], usize)>,
}

impl Iec104Result {
    /// The caller left out what the connection carried after `stream` ends. A message cut off
    /// there is not a lost one. But if the other side sent something after it had got a part of
    /// that (`answered`), a wrong length can hide requests in there.
    pub fn cut_by_caller(&mut self, stream: &StreamResult, continues: bool, answered: Option<i64>) {
        let Some(last) = stream.chunks.last().filter(|_| continues) else {
            return;
        };
        let issues = &self.issues;
        self.unfinished.retain(|&(_, issue)| {
            let issue = &issues[issue];
            let hides = answered.is_some_and(|to| to > issue.stream_offset);
            issue.stream_offset < last.offset || issue.code != ENDED || hides
        });
    }

    /// The caller left out packets before `start`. Some requests in them have no response yet,
    /// so messages with their identifiers do not say which request a response belongs to.
    pub fn after(&mut self, start: &Start, direction: usize) {
        let other = start.protocol != ProtocolId::Iec104;
        for message in &mut self.messages {
            let keys = match wire::iec104_says(message, direction) {
                Some(Said::Asks(key) | Said::Perhaps(key)) => vec![key],
                Some(Said::Answers(keys)) => keys,
                None => continue,
            };
            message.contested = other || wire::contested(&start.open, &keys);
        }
    }
}

/// The issue of a message whose end did not come before the bytes end.
const ENDED: &str = "truncated_iec104_apdu";

/// Whether the rest of an ASDU that does not decode is one whole APDU after the other. Then
/// its length is wrong, and it swallowed them. Every APDU with an ASDU has the next number of
/// its direction, which tells them from any content that looks like APDUs by chance.
fn holds_others(apdu: &[u8], send: u16) -> bool {
    let whole = |mut rest: &[u8]| {
        let mut last = send;
        while let Framing::Unit { length } = ApduFramer.frame(rest) {
            match control(&rest[..length]) {
                Ok(Control::I { send, .. }) if send != (last + 1) & 0x7fff => return false,
                Ok(Control::I { send, .. }) => last = send,
                Ok(_) => {}
                Err(_) => return false,
            }
            rest = &rest[length..];
        }
        rest.is_empty()
    };
    (APCI_LEN + 6..apdu.len()).any(|at| whole(&apdu[at..]))
}

/// Decode one complete APDU from `raw`, rejecting invalid APCI/control bytes and an ASDU
/// that has other APDUs in it.
pub fn decode_apdu(
    raw: EvidenceBytes,
    stream_offset: i64,
    boundary_verified: bool,
) -> Result<Iec104Message> {
    let b = raw.data();
    if !matches!(ApduFramer.frame(b), Framing::Unit { length } if length == b.len()) {
        return Err(Error::new(
            ErrorCode::ProtocolFraming,
            0,
            "invalid_iec104_apci",
            "APDU does not match start/length framing",
        ));
    }
    let ctrl = control(b).map_err(|defect| {
        let field = match defect {
            ControlDefect::OddReceive => "invalid_iec104_control",
            ControlDefect::SFormat => "invalid_iec104_control",
            ControlDefect::UFormat => "invalid_iec104_control",
        };
        Error::new(ErrorCode::ProtocolFraming, 2, field, "invalid APCI control")
    })?;
    let asdu = match ctrl {
        Control::I { .. } => {
            if b.len() < APCI_LEN + 6 {
                return Err(Error::new(
                    ErrorCode::Truncated,
                    APCI_LEN as u64,
                    "truncated_iec104_asdu",
                    "I-format APDU shorter than 6-octet ASDU header",
                ));
            }
            let first_ioa = if b.len() >= APCI_LEN + 9 {
                Some(u32::from_le_bytes([b[12], b[13], b[14], 0]))
            } else {
                None
            };
            Some(AsduHeader {
                type_id: b[6],
                object_count: b[7] & 0x7f,
                sequential: b[7] & 0x80 != 0,
                cause: b[8] & 0x3f,
                negative_confirm: b[8] & 0x40 != 0,
                test: b[8] & 0x80 != 0,
                originator: b[9],
                common_address: u16::from_le_bytes([b[10], b[11]]),
                first_ioa,
            })
        }
        Control::S { .. } | Control::U { .. } => None,
    };
    let class = match ctrl {
        Control::S { .. } => MessageClass::Supervisory,
        Control::U { function } => match function {
            0x07 | 0x13 | 0x43 => MessageClass::Activation,
            0x0b | 0x23 | 0x83 => MessageClass::Confirmation,
            _ => MessageClass::Other,
        },
        Control::I { .. } => match asdu.map(|a| a.cause) {
            Some(6 | 8) => MessageClass::Activation,
            Some(7 | 9 | 44..=47) => MessageClass::Confirmation,
            Some(1..=4 | 11 | 12 | 20..=41) => MessageClass::Monitoring,
            Some(10) => MessageClass::Supervisory,
            _ => MessageClass::Other,
        },
    };
    let complete = match ctrl {
        Control::I { .. } => semantic::asdu_complete(b),
        Control::S { .. } | Control::U { .. } => true,
    };
    if matches!(ctrl, Control::I { send, .. } if !complete && holds_others(b, send)) {
        return Err(Error::new(
            ErrorCode::ProtocolFraming,
            1,
            "iec104_apdu_holds_others",
            "the ASDU does not decode and ends with whole APDUs",
        ));
    }
    Ok(Iec104Message {
        stream_offset,
        boundary_verified,
        contested: false,
        complete,
        control: ctrl,
        asdu,
        class,
        raw,
    })
}

/// Decode all contiguous chunks of one reconstructed TCP direction as IEC 104.
pub fn decode(stream: &StreamResult, limits: &Limits) -> Result<Iec104Result> {
    limits.validate()?;
    let mut out = Iec104Result::default();
    let mut inspected = 0usize;
    let mut emitted = 0usize;
    let record_issue = |out: &mut Iec104Result,
                        emitted: &mut usize,
                        offset: i64,
                        doubt: Doubt,
                        code: &'static str,
                        raw: EvidenceBytes|
     -> Result<()> {
        *emitted = emitted
            .checked_add(1)
            .filter(|n| *n <= limits.max_protocol_messages)
            .ok_or_else(|| Error::limit("protocol_messages"))?;
        let idx = out.issues.len();
        if let Some(capture) = raw.capture_scope() {
            out.unfinished.push((capture, idx));
        }
        out.issues.push(Iec104Issue {
            stream_offset: offset,
            since: doubt.since(offset),
            code,
            raw,
        });
        Ok(())
    };

    for (chunk_idx, chunk) in stream.chunks.iter().enumerate() {
        inspected = inspected
            .checked_add(chunk.bytes.len())
            .filter(|n| *n <= limits.max_application_bytes)
            .ok_or_else(|| Error::limit("application_bytes"))?;
        // Only bytes that start at the SYN-anchored stream origin have a
        // verified first boundary; a leading gap leaves it unknown.
        let boundary = stream.anchored && chunk_idx == 0 && chunk.offset == 0;
        let data = chunk.bytes.data();
        let mut doubt = Doubt::default();
        let mut at = 0usize;
        while at < data.len() {
            let offset = chunk
                .offset
                .checked_add(at as i64)
                .ok_or_else(|| Error::limit("stream_offset"))?;
            match ApduFramer.frame(&data[at..]) {
                Framing::NeedMore { .. } => {
                    let tail = chunk.bytes.slice(at..data.len())?;
                    record_issue(&mut out, &mut emitted, offset, doubt, ENDED, tail)?;
                    break;
                }
                Framing::Invalid(LostBoundary) => {
                    let tail = chunk.bytes.slice(at..data.len())?;
                    record_issue(
                        &mut out,
                        &mut emitted,
                        offset,
                        doubt,
                        "invalid_iec104_apci",
                        tail,
                    )?;
                    break;
                }
                Framing::Unit { length } => {
                    let raw = chunk.bytes.slice(at..at + length)?;
                    match decode_apdu(raw.clone(), offset, boundary) {
                        Ok(msg) => {
                            emitted = emitted
                                .checked_add(1)
                                .filter(|n| *n <= limits.max_protocol_messages)
                                .ok_or_else(|| Error::limit("protocol_messages"))?;
                            doubt.note(offset, msg.complete());
                            out.messages.push(msg);
                            at += length;
                        }
                        Err(err) => {
                            record_issue(&mut out, &mut emitted, offset, doubt, err.field, raw)?;
                            doubt.note(offset, false);
                            at += length;
                        }
                    }
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::iec104::pairing::Iec104Pairing;
    use crate::iec104::probe::Iec104Probe;
    use crate::transaction::{self, Budget, Context, Input, Verdict};
    use crate::{Probe, ProbeInput, ProbeResult, ProbeTransport};
    use pcap_evidence_core::provenance::PacketId;
    use pcap_evidence_core::tcp::StreamChunk;

    fn ev(data: &[u8], frame: u64) -> EvidenceBytes {
        EvidenceBytes::from_packet(
            data,
            PacketId {
                capture: [1u8; 32],
                frame,
                record_offset: frame * 64,
            },
            0,
        )
    }

    #[test]
    fn probe_matches_valid_u_s_i_frames_and_rejects_malformed() {
        let startdt_act = [0x68, 0x04, 0x07, 0x00, 0x00, 0x00];
        let input = ProbeInput {
            transport: ProbeTransport::Tcp,
            source_port: 50000,
            destination_port: 2404,
            prefix: &startdt_act,
        };
        assert!(matches!(
            Iec104Probe.probe(&input),
            ProbeResult::Match {
                protocol: "iec104",
                examined_bytes: 6,
                ..
            }
        ));
        // Truncated I-frame asks for more bytes.
        let short = ProbeInput {
            transport: ProbeTransport::Tcp,
            source_port: 50000,
            destination_port: 2404,
            prefix: &[0x68, 0x0e, 0x00, 0x00],
        };
        assert!(matches!(
            Iec104Probe.probe(&short),
            ProbeResult::NeedMore { minimum_total: 16 }
        ));
        // UDP never matches.
        let udp = ProbeInput {
            transport: ProbeTransport::Udp,
            source_port: 50000,
            destination_port: 2404,
            prefix: &startdt_act,
        };
        assert_eq!(Iec104Probe.probe(&udp), ProbeResult::NoMatch);
    }

    /// Later frames only decide where the first one is a Modbus frame too.
    #[test]
    fn probe_reads_on_only_where_modbus_also_matches() {
        let matches = |prefix: &[u8]| {
            let input = ProbeInput {
                transport: ProbeTransport::Tcp,
                source_port: 50000,
                destination_port: 2404,
                prefix,
            };
            matches!(Iec104Probe.probe(&input), ProbeResult::Match { .. })
        };
        let startdt = [0x68, 4, 7, 0, 0, 0];
        let type_zero = [0x68, 14, 0, 0, 0, 0, 0, 1, 6, 0, 1, 0, 1, 0, 0, 1];
        assert!(matches(&[&startdt[..], &type_zero].concat()));
        assert!(!matches(&type_zero));
        // Modbus reads with the transaction identifiers 0x680A, 0x680B and 0x680C.
        let reads = [10, 11, 12].map(|id| [0x68, id, 0, 0, 0, 6, 1, 3, 1, 0, 0, 1]);
        assert!(matches(&reads[0]));
        assert!(!matches(&reads.concat()));
        assert!(matches(&[&reads[0][..], &startdt].concat()));
        assert!(matches(&[&reads[0][..], &startdt[..3]].concat()));
    }

    #[test]
    fn single_command_masks_bit_zero_and_flags_reserved_bit_one() {
        // C_SC_NA_1 (type 45), 1 object, COT=6 (activation), CA=1, IOA=100, SCO=0x03 (SCS=1, reserved bit 1 set)
        let apdu = [
            0x68, 0x0e, 0x00, 0x00, 0x00, 0x00, 45, 0x01, 6, 0, 1, 0, 100, 0, 0, 0x03,
        ];
        let raw = ev(&apdu, 1);
        let report =
            semantic::decode_report(&raw, crate::report::Limits::default()).expect("report");
        assert!(report
            .issues()
            .iter()
            .any(|i| i.code == "single_command_reserved_bit_set"));
        let depth_report = depth::decode(&raw, &crate::depth::model::Limits::default()).unwrap();
        let val = depth_report
            .fields
            .iter()
            .find(|f| f.name == "object[0].value")
            .unwrap()
            .value
            .encode();
        assert!(val.contains("\"value\":1"), "got {val}");
    }

    #[test]
    fn step_position_decodes_negative_vti_and_transient() {
        // M_ST_NA_1 (type 5), VTI = 0xbf (-1 with transient bit 7 = 1 => 0x80 | 0x7f = 0xff)
        let apdu = [
            0x68, 0x0f, 0x00, 0x00, 0x00, 0x00, 5, 0x01, 3, 0, 1, 0, 10, 0, 0, 0xff, 0x00,
        ];
        let raw = ev(&apdu, 1);
        let report =
            semantic::decode_report(&raw, crate::report::Limits::default()).expect("report");
        let encoded = report.json().unwrap().encode();
        assert!(encoded.contains("\"name\":\"step_value\",\"type\":\"signed\",\"value\":\"-1\""));
        assert!(encoded.contains("\"name\":\"transient\",\"type\":\"boolean\",\"value\":true"));
    }

    #[test]
    fn pairing_matches_u_frame_and_command_act_actcon_and_leaves_monitoring_unsolicited() {
        let startdt_act =
            decode_apdu(ev(&[0x68, 0x04, 0x07, 0x00, 0x00, 0x00], 1), 0, true).unwrap();
        let startdt_con =
            decode_apdu(ev(&[0x68, 0x04, 0x0b, 0x00, 0x00, 0x00], 2), 0, true).unwrap();
        let act = decode_apdu(
            ev(
                &[
                    0x68, 0x0e, 0x00, 0x00, 0x00, 0x00, 45, 1, 6, 0, 1, 0, 5, 0, 0, 1,
                ],
                3,
            ),
            6,
            true,
        )
        .unwrap();
        let actcon = decode_apdu(
            ev(
                &[
                    0x68, 0x0e, 0x00, 0x00, 0x02, 0x00, 45, 1, 7, 0, 1, 0, 5, 0, 0, 1,
                ],
                4,
            ),
            6,
            true,
        )
        .unwrap();
        let spont = decode_apdu(
            ev(
                &[
                    0x68, 0x0e, 0x02, 0x00, 0x02, 0x00, 1, 1, 3, 0, 1, 0, 5, 0, 0, 1,
                ],
                5,
            ),
            22,
            true,
        )
        .unwrap();

        let dir = |d: usize| Context::whole(0, d);
        let inputs = vec![
            Input {
                context: dir(0),
                message: &startdt_act,
                reference: 0usize,
            },
            Input {
                context: dir(1),
                message: &startdt_con,
                reference: 1usize,
            },
            Input {
                context: dir(0),
                message: &act,
                reference: 2usize,
            },
            Input {
                context: dir(1),
                message: &actcon,
                reference: 3usize,
            },
            Input {
                context: dir(1),
                message: &spont,
                reference: 4usize,
            },
        ];
        let limits = Limits::default();
        let mut budget = Budget::new(&limits);
        let txs = transaction::correlate(
            &Iec104Pairing::over(&inputs),
            &inputs,
            &[],
            |r| *r,
            &mut budget,
        )
        .expect("correlate");
        let pairs: Vec<_> = txs.iter().filter(|t| t.verdict == Verdict::Pair).collect();
        assert_eq!(pairs.len(), 2);
        assert!(txs
            .iter()
            .any(|t| t.verdict == Verdict::Single(transaction::Single::Unsolicited)));

        // Stream decoder retains truncated tail as issue & unfinished competitor.
        let stream = StreamResult {
            base_sequence: Some(1),
            anchored: true,
            chunks: vec![StreamChunk {
                offset: 0,
                bytes: ev(&[0x68, 0x04, 0x07, 0x00, 0x00, 0x00, 0x68, 0x0e, 0x00], 1),
            }],
            gaps: vec![],
            conflicts: vec![],
            duplicate_observed_bytes: 0,
        };
        let res = decode(&stream, &limits).expect("decode");
        assert_eq!(res.messages.len(), 1);
        assert_eq!(res.issues.len(), 1);
        assert_eq!(res.issues[0].code, "truncated_iec104_apdu");
        assert_eq!(res.unfinished.len(), 1);
    }

    #[test]
    fn asdu_completeness_matches_the_semantic_report() {
        let mut checked = 0;
        for type_id in [1u8, 2, 30, 45, 58, 63, 100, 102, 103, 113, 0, 22, 200] {
            for count in 0u8..=3 {
                for sequential in [false, true] {
                    for first_ioa in [[5u8, 0, 0], [0xff, 0xff, 0xff]] {
                        for len in 12usize..=48 {
                            let mut apdu = vec![0u8; len];
                            apdu[0] = START;
                            apdu[1] = (len - 2) as u8;
                            apdu[6] = type_id;
                            apdu[7] = count | if sequential { 0x80 } else { 0 };
                            apdu[8] = 6;
                            if len >= 15 {
                                apdu[12..15].copy_from_slice(&first_ioa);
                            }
                            let raw = ev(&apdu, 1);
                            let report =
                                semantic::decode_report(&raw, crate::report::Limits::default())
                                    .unwrap();
                            let decoded = report.status() == crate::report::Status::DecodedSubset
                                && report.consumed() == len;
                            assert_eq!(
                                semantic::asdu_complete(&apdu),
                                decoded,
                                "type {type_id} count {count} sq {sequential} ioa {first_ioa:?} len {len}"
                            );
                            checked += usize::from(decoded);
                        }
                    }
                }
            }
        }
        assert!(checked > 50, "the sweep reaches complete ASDUs: {checked}");
    }

    #[test]
    fn an_incomplete_command_does_not_pair_with_its_confirmation() {
        // C_SC_NA_1 activation whose single-command octet is missing.
        let act = decode_apdu(
            ev(
                &[
                    0x68, 0x0d, 0x00, 0x00, 0x00, 0x00, 45, 1, 6, 0, 1, 0, 5, 0, 0,
                ],
                1,
            ),
            0,
            true,
        )
        .unwrap();
        let actcon = decode_apdu(
            ev(
                &[
                    0x68, 0x0e, 0x00, 0x00, 0x02, 0x00, 45, 1, 7, 0, 1, 0, 5, 0, 0, 1,
                ],
                2,
            ),
            0,
            true,
        )
        .unwrap();
        assert!(!act.complete());
        assert!(actcon.complete());
        let dir = |d: usize| Context::whole(0, d);
        let inputs = vec![
            Input {
                context: dir(0),
                message: &act,
                reference: 0usize,
            },
            Input {
                context: dir(1),
                message: &actcon,
                reference: 1usize,
            },
        ];
        let limits = Limits::default();
        let correlate = |inputs: &[Input<'_, Iec104Pairing, usize>]| {
            let mut budget = Budget::new(&limits);
            transaction::correlate(
                &Iec104Pairing::over(inputs),
                inputs,
                &[],
                |r| *r,
                &mut budget,
            )
            .expect("correlate")
        };
        let txs = correlate(&inputs);
        assert!(txs.iter().all(|t| t.verdict != Verdict::Pair));
        assert!(txs.iter().any(|t| t.requests == [0]
            && t.verdict == Verdict::Single(transaction::Single::MessageIncomplete)));
        // The confirmation is not reported as having no request.
        assert!(txs
            .iter()
            .filter(|t| t.responses == [1])
            .all(|t| t.verdict != Verdict::Orphan));

        // Nor does a complete activation with the same key pair past it.
        let complete = decode_apdu(
            ev(
                &[
                    0x68, 0x0e, 0x00, 0x00, 0x00, 0x00, 45, 1, 6, 0, 1, 0, 5, 0, 0, 1,
                ],
                3,
            ),
            0,
            true,
        )
        .unwrap();
        let with_complete = [(0, &act, 0usize), (1, &actcon, 1), (0, &complete, 2)].map(
            |(direction, message, reference)| Input {
                context: dir(direction),
                message,
                reference,
            },
        );
        let txs = correlate(&with_complete);
        assert!(txs.iter().all(|t| t.verdict != Verdict::Pair), "{txs:?}");
    }

    /// The count of its objects is wrong, so that nobody can read it. It can still be the
    /// request of a station, and the answer to a request to all.
    #[test]
    fn a_damaged_message_competes_across_the_address_of_every_station() {
        let message = |cause: u8, station: u16, count: u8| {
            let [low, high] = station.to_le_bytes();
            vec![
                0x68, 0x0e, 0, 0, 0, 0, 100, count, cause, 0, low, high, 0, 0, 0, 20,
            ]
        };
        let every = pairing::EVERY_STATION;
        let reasons = |asked: &[u8], told: &[u8]| {
            let found = correlated(&[(asked, 0), (told, 1)]);
            found.into_iter().map(|(_, reason, ..)| reason).collect()
        };
        let both: Vec<_> = reasons(&message(6, every, 71), &message(7, 1, 1));
        assert_eq!(both, ["message_incomplete", "competing_observation"]);
        let both: Vec<_> = reasons(&message(6, every, 1), &message(7, 1, 71));
        assert_eq!(both, ["message_incomplete", "competing_observation"]);
        // A command to one station is no request to another.
        let both: Vec<_> = reasons(&message(6, 2, 71), &message(7, 1, 1));
        assert_eq!(both, ["message_incomplete", "request_not_observed"]);
    }

    #[test]
    fn a_leading_gap_leaves_the_first_boundary_unverified() {
        let startdt_act = [0x68, 0x04, 0x07, 0x00, 0x00, 0x00];
        for (offset, verified) in [(0i64, true), (6, false)] {
            let stream = StreamResult {
                base_sequence: Some(1),
                anchored: true,
                chunks: vec![StreamChunk {
                    offset,
                    bytes: ev(&startdt_act, 1),
                }],
                gaps: vec![],
                conflicts: vec![],
                duplicate_observed_bytes: 0,
            };
            let res = decode(&stream, &Limits::default()).expect("decode");
            assert_eq!(res.messages.len(), 1);
            assert_eq!(
                res.messages[0].boundary_verified(),
                verified,
                "offset {offset}"
            );
        }
    }

    /// Decodes each APDU (with its capture direction) and correlates them in
    /// one flow, returning each transaction's key text, reason, requests and
    /// responses.
    fn correlated(apdus: &[(&[u8], usize)]) -> Vec<(String, &'static str, Vec<usize>, Vec<usize>)> {
        let mut ends = [0; 2];
        let messages: Vec<_> = apdus
            .iter()
            .enumerate()
            .map(|(index, (bytes, direction))| {
                let start = ends[*direction];
                ends[*direction] += bytes.len() as i64;
                decode_apdu(ev(bytes, index as u64 + 1), start, true).unwrap()
            })
            .collect();
        let inputs: Vec<_> = messages
            .iter()
            .zip(apdus)
            .enumerate()
            .map(|(reference, (message, (_, direction)))| Input {
                context: Context::whole(0, *direction),
                message,
                reference,
            })
            .collect();
        let limits = Limits::default();
        let mut budget = Budget::new(&limits);
        transaction::correlate(
            &Iec104Pairing::over(&inputs),
            &inputs,
            &[],
            |r| *r,
            &mut budget,
        )
        .expect("correlate")
        .into_iter()
        .map(|t| {
            (
                t.key.to_string(),
                t.verdict.reason(),
                t.requests,
                t.responses,
            )
        })
        .collect()
    }

    /// M_SP_NA_1 (single point) with cause of transmission `cause`.
    fn single_point(cause: u8) -> Vec<u8> {
        vec![
            0x68, 0x0e, 0x02, 0x00, 0x02, 0x00, 1, 1, cause, 0, 1, 0, 7, 0, 0, 1,
        ]
    }
    const S_FRAME: [u8; 6] = [0x68, 0x04, 0x01, 0x00, 0x02, 0x00];
    /// C_SC_NA_1 activation termination (cause 10).
    const ACTIVATION_TERMINATION: [u8; 16] = [
        0x68, 0x0e, 0x02, 0x00, 0x02, 0x00, 45, 1, 10, 0, 1, 0, 5, 0, 0, 1,
    ];

    #[test]
    fn messages_outside_pairing_carry_no_identifier_key() {
        let spontaneous = single_point(3);
        let txs = correlated(&[
            (&S_FRAME, 0),
            (&spontaneous, 1),
            (&ACTIVATION_TERMINATION, 1),
        ]);
        assert_eq!(txs.len(), 3);
        for (key, ..) in &txs {
            assert_eq!(key, "none");
        }
        let message = decode_apdu(ev(&S_FRAME, 1), 0, true).unwrap();
        assert_eq!(pairing::key_string(&message), "none");
    }

    #[test]
    fn messages_outside_pairing_have_iec104_reasons() {
        let spontaneous = single_point(3);
        let interrogated = single_point(20);
        let incomplete = [
            0x68, 0x0d, 0x00, 0x00, 0x00, 0x00, 45, 1, 6, 0, 1, 0, 5, 0, 0,
        ];
        let txs = correlated(&[
            (&S_FRAME, 0),
            (&spontaneous, 1),
            (&interrogated, 1),
            (&ACTIVATION_TERMINATION, 1),
            (&incomplete, 0),
        ]);
        let reason = |reference: usize| {
            txs.iter()
                .find(|(_, _, requests, responses)| {
                    requests.contains(&reference) || responses.contains(&reference)
                })
                .map(|(_, reason, ..)| *reason)
                .unwrap()
        };
        assert_eq!(reason(0), "sequence_acknowledgement_not_correlated");
        assert_eq!(reason(1), "no_request_required");
        assert_eq!(reason(2), "interrogation_reply_not_correlated");
        assert_eq!(reason(3), "activation_termination_not_correlated");
        assert_eq!(reason(4), "message_incomplete");
    }

    #[test]
    fn exchanges_without_an_identifier_are_told_apart_by_their_order() {
        const CERTAIN: &str = "matching_identifiers_not_causality";
        let act = [0x68, 0x04, 0x43, 0x00, 0x00, 0x00];
        let con = [0x68, 0x04, 0x83, 0x00, 0x00, 0x00];
        let told = |apdus: &[(&[u8], usize)]| -> Vec<_> {
            let txs = correlated(apdus).into_iter();
            txs.map(|(_, reason, asked, answered)| (reason, asked, answered))
                .collect()
        };
        assert_eq!(told(&[(&act, 0), (&con, 1)]), [(CERTAIN, vec![0], vec![1])]);
        let twice: [(&[u8], usize); 4] = [(&act, 0), (&con, 1), (&act, 0), (&con, 1)];
        assert!(correlated(&twice).iter().all(|(key, ..)| key == "u:2"));
        assert_eq!(
            told(&twice),
            [
                ("matched_by_order", vec![0], vec![1]),
                ("matched_by_order", vec![2], vec![3]),
            ]
        );
        // Two at once stay together.
        assert_eq!(
            told(&[(&act, 0), (&act, 0), (&con, 1), (&con, 1)]),
            [("identifier_reuse", vec![0, 1], vec![2, 3])]
        );
        // Both stations can ask, also at the same time.
        assert_eq!(
            told(&[(&act, 0), (&act, 1), (&con, 0), (&con, 1)]),
            [(CERTAIN, vec![0], vec![3]), (CERTAIN, vec![1], vec![2])]
        );
    }

    #[test]
    fn a_command_that_selects_is_not_confirmed_by_the_one_that_executes() {
        // C_SC_NA_1 of object 5.
        let command = |cause: u8, value: u8| -> Vec<u8> {
            vec![
                0x68, 0x0e, 0, 0, 0, 0, 45, 1, cause, 0, 1, 0, 5, 0, 0, value,
            ]
        };
        let (select, selected) = (command(6, 0x81), command(7, 0x81));
        let (execute, executed) = (command(6, 1), command(7, 1));
        let reasons = |apdus: &[(&[u8], usize)]| -> Vec<_> {
            correlated(apdus).into_iter().map(|t| t.1).collect()
        };
        assert_eq!(
            reasons(&[(&select, 0), (&selected, 1), (&execute, 0), (&executed, 1)]),
            ["matched_by_order"; 2]
        );
        assert_eq!(
            reasons(&[(&select, 0), (&executed, 1)]),
            ["inconsistent_response"]
        );
    }
}
