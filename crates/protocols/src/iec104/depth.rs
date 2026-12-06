//! IEC 60870-5-104 APCI and a bounded ASDU information-object subset.
//! Sequence and command observations are not proof that a controlled process moved.
pub use super::Control;
use super::{ApduFramer, ControlDefect};
use crate::depth::model::*;
use crate::{Framer, Framing};
use pcap_evidence_core::{json::Json, provenance::EvidenceBytes, Error, Result};
/// The control field of one APDU that fills `b` exactly.
pub fn control(b: &[u8]) -> Result<Control> {
    need(b, 6, "iec104_apci")?;
    if !matches!(ApduFramer.frame(b), Framing::Unit { length } if length == b.len()) {
        return Err(bad("iec104_apci", 0, "invalid start/length"));
    }
    super::control(b).map_err(|defect| match defect {
        ControlDefect::OddReceive => bad("iec104_i", 4, "receive low bit set"),
        ControlDefect::SFormat => bad("iec104_s", 2, "invalid S-format"),
        ControlDefect::UFormat => bad("iec104_u", 2, "invalid U-format"),
    })
}
fn shape(ty: u8) -> Option<(usize, &'static str, usize)> {
    super::semantic::asdu_shape(ty)
}
pub fn decode(bytes: &EvidenceBytes, l: &Limits) -> Result<Report> {
    let b = bytes.data();
    let c = control(b)?;
    let mut r = Report::new("iec104", bytes, l)?;
    match c {
        Control::I { send, receive } => {
            r.u("send_sequence", u64::from(send), 2..4)?;
            r.u("receive_sequence", u64::from(receive), 4..6)?;
        }
        Control::S { receive } => {
            r.u("receive_sequence", u64::from(receive), 4..6)?;
            return Ok(r);
        }
        Control::U { function } => {
            r.u("u_function", u64::from(function), 2..3)?;
            return Ok(r);
        }
    }
    need(b, 12, "iec104_asdu")?;
    let (ty, count, sq) = (b[6], usize::from(b[7] & 127), b[7] & 128 != 0);
    let cause = b[8] & 63;
    r.u("type_id", u64::from(ty), 6..7)?;
    r.u("object_count", count as u64, 7..8)?;
    r.flag("sequential_addresses", sq, 7..8)?;
    r.u("cause", u64::from(cause), 8..9)?;
    r.flag("negative_confirmation", b[8] & 64 != 0, 8..9)?;
    r.flag("test", b[8] & 128 != 0, 8..9)?;
    r.u("originator", u64::from(b[9]), 9..10)?;
    r.u("common_address", u64::from(le16(b, 10)?), 10..12)?;
    if count == 0 {
        r.note(Status::Rejected, "zero_object_count", 7, 8)?;
        return Ok(r);
    }
    if count > l.elements {
        return Err(Error::limit("asdu_count"));
    }
    let Some((width, kind, time)) = shape(ty) else {
        r.note(
            Status::Unsupported,
            "asdu_type_not_implemented",
            12,
            b.len(),
        )?;
        return Ok(r);
    };
    let mut at = 12;
    let mut first = 0;
    for i in 0..count {
        let address = if i == 0 || !sq {
            need(b, at + 3, "asdu_address")?;
            let value = uint(&b[at..at + 3], true)?;
            if i == 0 {
                first = value;
            }
            r.u(format!("object[{i}].address"), value, at..at + 3)?;
            at += 3;
            value
        } else {
            let value = first + i as u64;
            if value > 0xffffff {
                return Err(bad("asdu_address", at, "sequential IOA overflow"));
            }
            r.add(
                format!("object[{i}].address"),
                value.to_string().into(),
                12..15,
                "first_ioa_plus_ordinal",
            )?;
            value
        };
        need(b, at + width + time, "asdu_value")?;
        let raw = &b[at..at + width];
        let mut v = vec![
            ("kind", kind.into()),
            ("address", address.to_string().into()),
        ];
        match kind {
            "single_point" => v.extend([
                ("value", (raw[0] & 1).into()),
                ("quality_raw", (raw[0] & 0xf0).into()),
            ]),
            "double_point" => v.extend([
                ("value", (raw[0] & 3).into()),
                ("quality_raw", (raw[0] & 0xf0).into()),
            ]),
            "step_position" => v.extend([
                (
                    "step_value",
                    super::semantic::vti_signed(raw[0]).to_string().into(),
                ),
                ("transient", (raw[0] & 0x80 != 0).into()),
                ("quality_raw", raw[1].into()),
            ]),
            "bitstring32" => v.extend([
                ("bitstring32", le32(raw, 0)?.to_string().into()),
                ("quality_raw", raw[4].into()),
            ]),
            "normalized" | "normalized_no_quality" | "set_normalized" | "param_normalized" => {
                let value = signed(&raw[..2], true)?;
                v.extend([
                    ("numerator", value.to_string().into()),
                    ("denominator", "32768".into()),
                ]);
                if width == 3 {
                    v.push(("quality_or_qualifier", raw[2].into()));
                }
            }
            "scaled" | "set_scaled" | "param_scaled" => v.extend([
                ("raw_signed", signed(&raw[..2], true)?.to_string().into()),
                ("quality_or_qualifier", raw[2].into()),
            ]),
            "float32" | "set_float32" | "param_float32" => v.extend([
                ("float32_bits_le", hex(&raw[..4])),
                ("quality_or_qualifier", raw[4].into()),
            ]),
            "integrated_total" => v.extend([
                ("counter", signed(&raw[..4], true)?.to_string().into()),
                ("qualifier", raw[4].into()),
            ]),
            "protection_event" => v.extend([
                ("event_state", (raw[0] & 3).into()),
                ("quality_raw", (raw[0] & 0xf8).into()),
                ("elapsed_ms", le16(raw, 1)?.into()),
            ]),
            "packed_protection_start" | "packed_protection_output" => v.extend([
                ("flags", raw[0].into()),
                ("qdp", raw[1].into()),
                ("duration_ms", le16(raw, 2)?.into()),
            ]),
            "packed_single_point" => v.extend([
                ("status_bits", le16(raw, 0)?.into()),
                ("change_bits", le16(raw, 2)?.into()),
                ("quality_raw", raw[4].into()),
            ]),
            "single_command" => v.extend([
                ("value", (raw[0] & 1).into()),
                ("select", (raw[0] & 128 != 0).into()),
                ("qualifier", ((raw[0] >> 2) & 31).into()),
            ]),
            "double_command" | "regulating_command" => v.extend([
                ("value", (raw[0] & 3).into()),
                ("select", (raw[0] & 128 != 0).into()),
                ("qualifier", ((raw[0] >> 2) & 31).into()),
            ]),
            "bitstring_command" => {
                v.push(("bitstring32", le32(raw, 0)?.to_string().into()));
            }
            "end_initialization" => v.extend([
                ("cause_of_initialization", (raw[0] & 0x7f).into()),
                ("local_parameter_change", (raw[0] & 0x80 != 0).into()),
            ]),
            "interrogation" => v.push(("qoi", raw[0].into())),
            "counter_interrogation" => v.extend([
                ("request_group", (raw[0] & 0x3f).into()),
                ("freeze", ((raw[0] >> 6) & 3).into()),
            ]),
            "test_command" => v.push(("fbp", le16(raw, 0)?.into())),
            "reset_process_command" => v.push(("qrp", raw[0].into())),
            "delay_acquisition" => v.push(("delay_ms", le16(raw, 0)?.into())),
            "param_activation" => v.push(("qpa", raw[0].into())),
            _ => v.push(("raw", hex(raw))),
        }
        r.add(
            format!("object[{i}].value"),
            Json::Object(v),
            at..at + width,
            "asdu_type_layout_not_device_effect",
        )?;
        at += width;
        if time > 0 {
            let raw = &b[at..at + time];
            let ms = le16(raw, 0)?;
            let mut t = vec![
                ("milliseconds", ms.into()),
                ("minute", (raw[2] & 63).into()),
                ("invalid", (raw[2] & 128 != 0).into()),
                ("raw", hex(raw)),
                ("absolute_utc_known", false.into()),
            ];
            if ms >= 60000 || raw[2] & 63 > 59 {
                r.note(Status::Rejected, "invalid_cp_time", at, at + time)?;
            }
            if time == 7 {
                t.extend([
                    ("hour", (raw[3] & 31).into()),
                    ("summer_time", (raw[3] & 128 != 0).into()),
                    ("day", (raw[4] & 31).into()),
                    ("weekday", (raw[4] >> 5).into()),
                    ("month", (raw[5] & 15).into()),
                    ("year_two_digits", (raw[6] & 127).into()),
                ]);
                if raw[3] & 31 > 23
                    || raw[4] & 31 == 0
                    || raw[5] & 15 == 0
                    || raw[5] & 15 > 12
                    || raw[6] & 127 > 99
                {
                    r.note(
                        Status::Rejected,
                        "invalid_cp56_calendar_fields",
                        at,
                        at + time,
                    )?;
                }
            }
            r.add(
                format!("object[{i}].time"),
                Json::Object(t),
                at..at + time,
                "raw_protocol_clock_timezone_unspecified",
            )?;
            at += time;
        }
    }
    if at != b.len() {
        r.note(Status::Rejected, "asdu_trailing_bytes", at, b.len())?;
    }
    Ok(r)
}
#[derive(Clone, Debug, Default)]
pub struct Session {
    next: [Option<u16>; 2],
    ack: [Option<u16>; 2],
    start_requested: [bool; 2],
    pub active: Option<bool>,
    pub tainted: bool,
}
impl Session {
    pub fn observe(&mut self, direction: u8, bytes: &EvidenceBytes, l: &Limits) -> Result<Report> {
        let mut staged = self.clone();
        let report = staged.observe_staged(direction, bytes, l)?;
        *self = staged;
        Ok(report)
    }
    fn observe_staged(
        &mut self,
        direction: u8,
        bytes: &EvidenceBytes,
        l: &Limits,
    ) -> Result<Report> {
        if direction > 1 {
            return Err(bad("iec104_direction", 0, "direction outside pair"));
        }
        let d = direction as usize;
        let peer = 1 - d;
        let before = self.json();
        let mut r = decode(bytes, l)?;
        match control(bytes.data())? {
            Control::I { send, receive } => {
                if self.next[d].is_some_and(|n| n != send) {
                    self.tainted = true;
                    r.note(Status::Ambiguous, "send_sequence_discontinuity", 2, 4)?;
                }
                self.next[d] = Some((send + 1) & 0x7fff);
                self.ack[d] = Some(receive);
                if self.active == Some(false) {
                    r.note(Status::Ambiguous, "i_format_while_stopped", 2, 6)?;
                }
            }
            Control::S { receive } => self.ack[d] = Some(receive),
            Control::U { function } => match function {
                7 => self.start_requested[d] = true,
                11 => {
                    if !self.start_requested[peer] {
                        r.note(
                            Status::Incomplete,
                            "start_confirmation_without_request",
                            2,
                            3,
                        )?;
                    }
                    self.active = Some(true);
                    self.start_requested[peer] = false;
                }
                19 => self.active = Some(false),
                35 => self.active = Some(false),
                67 | 131 => {}
                _ => {}
            },
        }
        r.add(
            "state_transition",
            Json::object(
                [("before", before), ("after", self.json())]
                    .into_iter()
                    .chain(crate::claims::members(crate::claims::EXECUTION)),
            ),
            0..bytes.len(),
            "capture_order_state_observation",
        )?;
        Ok(r)
    }
    pub fn gap(&mut self) {
        self.next = [None, None];
        self.ack = [None, None];
        self.start_requested = [false, false];
        self.active = None;
        self.tainted = true;
    }
    pub fn json(&self) -> Json {
        Json::object([
            (
                "next_send",
                Json::array(self.next.iter().map(|x| x.map_or(Json::Null, Json::from))),
            ),
            (
                "last_ack",
                Json::array(self.ack.iter().map(|x| x.map_or(Json::Null, Json::from))),
            ),
            ("active", self.active.map_or(Json::Null, Json::from)),
            ("tainted", self.tainted.into()),
        ])
    }
}
