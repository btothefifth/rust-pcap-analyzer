//! Shared IEC 60870-5-104 ASDU type table and bounded semantic-subset decoder
//! (`pcap-evidence.semantic-subset.v2`) over source-bound APDU bytes.
//!
//! Decoded values and command fields are wire observations only, never proof
//! that a field device executed a command or changed physical state.
use super::{control, ApduFramer, Control, ControlDefect, APCI_LEN};
use crate::report::{fail, need, uint, Field, Limits, Record, Report, Value};
use crate::{Framer, Framing};
use pcap_evidence_core::provenance::EvidenceBytes;
use pcap_evidence_core::{ErrorCode, Result};

/// Standard IEC 60870-5-104 ASDU object layout: `(value_bytes, kind, time_bytes)`.
pub(crate) fn asdu_shape(ty: u8) -> Option<(usize, &'static str, usize)> {
    Some(match ty {
        1 => (1, "single_point", 0),
        2 => (1, "single_point", 3),
        3 => (1, "double_point", 0),
        4 => (1, "double_point", 3),
        5 => (2, "step_position", 0),
        6 => (2, "step_position", 3),
        7 => (5, "bitstring32", 0),
        8 => (5, "bitstring32", 3),
        9 => (3, "normalized", 0),
        10 => (3, "normalized", 3),
        11 => (3, "scaled", 0),
        12 => (3, "scaled", 3),
        13 => (5, "float32", 0),
        14 => (5, "float32", 3),
        15 => (5, "integrated_total", 0),
        16 => (5, "integrated_total", 3),
        17 => (3, "protection_event", 3),
        18 => (4, "packed_protection_start", 3),
        19 => (4, "packed_protection_output", 3),
        20 => (5, "packed_single_point", 0),
        21 => (2, "normalized_no_quality", 0),
        30 => (1, "single_point", 7),
        31 => (1, "double_point", 7),
        32 => (2, "step_position", 7),
        33 => (5, "bitstring32", 7),
        34 => (3, "normalized", 7),
        35 => (3, "scaled", 7),
        36 => (5, "float32", 7),
        37 => (5, "integrated_total", 7),
        38 => (3, "protection_event", 7),
        39 => (4, "packed_protection_start", 7),
        40 => (4, "packed_protection_output", 7),
        45 => (1, "single_command", 0),
        46 => (1, "double_command", 0),
        47 => (1, "regulating_command", 0),
        48 => (3, "set_normalized", 0),
        49 => (3, "set_scaled", 0),
        50 => (5, "set_float32", 0),
        51 => (4, "bitstring_command", 0),
        58 => (1, "single_command", 7),
        59 => (1, "double_command", 7),
        60 => (1, "regulating_command", 7),
        61 => (3, "set_normalized", 7),
        62 => (3, "set_scaled", 7),
        63 => (5, "set_float32", 7),
        64 => (4, "bitstring_command", 7),
        70 => (1, "end_initialization", 0),
        100 => (1, "interrogation", 0),
        101 => (1, "counter_interrogation", 0),
        102 => (0, "read_command", 0),
        103 => (0, "clock_sync", 7),
        104 => (2, "test_command", 0),
        105 => (1, "reset_process_command", 0),
        106 => (2, "delay_acquisition", 0),
        107 => (2, "test_command", 7),
        110 => (3, "param_normalized", 0),
        111 => (3, "param_scaled", 0),
        112 => (5, "param_float32", 0),
        113 => (1, "param_activation", 0),
        _ => return None,
    })
}

/// Whether an I-format APDU's ASDU decodes completely: a known type, at least
/// one object, no sequential address overflow, and exactly the bytes its
/// objects need. The same stops as [`decode_report`], without building fields.
pub(crate) fn asdu_complete(apdu: &[u8]) -> bool {
    if apdu.len() < 12 {
        return false;
    }
    let count = usize::from(apdu[7] & 0x7f);
    let sequential = apdu[7] & 0x80 != 0;
    let Some((width, _, time)) = asdu_shape(apdu[6]) else {
        return false;
    };
    if count == 0 {
        return false;
    }
    let object = width + time;
    let expected = if sequential {
        12 + 3 + count * object
    } else {
        12 + count * (3 + object)
    };
    expected == apdu.len()
        && (!sequential || uint(apdu, 12, 3, true) + (count as u64 - 1) <= 0x00ff_ffff)
}

/// Sign-extend a 7-bit VTI value (`-64..=63`) from bits 0..=6.
pub(crate) fn vti_signed(byte: u8) -> i64 {
    let raw = byte & 0x7f;
    if raw & 0x40 != 0 {
        i64::from(raw as i8 | -128i8)
    } else {
        i64::from(raw)
    }
}

/// Decode one framed IEC 104 APDU into a bounded `semantic-subset.v2` report.
pub fn decode_report(raw: &EvidenceBytes, limits: Limits) -> Result<Report<'_>> {
    let mut report = Report::new(raw, "iec104", "apdu_asdu", limits)?;
    let b = raw.data();
    if b.len() < APCI_LEN {
        report.stop(fail(ErrorCode::Truncated, 0, "iec104_apci"), 0);
        return Ok(report);
    }
    if !matches!(ApduFramer.frame(b), Framing::Unit { length } if length == b.len()) {
        report.stop(fail(ErrorCode::ProtocolFraming, 0, "iec104_apci"), 0);
        return Ok(report);
    }
    let ctrl = match control(b) {
        Ok(c) => c,
        Err(ControlDefect::OddReceive) => {
            report.stop(fail(ErrorCode::ProtocolFraming, 4, "iec104_i"), 0);
            return Ok(report);
        }
        Err(ControlDefect::SFormat) => {
            report.stop(fail(ErrorCode::ProtocolFraming, 2, "iec104_s"), 0);
            return Ok(report);
        }
        Err(ControlDefect::UFormat) => {
            report.stop(fail(ErrorCode::ProtocolFraming, 2, "iec104_u"), 0);
            return Ok(report);
        }
    };

    let apci_fields = match ctrl {
        Control::I { send, receive } => vec![
            Field::new("apdu_length", Value::Unsigned(u64::from(b[1])), 1..2),
            Field::new("send_sequence", Value::Unsigned(u64::from(send)), 2..4),
            Field::new(
                "receive_sequence",
                Value::Unsigned(u64::from(receive)),
                4..6,
            ),
        ],
        Control::S { receive } => vec![
            Field::new("apdu_length", Value::Unsigned(u64::from(b[1])), 1..2),
            Field::new(
                "receive_sequence",
                Value::Unsigned(u64::from(receive)),
                4..6,
            ),
        ],
        Control::U { function } => vec![
            Field::new("apdu_length", Value::Unsigned(u64::from(b[1])), 1..2),
            Field::new("u_function", Value::Unsigned(u64::from(function)), 2..3),
        ],
    };
    if let Err(err) = report.add(Record::new("apci", 0..APCI_LEN, apci_fields)) {
        report.stop(err, 0);
        return Ok(report);
    }
    report.advance(APCI_LEN);

    if !matches!(ctrl, Control::I { .. }) {
        return Ok(report);
    }
    if let Err(err) = need(b, 12, 0, "iec104_asdu") {
        report.stop(err, APCI_LEN);
        return Ok(report);
    }
    let ty = b[6];
    let count = usize::from(b[7] & 0x7f);
    let sq = b[7] & 0x80 != 0;
    let cause = b[8] & 0x3f;
    let negative = b[8] & 0x40 != 0;
    let test = b[8] & 0x80 != 0;
    let originator = b[9];
    let common_address = u16::from_le_bytes([b[10], b[11]]);

    let header_fields = vec![
        Field::new("type_id", Value::Unsigned(u64::from(ty)), 6..7),
        Field::new("object_count", Value::Unsigned(count as u64), 7..8),
        Field::bit_field("sequential_addresses", sq, 7, 7),
        Field::new("cause", Value::Unsigned(u64::from(cause)), 8..9),
        Field::bit_field("negative_confirmation", negative, 8, 6),
        Field::bit_field("test", test, 8, 7),
        Field::new("originator", Value::Unsigned(u64::from(originator)), 9..10),
        Field::new(
            "common_address",
            Value::Unsigned(u64::from(common_address)),
            10..12,
        ),
    ];
    if let Err(err) = report.add(Record::new("asdu_header", 6..12, header_fields)) {
        report.stop(err, APCI_LEN);
        return Ok(report);
    }
    report.advance(12);

    if count == 0 {
        report.stop(fail(ErrorCode::ProtocolFraming, 7, "zero_object_count"), 12);
        return Ok(report);
    }
    let Some((width, kind, time)) = asdu_shape(ty) else {
        report.stop(
            fail(
                ErrorCode::UnsupportedTransport,
                12,
                "asdu_type_not_implemented",
            ),
            12,
        );
        return Ok(report);
    };

    let mut at = 12usize;
    let mut first_ioa = 0u64;
    for i in 0..count {
        let obj_start = at;
        let mut fields = Vec::new();
        let ioa = if i == 0 || !sq {
            if let Err(err) = need(b, at, 3, "asdu_address") {
                report.stop(err, obj_start);
                return Ok(report);
            }
            let value = uint(b, at, 3, true);
            if i == 0 {
                first_ioa = value;
            }
            fields.push(Field::new("ioa", Value::Unsigned(value), at..at + 3));
            at += 3;
            value
        } else {
            let value = first_ioa + i as u64;
            if value > 0x00ff_ffff {
                report.stop(
                    fail(ErrorCode::ProtocolFraming, at, "sequential_ioa_overflow"),
                    obj_start,
                );
                return Ok(report);
            }
            fields.push(Field::derived(
                "ioa",
                value,
                12..15,
                "first_ioa_plus_ordinal",
            ));
            value
        };
        let _ = ioa;

        if let Err(err) = need(b, at, width + time, "asdu_value") {
            report.stop(err, obj_start);
            return Ok(report);
        }
        push_value_fields(kind, b, at, width, &mut fields, &mut report);
        at += width;

        if time > 0 {
            push_time_fields(b, at, time, &mut fields, &mut report);
            at += time;
        }
        if let Err(err) = report.add(Record::new(kind, obj_start..at, fields)) {
            report.stop(err, obj_start);
            return Ok(report);
        }
        report.advance(at);
    }

    if at < b.len() {
        report.stop(
            fail(ErrorCode::ProtocolFraming, at, "asdu_trailing_bytes"),
            at,
        );
    }
    Ok(report)
}

/// The qualifier of a set point, of which the highest bit is that of a select, or the whole one
/// of a parameter.
fn push_qualifier(kind: &str, at: usize, byte: u8, fields: &mut Vec<Field>) {
    let command = kind.starts_with("set_");
    let number = if command { byte & 0x7f } else { byte };
    let number = Value::Unsigned(u64::from(number));
    fields.push(Field::new("qualifier", number, at..at + 1));
    if command {
        fields.push(Field::bit_field("select", byte & 0x80 != 0, at, 7));
    }
}

fn push_qds(byte_at: usize, byte: u8, fields: &mut Vec<Field>) {
    fields.push(Field::new(
        "quality_raw",
        Value::Unsigned(u64::from(byte)),
        byte_at..byte_at + 1,
    ));
    fields.push(Field::bit_field("overflow", byte & 0x01 != 0, byte_at, 0));
    fields.push(Field::bit_field("blocked", byte & 0x10 != 0, byte_at, 4));
    fields.push(Field::bit_field(
        "substituted",
        byte & 0x20 != 0,
        byte_at,
        5,
    ));
    fields.push(Field::bit_field(
        "not_topical",
        byte & 0x40 != 0,
        byte_at,
        6,
    ));
    fields.push(Field::bit_field("invalid", byte & 0x80 != 0, byte_at, 7));
}

fn push_value_fields(
    kind: &'static str,
    b: &[u8],
    at: usize,
    width: usize,
    fields: &mut Vec<Field>,
    report: &mut Report<'_>,
) {
    match kind {
        "single_point" => {
            let v = b[at];
            fields.push(Field::bit_field("spi", v & 1 != 0, at, 0));
            fields.push(Field::bit_field("blocked", v & 0x10 != 0, at, 4));
            fields.push(Field::bit_field("substituted", v & 0x20 != 0, at, 5));
            fields.push(Field::bit_field("not_topical", v & 0x40 != 0, at, 6));
            fields.push(Field::bit_field("invalid", v & 0x80 != 0, at, 7));
        }
        "double_point" => {
            let v = b[at];
            fields.push(Field::new(
                "dpi",
                Value::Unsigned(u64::from(v & 3)),
                at..at + 1,
            ));
            fields.push(Field::bit_field("blocked", v & 0x10 != 0, at, 4));
            fields.push(Field::bit_field("substituted", v & 0x20 != 0, at, 5));
            fields.push(Field::bit_field("not_topical", v & 0x40 != 0, at, 6));
            fields.push(Field::bit_field("invalid", v & 0x80 != 0, at, 7));
        }
        "step_position" => {
            let vti = b[at];
            fields.push(Field::new(
                "step_value",
                Value::Signed(vti_signed(vti)),
                at..at + 1,
            ));
            fields.push(Field::bit_field("transient", vti & 0x80 != 0, at, 7));
            push_qds(at + 1, b[at + 1], fields);
        }
        "bitstring32" => {
            let bits = u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
            fields.push(Field::new(
                "bitstring32",
                Value::Unsigned(u64::from(bits)),
                at..at + 4,
            ));
            push_qds(at + 4, b[at + 4], fields);
        }
        "normalized" | "normalized_no_quality" | "set_normalized" | "param_normalized" => {
            let v = i16::from_le_bytes([b[at], b[at + 1]]);
            fields.push(Field::new(
                "numerator",
                Value::Signed(i64::from(v)),
                at..at + 2,
            ));
            if width == 3 {
                if kind == "normalized" {
                    push_qds(at + 2, b[at + 2], fields);
                } else {
                    push_qualifier(kind, at + 2, b[at + 2], fields);
                }
            }
        }
        "scaled" | "set_scaled" | "param_scaled" => {
            let v = i16::from_le_bytes([b[at], b[at + 1]]);
            fields.push(Field::new(
                "scaled",
                Value::Signed(i64::from(v)),
                at..at + 2,
            ));
            if kind == "scaled" {
                push_qds(at + 2, b[at + 2], fields);
            } else {
                push_qualifier(kind, at + 2, b[at + 2], fields);
            }
        }
        "float32" | "set_float32" | "param_float32" => {
            let bits = u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
            fields.push(Field::new(
                "float32_bits",
                Value::Float32Bits(bits),
                at..at + 4,
            ));
            if kind == "float32" {
                push_qds(at + 4, b[at + 4], fields);
            } else {
                push_qualifier(kind, at + 4, b[at + 4], fields);
            }
        }
        "integrated_total" => {
            let counter = i32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
            let q = b[at + 4];
            fields.push(Field::new(
                "counter",
                Value::Signed(i64::from(counter)),
                at..at + 4,
            ));
            fields.push(Field::new(
                "sequence_number",
                Value::Unsigned(u64::from(q & 0x1f)),
                at + 4..at + 5,
            ));
            fields.push(Field::bit_field("carry", q & 0x20 != 0, at + 4, 5));
            fields.push(Field::bit_field("adjusted", q & 0x40 != 0, at + 4, 6));
            fields.push(Field::bit_field("invalid", q & 0x80 != 0, at + 4, 7));
        }
        "protection_event" => {
            let sep = b[at];
            let elapsed = u16::from_le_bytes([b[at + 1], b[at + 2]]);
            fields.push(Field::new(
                "event_state",
                Value::Unsigned(u64::from(sep & 3)),
                at..at + 1,
            ));
            fields.push(Field::bit_field("elapsed_invalid", sep & 0x08 != 0, at, 3));
            fields.push(Field::bit_field("blocked", sep & 0x10 != 0, at, 4));
            fields.push(Field::bit_field("substituted", sep & 0x20 != 0, at, 5));
            fields.push(Field::bit_field("not_topical", sep & 0x40 != 0, at, 6));
            fields.push(Field::bit_field("invalid", sep & 0x80 != 0, at, 7));
            fields.push(Field::new(
                "elapsed_ms",
                Value::RelativeMilliseconds16(elapsed),
                at + 1..at + 3,
            ));
        }
        "packed_protection_start" | "packed_protection_output" => {
            let mask = b[at];
            let qdp = b[at + 1];
            let dur = u16::from_le_bytes([b[at + 2], b[at + 3]]);
            fields.push(Field::new(
                "flags",
                Value::Unsigned(u64::from(mask)),
                at..at + 1,
            ));
            fields.push(Field::new(
                "qdp",
                Value::Unsigned(u64::from(qdp)),
                at + 1..at + 2,
            ));
            fields.push(Field::new(
                "duration_ms",
                Value::RelativeMilliseconds16(dur),
                at + 2..at + 4,
            ));
        }
        "packed_single_point" => {
            let status = u16::from_le_bytes([b[at], b[at + 1]]);
            let change = u16::from_le_bytes([b[at + 2], b[at + 3]]);
            fields.push(Field::new(
                "status_bits",
                Value::Unsigned(u64::from(status)),
                at..at + 2,
            ));
            fields.push(Field::new(
                "change_bits",
                Value::Unsigned(u64::from(change)),
                at + 2..at + 4,
            ));
            push_qds(at + 4, b[at + 4], fields);
        }
        "single_command" => {
            let sco = b[at];
            // IEC 60870-5-101 §7.2.6.15: bit 0 is SCS, bit 1 is reserved (0).
            fields.push(Field::bit_field("scs", sco & 1 != 0, at, 0));
            if sco & 2 != 0 {
                report.warn("single_command_reserved_bit_set", at..at + 1);
            }
            fields.push(Field::new(
                "qualifier",
                Value::Unsigned(u64::from((sco >> 2) & 0x1f)),
                at..at + 1,
            ));
            fields.push(Field::bit_field("select", sco & 0x80 != 0, at, 7));
        }
        "double_command" | "regulating_command" => {
            let cmd = b[at];
            fields.push(Field::new(
                "command_state",
                Value::Unsigned(u64::from(cmd & 3)),
                at..at + 1,
            ));
            fields.push(Field::new(
                "qualifier",
                Value::Unsigned(u64::from((cmd >> 2) & 0x1f)),
                at..at + 1,
            ));
            fields.push(Field::bit_field("select", cmd & 0x80 != 0, at, 7));
        }
        "bitstring_command" => {
            let bits = u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
            fields.push(Field::new(
                "bitstring32",
                Value::Unsigned(u64::from(bits)),
                at..at + 4,
            ));
        }
        "end_initialization" => {
            let coi = b[at];
            fields.push(Field::new(
                "cause_of_initialization",
                Value::Unsigned(u64::from(coi & 0x7f)),
                at..at + 1,
            ));
            fields.push(Field::bit_field(
                "local_parameter_change",
                coi & 0x80 != 0,
                at,
                7,
            ));
        }
        "interrogation" => {
            fields.push(Field::new(
                "qoi",
                Value::Unsigned(u64::from(b[at])),
                at..at + 1,
            ));
        }
        "counter_interrogation" => {
            let qcc = b[at];
            fields.push(Field::new(
                "request_group",
                Value::Unsigned(u64::from(qcc & 0x3f)),
                at..at + 1,
            ));
            fields.push(Field::new(
                "freeze",
                Value::Unsigned(u64::from((qcc >> 6) & 3)),
                at..at + 1,
            ));
        }
        "test_command" => {
            let fbp = u16::from_le_bytes([b[at], b[at + 1]]);
            fields.push(Field::new(
                "fbp",
                Value::Unsigned(u64::from(fbp)),
                at..at + 2,
            ));
        }
        "reset_process_command" => {
            fields.push(Field::new(
                "qrp",
                Value::Unsigned(u64::from(b[at])),
                at..at + 1,
            ));
        }
        "delay_acquisition" => {
            let ms = u16::from_le_bytes([b[at], b[at + 1]]);
            fields.push(Field::new(
                "delay_ms",
                Value::RelativeMilliseconds16(ms),
                at..at + 2,
            ));
        }
        "param_activation" => {
            fields.push(Field::new(
                "qpa",
                Value::Unsigned(u64::from(b[at])),
                at..at + 1,
            ));
        }
        "read_command" | "clock_sync" => {}
        _ => {}
    }
}

fn push_time_fields(
    b: &[u8],
    at: usize,
    time: usize,
    fields: &mut Vec<Field>,
    report: &mut Report<'_>,
) {
    let ms = u16::from_le_bytes([b[at], b[at + 1]]);
    let minute = b[at + 2] & 0x3f;
    let invalid = b[at + 2] & 0x80 != 0;
    fields.push(Field::new(
        "time_ms",
        Value::RelativeMilliseconds16(ms),
        at..at + 2,
    ));
    fields.push(Field::new(
        "time_minute",
        Value::Unsigned(u64::from(minute)),
        at + 2..at + 3,
    ));
    fields.push(Field::bit_field("time_invalid", invalid, at + 2, 7));
    if ms >= 60_000 || minute > 59 {
        report.warn("invalid_cp_time", at..at + time);
    }
    if time == 7 {
        let hour = b[at + 3] & 0x1f;
        let summer = b[at + 3] & 0x80 != 0;
        let day = b[at + 4] & 0x1f;
        let weekday = b[at + 4] >> 5;
        let month = b[at + 5] & 0x0f;
        let year = b[at + 6] & 0x7f;
        fields.push(Field::new(
            "time_hour",
            Value::Unsigned(u64::from(hour)),
            at + 3..at + 4,
        ));
        fields.push(Field::bit_field("time_summer", summer, at + 3, 7));
        fields.push(Field::new(
            "time_day",
            Value::Unsigned(u64::from(day)),
            at + 4..at + 5,
        ));
        fields.push(Field::new(
            "time_weekday",
            Value::Unsigned(u64::from(weekday)),
            at + 4..at + 5,
        ));
        fields.push(Field::new(
            "time_month",
            Value::Unsigned(u64::from(month)),
            at + 5..at + 6,
        ));
        fields.push(Field::new(
            "time_year_two_digits",
            Value::Unsigned(u64::from(year)),
            at + 6..at + 7,
        ));
        if hour > 23 || day == 0 || month == 0 || month > 12 || year > 99 {
            report.warn("invalid_cp56_calendar_fields", at..at + time);
        }
    }
}

pub fn as_json(raw: &EvidenceBytes, limits: Limits) -> pcap_evidence_core::json::Json {
    crate::report::as_json(decode_report(raw, limits))
}
