//! DNP3 object header/value subset over source-bound object bytes. Callers must
//! supply a complete fragment or verified complete application-message assembly;
//! raw APDU headers are never joined into object bytes. Requests add values: those
//! that a WRITE sets (see `writable`), the commands of groups 12 and 41, and bounded
//! Group-70 file control values. READ, the freeze functions, ASSIGN_CLASS and the
//! unsolicited controls only name objects.
//! Group-0 attribute envelopes are
//! decoded only as source-bound typed/hashed evidence; attribute names, device
//! state, security meaning, and vendor semantics are never inferred. Group-70
//! free-format file objects 3--8 are decoded as bounded metadata/content-hash
//! evidence; authentication variation 2 remains opaque.
//! Other writes and unknown variable-width objects remain an undecoded tail.
use crate::report::{fail, need, uint, Field, Limits, Record, Report, Value};
use crate::{provenance::EvidenceBytes, ErrorCode, Result};
use std::ops::Range;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Context {
    ReadHeaders,
    ResponseValues,
    ControlValues,
    WriteValues,
    FileValues,
    ClassHeaders,
    ObjectHeaders,
    UnsupportedFunction,
}
impl Context {
    pub fn from_function(function: u8) -> Self {
        use super::FunctionCode as F;
        match F::from_wire(function) {
            F::Read => Self::ReadHeaders,
            F::Write => Self::WriteValues,
            F::OpenFile | F::CloseFile | F::DeleteFile | F::GetFileInfo | F::AbortFile => {
                Self::FileValues
            }
            F::EnableUnsolicited | F::DisableUnsolicited => Self::ClassHeaders,
            F::ImmediateFreeze
            | F::ImmediateFreezeNoResponse
            | F::FreezeClear
            | F::FreezeClearNoResponse
            | F::AssignClass => Self::ObjectHeaders,
            F::Response | F::UnsolicitedResponse => Self::ResponseValues,
            F::Select | F::Operate | F::DirectOperate | F::DirectOperateNoResponse => {
                Self::ControlValues
            }
            _ => Self::UnsupportedFunction,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::ReadHeaders => "read_object_headers",
            Self::ResponseValues => "response_object_values",
            Self::ControlValues => "control_object_values",
            Self::WriteValues => "write_object_values",
            Self::FileValues => "file_control_values",
            Self::ClassHeaders => "unsolicited_class_headers",
            Self::ObjectHeaders => "request_object_headers",
            Self::UnsupportedFunction => "function_not_in_subset",
        }
    }
}
pub(super) fn time_interval(value: &[u8]) -> (u64, u64, Option<u8>) {
    (
        uint(value, 0, 6, true),
        uint(value, 6, 4, true),
        value.get(10).copied(),
    )
}

#[derive(Clone, Copy)]
pub(crate) enum Shape {
    Packed {
        bits: u8,
    },
    Binary {
        bits: u8,
        time: usize,
    },
    Counter {
        width: usize,
        flags: bool,
        time: usize,
    },
    Analog {
        width: usize,
        flags: bool,
        float: bool,
        signed: bool,
        time: usize,
        status_last: bool,
    },
    Time {
        width: usize,
    },
    TimeAndInterval {
        width: usize,
    },
    Octets {
        width: usize,
    },
    Attribute,
    ControlRelayOutput,
}
pub(crate) fn shape(group: u8, variation: u8) -> Option<Shape> {
    Some(match (group, variation) {
        (0, 0..=253 | 255) => Shape::Attribute,
        (1 | 10 | 80, 1) => Shape::Packed { bits: 1 },
        (3, 1) => Shape::Packed { bits: 2 },
        (1 | 10, 2) | (2 | 11 | 13, 1) => Shape::Binary { bits: 1, time: 0 },
        (4, 1) => Shape::Binary { bits: 2, time: 0 },
        (3, 2) => Shape::Binary { bits: 2, time: 0 },
        (2 | 11 | 13, 2) => Shape::Binary { bits: 1, time: 6 },
        (4, 2) => Shape::Binary { bits: 2, time: 6 },
        (2, 3) => Shape::Binary { bits: 1, time: 2 },
        (4, 3) => Shape::Binary { bits: 2, time: 2 },
        (20..=23, 1) => Shape::Counter {
            width: 4,
            flags: true,
            time: 0,
        },
        (20..=23, 2) => Shape::Counter {
            width: 2,
            flags: true,
            time: 0,
        },
        (21..=23, 5) => Shape::Counter {
            width: 4,
            flags: true,
            time: 6,
        },
        (21..=23, 6) => Shape::Counter {
            width: 2,
            flags: true,
            time: 6,
        },
        (20, 5) | (21, 9) => Shape::Counter {
            width: 4,
            flags: false,
            time: 0,
        },
        (20, 6) | (21, 10) => Shape::Counter {
            width: 2,
            flags: false,
            time: 0,
        },
        (30, 1) => Shape::Analog {
            width: 4,
            flags: true,
            float: false,
            signed: true,
            time: 0,
            status_last: false,
        },
        (30, 2) => Shape::Analog {
            width: 2,
            flags: true,
            float: false,
            signed: true,
            time: 0,
            status_last: false,
        },
        (30, 3) => Shape::Analog {
            width: 4,
            flags: false,
            float: false,
            signed: true,
            time: 0,
            status_last: false,
        },
        (30, 4) => Shape::Analog {
            width: 2,
            flags: false,
            float: false,
            signed: true,
            time: 0,
            status_last: false,
        },
        (30, 5) => Shape::Analog {
            width: 4,
            flags: true,
            float: true,
            signed: false,
            time: 0,
            status_last: false,
        },
        (30, 6) => Shape::Analog {
            width: 8,
            flags: true,
            float: true,
            signed: false,
            time: 0,
            status_last: false,
        },
        (31, 1) => Shape::Analog {
            width: 4,
            flags: true,
            float: false,
            signed: true,
            time: 0,
            status_last: false,
        },
        (31, 2) => Shape::Analog {
            width: 2,
            flags: true,
            float: false,
            signed: true,
            time: 0,
            status_last: false,
        },
        (31, 3) => Shape::Analog {
            width: 4,
            flags: true,
            float: false,
            signed: true,
            time: 6,
            status_last: false,
        },
        (31, 4) => Shape::Analog {
            width: 2,
            flags: true,
            float: false,
            signed: true,
            time: 6,
            status_last: false,
        },
        (31, 5) => Shape::Analog {
            width: 4,
            flags: false,
            float: false,
            signed: true,
            time: 0,
            status_last: false,
        },
        (31, 6) => Shape::Analog {
            width: 2,
            flags: false,
            float: false,
            signed: true,
            time: 0,
            status_last: false,
        },
        (31, 7) => Shape::Analog {
            width: 4,
            flags: true,
            float: true,
            signed: false,
            time: 0,
            status_last: false,
        },
        (31, 8) => Shape::Analog {
            width: 8,
            flags: true,
            float: true,
            signed: false,
            time: 0,
            status_last: false,
        },
        (32 | 33 | 42 | 43, 1 | 3 | 5 | 7) => Shape::Analog {
            width: 4,
            flags: true,
            float: matches!(variation, 5 | 7),
            signed: matches!(variation, 1 | 3),
            time: if matches!(variation, 3 | 7) { 6 } else { 0 },
            status_last: false,
        },
        (32 | 33 | 42 | 43, 2 | 4 | 6 | 8) => Shape::Analog {
            width: if matches!(variation, 2 | 4) { 2 } else { 8 },
            flags: true,
            float: matches!(variation, 6 | 8),
            signed: matches!(variation, 2 | 4),
            time: if matches!(variation, 4 | 8) { 6 } else { 0 },
            status_last: false,
        },
        (34, 1) => Shape::Analog {
            width: 2,
            flags: false,
            float: false,
            signed: false,
            time: 0,
            status_last: false,
        },
        (34, 2) => Shape::Analog {
            width: 4,
            flags: false,
            float: false,
            signed: false,
            time: 0,
            status_last: false,
        },
        (34, 3) => Shape::Analog {
            width: 4,
            flags: false,
            float: true,
            signed: false,
            time: 0,
            status_last: false,
        },
        (40, 1..=4) => Shape::Analog {
            width: match variation {
                1 | 3 => 4,
                2 => 2,
                4 => 8,
                _ => unreachable!(),
            },
            flags: true,
            float: matches!(variation, 3 | 4),
            signed: matches!(variation, 1 | 2),
            time: 0,
            status_last: false,
        },
        (41, 1..=4) => Shape::Analog {
            width: match variation {
                1 | 3 => 4,
                2 => 2,
                4 => 8,
                _ => unreachable!(),
            },
            flags: false,
            float: matches!(variation, 3 | 4),
            signed: matches!(variation, 1 | 2),
            time: 0,
            status_last: true,
        },
        (50, 1 | 3) | (51, 1 | 2) => Shape::Time { width: 6 },
        (50, 2) => Shape::TimeAndInterval { width: 10 },
        (50, 4) => Shape::TimeAndInterval { width: 11 },
        (52, 1 | 2) => Shape::Time { width: 2 },
        (102, 1) => Shape::Counter {
            width: 1,
            flags: false,
            time: 0,
        },
        (110 | 111, 1..=255) => Shape::Octets {
            width: variation.into(),
        },
        (12, 1) => Shape::ControlRelayOutput,
        _ => return None,
    })
}
fn known_header(g: u8, v: u8) -> bool {
    shape(g, v).is_some()
        || (g == 0 && v == 254)
        || (v == 0
            && matches!(
                g,
                1 | 2
                    | 3
                    | 4
                    | 10
                    | 11
                    | 13
                    | 20
                    | 21
                    | 22
                    | 23
                    | 30
                    | 31
                    | 32
                    | 33
                    | 34
                    | 40
                    | 41
                    | 42
                    | 43
                    | 102
                    | 110
                    | 111
            ))
        || (g == 60 && (1..=4).contains(&v))
        || (g == 70 && (2..=8).contains(&v))
}
/// Objects other than the time that a master sets with a WRITE: attributes, outputs, deadbands,
/// internal indications such as the one that tells of a restart, numbers and octet strings.
fn writable(h: &Header) -> bool {
    matches!(h.group, 0 | 34 | 102 | 110) && h.variation != 0 && h.variation != 254
        || matches!((h.group, h.variation), (10 | 80, 1))
}
struct Header {
    group: u8,
    variation: u8,
    qualifier: u8,
    count: Option<usize>,
    first: Option<u64>,
    prefix: usize,
    range_witness: Range<usize>,
}
fn parse_header(b: &[u8], p: &mut usize, out: &mut Report<'_>) -> Result<Header> {
    let start = *p;
    need(b, start, 3, "dnp3_object_header_truncated")?;
    let g = b[start];
    let v = b[start + 1];
    let q = b[start + 2];
    if !known_header(g, v) {
        return Err(fail(
            ErrorCode::UnsupportedTransport,
            start,
            "dnp3_group_variation_outside_subset",
        ));
    }
    let mut fields = vec![
        Field::new("group", Value::Unsigned(g.into()), start..start + 1),
        Field::new("variation", Value::Unsigned(v.into()), start + 1..start + 2),
        Field::new("qualifier", Value::Unsigned(q.into()), start + 2..start + 3),
    ];
    let at = start + 3;
    let prefix_code = q >> 4;
    let range_code = q & 0x0f;
    let (count, first, prefix, end) = match (prefix_code, range_code) {
        (0, 0..=2) => {
            let n = 1usize << usize::from(range_code);
            need(b, at, n * 2, "dnp3_range_truncated")?;
            let first = uint(b, at, n, true);
            let last = uint(b, at + n, n, true);
            if first > last {
                return Err(fail(ErrorCode::InvalidLength, at, "dnp3_inverted_range"));
            }
            let count = usize::try_from(last - first + 1)
                .map_err(|_| fail(ErrorCode::LimitExceeded, at, "dnp3_range_count"))?;
            fields.push(Field::new(
                "range_start",
                Value::Unsigned(first),
                at..at + n,
            ));
            fields.push(Field::new(
                "range_stop",
                Value::Unsigned(last),
                at + n..at + n * 2,
            ));
            (Some(count), Some(first), 0, at + n * 2)
        }
        (0, 6) => (None, None, 0, at),
        (0..=3, 7..=9) => {
            let n = 1usize << usize::from(range_code - 7);
            need(b, at, n, "dnp3_count_truncated")?;
            let count = usize::try_from(uint(b, at, n, true))
                .map_err(|_| fail(ErrorCode::LimitExceeded, at, "dnp3_count"))?;
            fields.push(Field::new(
                "count",
                Value::Unsigned(count as u64),
                at..at + n,
            ));
            let prefix = match prefix_code {
                0 => 0,
                1 => 1,
                2 => 2,
                3 => 4,
                _ => unreachable!(),
            };
            (Some(count), None, prefix, at + n)
        }
        (5, 11) if g == 70 && matches!(v, 2..=8) => {
            need(b, at, 1, "dnp3_file_object_count_truncated")?;
            let count = usize::from(b[at]);
            fields.push(Field::new(
                "count",
                Value::Unsigned(count as u64),
                at..at + 1,
            ));
            (Some(count), None, 0, at + 1)
        }
        _ => {
            return Err(fail(
                ErrorCode::UnsupportedTransport,
                start + 2,
                "dnp3_qualifier_outside_subset",
            ))
        }
    };
    out.add(Record::new("object_header", start..end, fields))?;
    *p = end;
    Ok(Header {
        group: g,
        variation: v,
        qualifier: q,
        count,
        first,
        prefix,
        range_witness: at..end,
    })
}
fn index_field(h: &Header, ordinal: usize, b: &[u8], p: usize) -> Option<Field> {
    if h.prefix > 0 {
        Some(Field::new(
            "point_index",
            Value::Unsigned(uint(b, p, h.prefix, true)),
            p..p + h.prefix,
        ))
    } else {
        h.first.map(|first| {
            Field::derived(
                "point_index",
                first + ordinal as u64,
                h.range_witness.clone(),
                "range_start_plus_record_ordinal",
            )
        })
    }
}
fn is_boolean_attribute(variation: u8) -> bool {
    matches!(
        variation,
        219 | 222 | 225 | 226 | 227 | 230 | 231 | 234 | 237
    )
}
fn file_object_fields(b: &[u8], variation: u8, base: usize, length: usize) -> Result<Vec<Field>> {
    use super::file_object::{layout::*, parse, FileObject, FileObjectError};
    let mut fields = vec![Field::new(
        "length",
        Value::Unsigned(length as u64),
        base..base + 2,
    )];
    let data = base + 2;
    let object_end = data
        .checked_add(length)
        .ok_or_else(|| fail(ErrorCode::InvalidLength, data, "dnp3_file_object_range"))?;
    need(b, data, length, "dnp3_file_object_truncated")?;
    let body = &b[data..object_end];
    let object = parse(variation, body).map_err(|error| match error {
        FileObjectError::Short { .. } => fail(
            ErrorCode::InvalidLength,
            data,
            match variation {
                3 => "dnp3_file_command",
                4 => "dnp3_file_command_status",
                5 => "dnp3_file_transport",
                6 => "dnp3_file_transport_status",
                _ => "dnp3_file_descriptor",
            },
        ),
        FileObjectError::NameRange => fail(ErrorCode::InvalidLength, data, "dnp3_file_name_range"),
        FileObjectError::Variation => fail(
            ErrorCode::UnsupportedTransport,
            data,
            "dnp3_file_object_variation",
        ),
    })?;
    // A field's bytes in the message, from its range in the object body.
    let at = |range: std::ops::Range<usize>| data + range.start..data + range.end;
    let unsigned = |name, range: std::ops::Range<usize>, value: u64| {
        Field::new(name, Value::Unsigned(value), at(range))
    };
    let octets = |name, range: std::ops::Range<usize>| {
        Field::new(
            name,
            Value::OctetsSha256 {
                length: range.len(),
                digest: crate::sha256::digest(&body[range.clone()]),
            },
            at(range),
        )
    };
    match object {
        FileObject::Authentication => {
            return Err(fail(
                ErrorCode::UnsupportedTransport,
                data,
                "dnp3_file_authentication_opaque",
            ));
        }
        FileObject::Command {
            name,
            creation_ms,
            permissions,
            auth_key,
            file_size,
            mode,
            maximum_block_size,
            request_id,
        } => {
            fields.extend([
                unsigned("file_name_offset", command::NAME_OFFSET, name.start as u64),
                unsigned("file_name_length", command::NAME_LENGTH, name.len() as u64),
                Field::new(
                    "creation_time",
                    Value::Milliseconds48(creation_ms),
                    at(command::CREATION),
                ),
                unsigned("permissions", command::PERMISSIONS, permissions.into()),
                octets("auth_key", auth_key),
                unsigned("file_size", command::FILE_SIZE, file_size.into()),
                unsigned("mode", command::MODE, mode.into()),
                unsigned(
                    "maximum_block_size",
                    command::MAXIMUM_BLOCK,
                    maximum_block_size.into(),
                ),
                unsigned("request_id", command::REQUEST_ID, request_id.into()),
            ]);
            if !name.is_empty() {
                fields.push(octets("file_name", name));
            }
        }
        FileObject::CommandStatus {
            handle,
            file_size,
            maximum_block_size,
            request_id,
            status,
            text,
        } => {
            fields.extend([
                unsigned("file_handle", command_status::HANDLE, handle.into()),
                unsigned("file_size", command_status::FILE_SIZE, file_size.into()),
                unsigned(
                    "maximum_block_size",
                    command_status::MAXIMUM_BLOCK,
                    maximum_block_size.into(),
                ),
                unsigned("request_id", command_status::REQUEST_ID, request_id.into()),
                unsigned("status", command_status::STATUS, status.into()),
                Field::derived(
                    "status_text_length",
                    text.len() as u64,
                    at(command_status::STATUS),
                    "file_object_length_minus_fixed_status_header",
                ),
            ]);
            if !text.is_empty() {
                fields.push(octets("status_text", text));
            }
        }
        FileObject::Transport {
            handle,
            block,
            content,
        } => {
            fields.extend([
                unsigned("file_handle", transport::HANDLE, handle.into()),
                unsigned("block_number", transport::BLOCK, block.into()),
                Field::derived(
                    "content_length",
                    content.len() as u64,
                    at(transport::BLOCK),
                    "file_object_length_minus_fixed_transport_header",
                ),
            ]);
            if !content.is_empty() {
                fields.push(octets("content", content));
            }
        }
        FileObject::TransportStatus {
            handle,
            block,
            status,
            text,
        } => {
            fields.extend([
                unsigned("file_handle", transport_status::HANDLE, handle.into()),
                unsigned("block_number", transport_status::BLOCK, block.into()),
                unsigned("status", transport_status::STATUS, status.into()),
                Field::derived(
                    "status_text_length",
                    text.len() as u64,
                    at(transport_status::STATUS),
                    "file_object_length_minus_fixed_status_header",
                ),
            ]);
            if !text.is_empty() {
                fields.push(octets("status_text", text));
            }
        }
        FileObject::Descriptor {
            name,
            file_type,
            file_size,
            creation_ms,
            permissions,
            request_id,
        } => {
            fields.extend([
                unsigned(
                    "file_name_offset",
                    descriptor::NAME_OFFSET,
                    name.start as u64,
                ),
                unsigned(
                    "file_name_length",
                    descriptor::NAME_LENGTH,
                    name.len() as u64,
                ),
                unsigned("file_type", descriptor::FILE_TYPE, file_type.into()),
                unsigned("file_size", descriptor::FILE_SIZE, file_size.into()),
                Field::new(
                    "creation_time",
                    Value::Milliseconds48(creation_ms),
                    at(descriptor::CREATION),
                ),
                unsigned("permissions", descriptor::PERMISSIONS, permissions.into()),
                unsigned("request_id", descriptor::REQUEST_ID, request_id.into()),
            ]);
            if !name.is_empty() {
                fields.push(octets("file_name", name));
            }
        }
        FileObject::Specification { bytes } => {
            fields.push(Field::derived(
                "file_specification_length",
                bytes.len() as u64,
                base..base + 2,
                "file_object_payload_length",
            ));
            fields.push(octets("file_specification", bytes));
        }
    }
    Ok(fields)
}
fn objects(b: &[u8], p: &mut usize, h: &Header, out: &mut Report<'_>) -> Result<()> {
    let Some(count) = h.count else {
        return Err(fail(
            ErrorCode::UnsupportedTransport,
            *p,
            "dnp3_all_objects_response_has_no_count",
        ));
    };
    if count > out.limits.max_records.saturating_sub(out.records.len()) {
        return Err(fail(
            ErrorCode::LimitExceeded,
            *p,
            "dnp3_object_count_budget",
        ));
    }
    if h.group == 70 && h.qualifier == 0x5b {
        for _ in 0..count {
            let length_at = *p;
            need(b, length_at, 2, "dnp3_file_object_length_truncated")?;
            let length = usize::from(uint(b, length_at, 2, true) as u16);
            let end = length_at
                .checked_add(2)
                .and_then(|at| at.checked_add(length))
                .ok_or_else(|| {
                    fail(
                        ErrorCode::InvalidLength,
                        length_at,
                        "dnp3_file_object_range",
                    )
                })?;
            need(b, length_at + 2, length, "dnp3_file_object_truncated")?;
            let fields = file_object_fields(b, h.variation, length_at, length)?;
            out.add(Record::new("file_object", length_at..end, fields))?;
            *p = end;
        }
        return Ok(());
    }
    let s = shape(h.group, h.variation).ok_or_else(|| {
        fail(
            ErrorCode::UnsupportedTransport,
            *p,
            "dnp3_response_variation_has_no_value_width",
        )
    })?;
    if matches!(s, Shape::Attribute) {
        for ordinal in 0..count {
            let at = *p;
            need(b, at, h.prefix + 2, "dnp3_attribute_envelope_truncated")?;
            let data = at + h.prefix;
            let data_type = b[data];
            let encoded_length = usize::from(b[data + 1]);
            // Attribute-list data type 255 uses the one-byte length as an
            // offset from 256.  The ordinary list type 254 uses the raw
            // length.  Keep the encoded octet and the effective value span
            // separate so the report never loses wire identity.
            let length = if data_type == 255 {
                256 + encoded_length
            } else {
                encoded_length
            };
            let value_start = data + 2;
            need(b, value_start, length, "dnp3_attribute_value_truncated")?;
            let value_end = value_start + length;
            let mut fields = Vec::new();
            if let Some(f) = index_field(h, ordinal, b, at) {
                fields.push(f);
            }
            fields.push(Field::new(
                "data_type",
                Value::Unsigned(data_type.into()),
                data..data + 1,
            ));
            fields.push(Field::new(
                "length",
                Value::Unsigned(encoded_length as u64),
                data + 1..data + 2,
            ));
            if data_type == 255 {
                fields.push(Field::derived(
                    "value_length",
                    length as u64,
                    data + 1..data + 2,
                    "extended_attribute_length_plus_256",
                ));
            }
            let value = match data_type {
                // Keep arbitrary device metadata hash-only in semantic JSON.
                1 | 5 | 6 => Value::OctetsSha256 {
                    length,
                    digest: crate::sha256::digest(&b[value_start..value_end]),
                },
                2 => match length {
                    1 | 2 | 4 => Value::Unsigned(uint(b, value_start, length, true)),
                    _ => {
                        return Err(fail(
                            ErrorCode::UnsupportedTransport,
                            value_start,
                            "dnp3_attribute_unsigned_width",
                        ))
                    }
                },
                3 => {
                    let signed = match length {
                        1 => i64::from(b[value_start] as i8),
                        2 => i64::from(uint(b, value_start, length, true) as u16 as i16),
                        4 => i64::from(uint(b, value_start, length, true) as u32 as i32),
                        _ => {
                            return Err(fail(
                                ErrorCode::UnsupportedTransport,
                                value_start,
                                "dnp3_attribute_signed_width",
                            ))
                        }
                    };
                    if is_boolean_attribute(h.variation) && signed != 0 && signed != 1 {
                        out.warn("dnp3_attribute_boolean_non_binary", value_start..value_end);
                    }
                    if is_boolean_attribute(h.variation) && (signed == 0 || signed == 1) {
                        Value::Boolean(signed == 1)
                    } else {
                        Value::Signed(signed)
                    }
                }
                4 => match length {
                    4 => Value::Float32Bits(uint(b, value_start, length, true) as u32),
                    8 => Value::Float64Bits(uint(b, value_start, length, true)),
                    _ => {
                        return Err(fail(
                            ErrorCode::UnsupportedTransport,
                            value_start,
                            "dnp3_attribute_float_width",
                        ))
                    }
                },
                7 if length == 6 => Value::Milliseconds48(uint(b, value_start, length, true)),
                7 => {
                    return Err(fail(
                        ErrorCode::UnsupportedTransport,
                        value_start,
                        "dnp3_attribute_time_width",
                    ))
                }
                254 | 255 if length % 2 == 0 => {
                    for (ordinal, entry) in b[value_start..value_end].chunks_exact(2).enumerate() {
                        let entry_at = value_start + ordinal * 2;
                        let entry_fields = vec![
                            Field::new(
                                "variation",
                                Value::Unsigned(entry[0].into()),
                                entry_at..entry_at + 1,
                            ),
                            Field::new(
                                "properties",
                                Value::Unsigned(entry[1].into()),
                                entry_at + 1..entry_at + 2,
                            ),
                        ];
                        out.add(Record::new(
                            "attribute_list_entry",
                            entry_at..entry_at + 2,
                            entry_fields,
                        ))?;
                    }
                    fields.push(Field::derived(
                        "list_entry_count",
                        (length / 2) as u64,
                        value_start..value_end,
                        "attribute_list_pairs",
                    ));
                    Value::OctetsSha256 {
                        length,
                        digest: crate::sha256::digest(&b[value_start..value_end]),
                    }
                }
                254 | 255 => {
                    return Err(fail(
                        ErrorCode::UnsupportedTransport,
                        value_start,
                        "dnp3_attribute_list_width",
                    ))
                }
                _ => {
                    out.warn("dnp3_attribute_data_type_opaque", data..value_end);
                    Value::OctetsSha256 {
                        length,
                        digest: crate::sha256::digest(&b[value_start..value_end]),
                    }
                }
            };
            fields.push(Field::new("value", value, value_start..value_end));
            out.add(Record::new("attribute_value", at..value_end, fields))?;
            *p = value_end;
        }
        return Ok(());
    }
    if let Shape::Packed { bits } = s {
        if h.first.is_none() || h.prefix != 0 {
            return Err(fail(
                ErrorCode::UnsupportedTransport,
                *p,
                "dnp3_packed_requires_range_qualifier",
            ));
        }
        let bits = usize::from(bits);
        let bytes = (count * bits).div_ceil(8);
        need(b, *p, bytes, "dnp3_packed_truncated")?;
        for ordinal in 0..count {
            let bit_offset = ordinal * bits;
            let at = *p + bit_offset / 8;
            let mut fields = Vec::new();
            if let Some(f) = index_field(h, ordinal, b, *p) {
                fields.push(f);
            }
            if bits == 1 {
                fields.push(Field::bit_field(
                    "value",
                    b[at] & (1 << (bit_offset % 8)) != 0,
                    at,
                    (bit_offset % 8) as u8,
                ));
            } else {
                let mask = (1u8 << bits) - 1;
                fields.push(Field::new(
                    "value",
                    Value::Unsigned(u64::from((b[at] >> (bit_offset % 8)) & mask)),
                    at..at + 1,
                ));
            }
            out.add(Record::new("object_value", at..at + 1, fields))?;
        }
        *p += bytes;
        return Ok(());
    }
    let width = match s {
        Shape::Binary { time, .. } => 1 + time,
        Shape::Counter { width, flags, time } => width + usize::from(flags) + time,
        Shape::Analog {
            width,
            flags,
            time,
            status_last,
            ..
        } => width + usize::from(flags) + time + usize::from(status_last),
        Shape::Time { width } => width,
        Shape::TimeAndInterval { width } => width,
        Shape::Octets { width } => width,
        Shape::Attribute => unreachable!(),
        Shape::ControlRelayOutput => 11,
        Shape::Packed { .. } => 0,
    };
    for ordinal in 0..count {
        let at = *p;
        need(b, at, h.prefix + width, "dnp3_object_value_truncated")?;
        let mut fields = Vec::new();
        if let Some(f) = index_field(h, ordinal, b, at) {
            fields.push(f);
        }
        let data = at + h.prefix;
        match s {
            Shape::Binary { bits, time } => {
                fields.push(Field::new(
                    "flags",
                    Value::Unsigned(b[data].into()),
                    data..data + 1,
                ));
                if bits == 1 {
                    fields.push(Field::bit_field("value", b[data] & 0x80 != 0, data, 7));
                } else {
                    fields.push(Field::new(
                        "value",
                        Value::Unsigned(u64::from((b[data] >> 6) & 0x03)),
                        data..data + 1,
                    ));
                }
                if time > 0 {
                    let n = uint(b, data + 1, time, true);
                    fields.push(Field::new(
                        "time",
                        if time == 6 {
                            Value::Milliseconds48(n)
                        } else {
                            Value::RelativeMilliseconds16(n as u16)
                        },
                        data + 1..data + 1 + time,
                    ));
                }
            }
            Shape::Counter { width, flags, time } => {
                if flags {
                    fields.push(Field::new(
                        "flags",
                        Value::Unsigned(b[data].into()),
                        data..data + 1,
                    ));
                }
                let v = data + usize::from(flags);
                let n = uint(b, v, width, true);
                fields.push(Field::new("value", Value::Unsigned(n), v..v + width));
                if time > 0 {
                    let time_value = uint(b, v + width, time, true);
                    fields.push(Field::new(
                        "time",
                        if time == 6 {
                            Value::Milliseconds48(time_value)
                        } else {
                            Value::RelativeMilliseconds16(time_value as u16)
                        },
                        v + width..v + width + time,
                    ));
                }
            }
            Shape::Analog {
                width,
                flags,
                float,
                signed,
                time,
                status_last,
            } => {
                if flags {
                    fields.push(Field::new(
                        "flags",
                        Value::Unsigned(b[data].into()),
                        data..data + 1,
                    ));
                }
                let v = data + usize::from(flags);
                let n = uint(b, v, width, true);
                let value = if float {
                    if width == 4 {
                        Value::Float32Bits(n as u32)
                    } else {
                        Value::Float64Bits(n)
                    }
                } else if signed {
                    if width == 2 {
                        Value::Signed(i64::from(n as u16 as i16))
                    } else {
                        Value::Signed(i64::from(n as u32 as i32))
                    }
                } else {
                    Value::Unsigned(n)
                };
                fields.push(Field::new("value", value, v..v + width));
                if time > 0 {
                    fields.push(Field::new(
                        "time",
                        Value::Milliseconds48(uint(b, v + width, time, true)),
                        v + width..v + width + time,
                    ));
                }
                if status_last {
                    fields.push(Field::new(
                        "command_status",
                        Value::Unsigned(b[v + width].into()),
                        v + width..v + width + 1,
                    ));
                }
            }
            Shape::Time { width } => fields.push(Field::new(
                if width == 6 { "time" } else { "time_delay" },
                if width == 6 {
                    Value::Milliseconds48(uint(b, data, width, true))
                } else {
                    Value::Unsigned(uint(b, data, width, true))
                },
                data..data + width,
            )),
            Shape::TimeAndInterval { .. } => {
                let (time, interval, units) = time_interval(&b[data..data + width]);
                fields.push(Field::new(
                    "time",
                    Value::Milliseconds48(time),
                    data..data + 6,
                ));
                fields.push(Field::new(
                    "interval",
                    Value::Unsigned(interval),
                    data + 6..data + 10,
                ));
                if let Some(units) = units {
                    fields.push(Field::new(
                        "interval_units",
                        Value::Unsigned(units.into()),
                        data + 10..data + 11,
                    ));
                }
            }
            Shape::Octets { width } => fields.push(Field::new(
                "value",
                Value::OctetsSha256 {
                    length: width,
                    digest: crate::sha256::digest(&b[data..data + width]),
                },
                data..data + width,
            )),
            Shape::Attribute => unreachable!(),
            Shape::ControlRelayOutput => {
                fields.extend([
                    Field::new(
                        "control_code",
                        Value::Unsigned(b[data].into()),
                        data..data + 1,
                    ),
                    Field::new(
                        "count",
                        Value::Unsigned(b[data + 1].into()),
                        data + 1..data + 2,
                    ),
                    Field::new(
                        "on_time_ms",
                        Value::Unsigned(uint(b, data + 2, 4, true)),
                        data + 2..data + 6,
                    ),
                    Field::new(
                        "off_time_ms",
                        Value::Unsigned(uint(b, data + 6, 4, true)),
                        data + 6..data + 10,
                    ),
                    Field::new(
                        "status",
                        Value::Unsigned(b[data + 10].into()),
                        data + 10..data + 11,
                    ),
                ]);
            }
            Shape::Packed { .. } => {}
        }
        out.add(Record::new(
            "object_value",
            at..at + h.prefix + width,
            fields,
        ))?;
        *p += h.prefix + width;
    }
    Ok(())
}

pub fn decode(source: &EvidenceBytes, context: Context, limits: Limits) -> Result<Report<'_>> {
    let mut out = Report::new(source, "dnp3", context.name(), limits)?;
    if context == Context::UnsupportedFunction {
        out.stop(
            fail(
                ErrorCode::UnsupportedTransport,
                0,
                "dnp3_application_function_not_in_subset",
            ),
            0,
        );
        return Ok(out);
    }
    let b = source.data();
    let mut p = 0;
    if b.is_empty()
        && matches!(
            context,
            Context::ReadHeaders
                | Context::ControlValues
                | Context::WriteValues
                | Context::FileValues
                | Context::ClassHeaders
                | Context::ObjectHeaders
        )
    {
        out.stop(
            fail(
                ErrorCode::ProtocolFraming,
                0,
                "dnp3_workflow_objects_required",
            ),
            0,
        );
        return Ok(out);
    }
    while p < b.len() {
        let result = (|| -> Result<()> {
            let start = p;
            let h = parse_header(b, &mut p, &mut out)?;
            if context == Context::ReadHeaders
                && h.group == 0
                && h.variation == 254
                && b[start + 2] != 0
            {
                return Err(fail(
                    ErrorCode::UnsupportedTransport,
                    start + 2,
                    "dnp3_attribute_all_request_requires_range",
                ));
            }
            if context == Context::WriteValues {
                let time = h.group == 50 && matches!(h.variation, 1 | 3);
                if time && (b[start + 2], h.count) != (7, Some(1)) {
                    return Err(fail(
                        ErrorCode::UnsupportedTransport,
                        start,
                        "dnp3_time_write_requires_count_one",
                    ));
                }
                if !time && !writable(&h) {
                    return Err(fail(
                        ErrorCode::UnsupportedTransport,
                        start,
                        "dnp3_write_object_outside_subset",
                    ));
                }
            }
            if context == Context::FileValues && !(h.group == 70 && h.qualifier == 0x5b) {
                return Err(fail(
                    ErrorCode::UnsupportedTransport,
                    start,
                    "dnp3_file_control_requires_group70_free_format",
                ));
            }
            if context == Context::ClassHeaders
                && (h.group != 60 || !matches!(h.variation, 2..=4) || b[start + 2] != 6)
            {
                return Err(fail(
                    ErrorCode::UnsupportedTransport,
                    start,
                    "dnp3_unsolicited_control_requires_class_all_objects",
                ));
            }
            let command = matches!((h.group, h.variation), (12, 1) | (41, 1..=4));
            if context == Context::ControlValues && !command {
                return Err(fail(
                    ErrorCode::UnsupportedTransport,
                    p,
                    "dnp3_control_function_object_mismatch",
                ));
            }
            if matches!(
                context,
                Context::ReadHeaders | Context::ClassHeaders | Context::ObjectHeaders
            ) {
                if h.prefix != 0 {
                    let Some(count) = h.count else {
                        return Err(fail(
                            ErrorCode::UnsupportedTransport,
                            p,
                            "dnp3_read_index_list_without_count",
                        ));
                    };
                    for ordinal in 0..count {
                        need(b, p, h.prefix, "dnp3_read_index_truncated")?;
                        let index = uint(b, p, h.prefix, true);
                        out.add(Record::new(
                            "read_point_selector",
                            p..p + h.prefix,
                            vec![Field::new(
                                "point_index",
                                Value::Unsigned(index),
                                p..p + h.prefix,
                            )],
                        ))?;
                        p += h.prefix;
                        if ordinal == count.saturating_sub(1) {
                            out.advance(p);
                        }
                    }
                }
            } else {
                objects(b, &mut p, &h, &mut out)?;
            }
            Ok(())
        })();
        if let Err(e) = result {
            out.stop(e, p);
            return Ok(out);
        }
        out.advance(p);
    }
    Ok(out)
}

pub fn fragment_json(
    fragment: &crate::dnp3::ApplicationFragment,
    limits: Limits,
) -> crate::json::Json {
    let result = (|| -> Result<Report<'_>> {
        if !fragment.first() || !fragment.final_fragment() {
            let mut out = Report::new(
                fragment.objects(),
                "dnp3",
                "incomplete_application_message",
                limits,
            )?;
            out.stop(
                fail(
                    ErrorCode::Truncated,
                    0,
                    "dnp3_application_fragment_needs_assembly",
                ),
                0,
            );
            return Ok(out);
        }
        decode(
            fragment.objects(),
            Context::from_function(fragment.function()),
            limits,
        )
    })();
    crate::report::as_json(result)
}

/// Decode a complete application message assembled from verified fragments.
/// The message bytes remain source-bound, while the semantic report can span
/// an object split across application-fragment boundaries.
pub fn message_json(objects: &EvidenceBytes, function: u8, limits: Limits) -> crate::json::Json {
    crate::report::as_json(decode(objects, Context::from_function(function), limits))
}

/// Projection adapter for a message whose completeness was decided by the root
/// reassembler. Incomplete bodies retain their exact hash/tail and never become
/// a decoded message merely because their captured prefix ends at an object.
pub fn assembled_message_json(
    objects: &EvidenceBytes,
    function: u8,
    complete: bool,
    limits: Limits,
) -> crate::json::Json {
    if complete {
        return message_json(objects, function, limits);
    }
    crate::report::as_json((|| {
        let mut out = Report::new(objects, "dnp3", "incomplete_application_message", limits)?;
        out.stop(
            fail(
                ErrorCode::Truncated,
                0,
                "dnp3_application_message_incomplete",
            ),
            0,
        );
        Ok(out)
    })())
}
