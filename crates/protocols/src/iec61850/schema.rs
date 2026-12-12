//! Shared interpretation after the bounded BER walk. Elements point into
//! the BER body. Every exposed range includes the eight-byte APDU header.
use super::HEADER_LEN;
use crate::{
    ber::{self, Element},
    depth::model::{bad, uint, Note, Status},
};
use pcap_evidence_core::{json::Json, sha256, Result};
use std::ops::Range;

pub(super) fn extent(e: &Element) -> Range<usize> {
    HEADER_LEN + e.header.start..HEADER_LEN + e.end
}
pub(super) fn content(e: &Element) -> Range<usize> {
    HEADER_LEN + e.content.start..HEADER_LEN + e.content.end
}

pub(super) struct Field<'a> {
    pub element: &'a Element,
    pub name: &'static str,
    pub value: Value<'a>,
}

pub(super) enum Value<'a> {
    Number(u32),
    Flag(bool),
    Time,
    Identifier,
    Data,
    Asdus(Vec<Vec<Field<'a>>>),
    Samples,
    Unknown,
}

#[derive(Clone, Copy, PartialEq)]
enum Section {
    Goose,
    Sv,
    Asdu,
}

fn number(e: &Element, raw: &[u8], asdu_count: bool) -> Result<u32> {
    let (max, width, field) = if asdu_count {
        (u32::from(u16::MAX), 3, "sv_no_asdu")
    } else {
        (u32::MAX, 5, "goose_integer")
    };
    // Allow leading zero padding, including the sign octet for u32::MAX.
    if raw.is_empty() || raw.len() > width || raw[0] & 0x80 != 0 {
        return Err(bad(
            field,
            content(e).start,
            "expected nonnegative integer within profile",
        ));
    }
    let n = uint(raw, false)?;
    if n > u64::from(max) {
        return Err(bad(
            field,
            content(e).start,
            "integer exceeds profile range",
        ));
    }
    Ok(n as u32)
}

fn note(notes: &mut Vec<Note>, e: &Element, status: Status, code: &'static str) {
    notes.push(Note {
        status,
        code,
        range: extent(e),
    });
}

pub(super) fn read<'a>(
    goose: bool,
    root: &'a Element,
    body: &[u8],
) -> Result<(Vec<Field<'a>>, Vec<Note>)> {
    if !root.is(1, u32::from(goose)) || !root.constructed || root.end != body.len() {
        return Err(bad(
            "iec61850_ber",
            HEADER_LEN,
            "expected one matching application PDU",
        ));
    }
    let mut notes = Vec::new();
    let section = if goose { Section::Goose } else { Section::Sv };
    let values = fields(section, root, body, &mut notes)?;
    Ok((values, notes))
}

fn fields<'a>(
    section: Section,
    parent: &'a Element,
    body: &[u8],
    notes: &mut Vec<Note>,
) -> Result<Vec<Field<'a>>> {
    use Section::*;
    use Value::*;
    let mut out = Vec::with_capacity(parent.children.len());
    let mut seen = 0u16;
    let mut duplicates = 0u16;
    let mut declared = None;
    let mut observed = None;
    for e in &parent.children {
        let raw = &body[e.content.clone()];
        let known = e.class == 2
            && match section {
                Goose => e.tag <= 11,
                Sv => matches!(e.tag, 0 | 2),
                Asdu => e.tag <= 8,
            };
        if !known {
            let code = match section {
                Goose if e.class != 2 => "goose_unknown_class",
                Goose => "goose_unknown_field",
                Sv => "sv_security_or_unknown_field",
                Asdu if e.class != 2 => "sv_unknown_tag_class",
                Asdu => "sv_unknown_field",
            };
            note(notes, e, Status::Unsupported, code);
            out.push(Field {
                element: e,
                name: "unknown_field",
                value: Unknown,
            });
            continue;
        }
        let bit = 1u16 << e.tag;
        if seen & bit != 0 {
            let code = match section {
                Goose => "duplicate_goose_field",
                Sv if e.tag == 0 => "duplicate_no_asdu",
                Sv => "duplicate_sv_sequence",
                Asdu => "duplicate_sv_field",
            };
            duplicates |= bit;
            note(notes, e, Status::Ambiguous, code);
        } else if seen > bit {
            note(notes, e, Status::Rejected, "iec61850_field_out_of_order");
        }
        seen |= bit;
        if e.constructed != matches!((section, e.tag), (Goose, 11) | (Sv, 2)) {
            return Err(bad(
                "iec61850_form",
                extent(e).start,
                "unexpected BER construction",
            ));
        }
        let (name, value) = match (section, e.tag) {
            (Goose, 0) => ("gocb_ref", Identifier),
            (Goose, 2) | (Asdu, 1) => ("dataset", Identifier),
            (Goose, 3) => ("go_id", Identifier),
            (Goose, 1 | 5 | 6 | 8 | 10) => {
                let n = number(e, raw, false)?;
                let name = match e.tag {
                    1 => "time_allowed_to_live_ms",
                    5 => "st_num",
                    6 => "sq_num",
                    8 => "conf_rev",
                    _ => {
                        declared = Some(n);
                        "num_dataset_entries"
                    }
                };
                (name, Number(n))
            }
            (Goose, 7 | 9) => {
                if raw.len() != 1 {
                    return Err(bad("goose_boolean", content(e).start, "expected one byte"));
                }
                (
                    if e.tag == 7 {
                        "simulation"
                    } else {
                        "needs_commissioning"
                    },
                    Flag(raw[0] != 0),
                )
            }
            (Goose, 4) | (Asdu, 4) => {
                if raw.len() != 8 {
                    return Err(bad(
                        "iec61850_time",
                        content(e).start,
                        "UTC time is eight bytes",
                    ));
                }
                (
                    if section == Goose {
                        "event_time"
                    } else {
                        "reference_time"
                    },
                    Time,
                )
            }
            (Goose, 11) => {
                observed = Some(e.children.len());
                for child in &e.children {
                    check_data(child, body, notes);
                }
                ("all_data", Data)
            }
            (Sv, 0) => {
                let n = number(e, raw, true)?;
                declared = Some(n);
                ("no_asdu", Number(n))
            }
            (Sv, 2) => {
                observed = Some(e.children.len());
                let mut asdus = Vec::with_capacity(e.children.len());
                for a in &e.children {
                    if !a.is(0, 16) || !a.constructed {
                        return Err(bad("sv_asdu", extent(a).start, "ASDU must be SEQUENCE"));
                    }
                    asdus.push(fields(Asdu, a, body, notes)?);
                }
                ("asdus", Asdus(asdus))
            }
            (Asdu, 0) => ("sv_id", Identifier),
            (Asdu, 7) => {
                note(
                    notes,
                    e,
                    Status::Unsupported,
                    "sequence_data_requires_explicit_dataset_model",
                );
                ("sequence_data", Samples)
            }
            (Asdu, 2 | 3 | 5 | 6 | 8) => {
                let (name, width) = match e.tag {
                    2 => ("sample_count", 2),
                    3 => ("configuration_revision", 4),
                    5 => ("sample_synchronization", 1),
                    6 => ("sample_rate", 2),
                    _ => ("sample_mode", 1),
                };
                if raw.len() != width {
                    return Err(bad(
                        "sv_field_width",
                        content(e).start,
                        "fixed field width mismatch",
                    ));
                }
                // These are fixed-width unsigned wire fields, independent of
                // the high bit. They do not use the GOOSE sign-octet rule.
                let n = uint(raw, false)? as u32;
                if e.tag == 8 && n > 2 {
                    note(notes, e, Status::Unsupported, "sv_unknown_sample_mode");
                }
                (name, Number(n))
            }
            _ => unreachable!("known context tags checked above"),
        };
        out.push(Field {
            element: e,
            name,
            value,
        });
    }
    let (required, missing, count_tags, mismatch): (&[u32], _, _, _) = match section {
        Goose => (
            &[0, 1, 2, 4, 5, 6, 8, 10, 11],
            "required_goose_field_missing",
            (1 << 10) | (1 << 11),
            "dataset_count_mismatch",
        ),
        Sv => (
            &[0, 2],
            "required_sv_envelope_field_missing",
            1 | (1 << 2),
            "sv_asdu_count_mismatch",
        ),
        Asdu => (&[0, 2, 3, 5, 7], "required_sv_field_missing", 0, ""),
    };
    for &tag in required {
        if seen & (1 << tag) == 0 {
            note(notes, parent, Status::Incomplete, missing);
        }
    }
    if let (Some(n), Some(actual)) = (declared, observed) {
        if duplicates & count_tags == 0 && n as usize != actual {
            note(notes, parent, Status::Rejected, mismatch);
        }
    }
    Ok(out)
}

// Only schema-recognized containers are entered. Content of unknown choices
// stays opaque even when the BER construction bit was set.
pub(super) fn data_kind(e: &Element, body: &[u8]) -> Option<&'static str> {
    if e.class != 2 {
        return None;
    }
    let raw = &body[e.content.clone()];
    match (e.tag, e.constructed, raw.len()) {
        (1, true, _) => Some("array"),
        (2, true, _) => Some("structure"),
        (3, false, 1) => Some("boolean"),
        (4, false, _) if ber::mms_bit_string(raw).is_some() => Some("bit_string"),
        (5, false, 1..=8) => Some("integer"),
        (6, false, 1..) if ber::mms_unsigned_bytes(raw).len() <= 8 => Some("unsigned"),
        (7, false, _) => Some("floating_point_encoding"),
        (9, false, _) => Some("octet_string"),
        (10 | 16, false, _) => Some("string_bytes"),
        (12, false, 4 | 6) => Some("binary_time_raw"),
        (17, false, 8) => Some("utc_time_raw"),
        _ => None,
    }
}

fn check_data(e: &Element, body: &[u8], notes: &mut Vec<Note>) {
    if data_kind(e, body).is_none() {
        note(notes, e, Status::Unsupported, "goose_data_choice_or_shape");
    } else {
        for child in &e.children {
            check_data(child, body, notes);
        }
    }
}

pub(super) fn digest(raw: &[u8]) -> Json {
    Json::object([
        ("octets", Json::int(raw.len())),
        ("sha256", sha256::hex(&sha256::digest(raw)).into()),
    ])
}

/// The first four bytes are seconds and the next three a binary fraction.
/// The eighth byte describes the sender's time-quality indication.
pub(super) fn time(raw: &[u8]) -> Json {
    let q = raw[7];
    Json::object([
        (
            "seconds",
            u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]).into(),
        ),
        (
            "fraction_24",
            u32::from_be_bytes([0, raw[4], raw[5], raw[6]])
                .to_string()
                .into(),
        ),
        ("quality", q.into()),
        ("clock_synchronized", (q & 0x20 == 0).into()),
        ("leap_second_known", (q & 0x80 != 0).into()),
        ("clock_failure", (q & 0x40 != 0).into()),
        ("clock_not_synchronized", (q & 0x20 != 0).into()),
        ("accuracy_code", (q & 0x1f).into()),
    ])
}

pub(super) fn record(e: &Element, name: &'static str, value: Json) -> Json {
    let span = extent(e);
    let data = content(e);
    Json::object([
        ("name", name.into()),
        ("class", e.class.into()),
        ("tag", e.tag.into()),
        ("constructed", e.constructed.into()),
        ("start", Json::int(span.start)),
        ("end", Json::int(span.end)),
        ("value_start", Json::int(data.start)),
        ("value_end", Json::int(data.end)),
        ("value", value),
    ])
}

pub(super) fn data_summary(e: &Element, body: &[u8]) -> Json {
    let kind = data_kind(e, body);
    let value = if e.constructed && kind.is_some() {
        Json::array(e.children.iter().map(|child| data_summary(child, body)))
    } else {
        digest(&body[e.content.clone()])
    };
    record(e, kind.unwrap_or("unknown_data"), value)
}
