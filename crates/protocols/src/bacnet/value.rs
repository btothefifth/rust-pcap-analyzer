//! Property observations concern the application tag on the wire. Even a
//! decodable value doesn't establish a property's declared datatype or units.
use super::depth::Tag;
use crate::depth::model::{signed, uint};
use pcap_evidence_core::{json::Json, sha256, Error, Result};

pub(super) fn redacted(bytes: &[u8]) -> Json {
    Json::object([
        ("octets", bytes.len().to_string().into()),
        ("sha256", sha256::hex(&sha256::digest(bytes)).into()),
    ])
}

pub(super) fn object_name(kind: u64) -> Option<&'static str> {
    Some(match kind {
        0 => "analog-input",
        1 => "analog-output",
        2 => "analog-value",
        3 => "binary-input",
        4 => "binary-output",
        5 => "binary-value",
        8 => "device",
        13 => "multi-state-input",
        14 => "multi-state-output",
        19 => "multi-state-value",
        _ => return None,
    })
}

pub(super) fn property_name(id: u64) -> Option<&'static str> {
    Some(match id {
        8 => "all",
        28 => "description",
        75 => "object-identifier",
        76 => "object-list",
        77 => "object-name",
        79 => "object-type",
        80 => "optional",
        81 => "out-of-service",
        85 => "present-value",
        87 => "priority-array",
        104 => "relinquish-default",
        105 => "required",
        111 => "status-flags",
        117 => "units",
        120 => "vendor-identifier",
        _ => return None,
    })
}

pub(super) fn error_class_name(id: u64) -> Option<&'static str> {
    Some(match id {
        0 => "device",
        1 => "object",
        2 => "property",
        3 => "resources",
        4 => "security",
        5 => "services",
        6 => "vt",
        7 => "communication",
        _ => return None,
    })
}

pub(super) fn error_code_name(id: u64) -> Option<&'static str> {
    Some(match id {
        27 => "read-access-denied",
        29 => "service-request-denied",
        31 => "unknown-object",
        32 => "unknown-property",
        37 => "value-out-of-range",
        40 => "write-access-denied",
        42 => "invalid-array-index",
        _ => return None,
    })
}

/// Wire type and value. Keep the exact IEEE bits even for signed zero and
/// NaNs. Text, byte arrays, nested structures and unassigned tags stay opaque.
pub(super) struct Value {
    pub json: Json,
    pub opaque: bool,
}

pub(super) fn property(b: &[u8], container: &Tag, property_id: u64) -> Result<Value> {
    let children = &container.children;
    let opaque = |kind: &'static str, data: &[u8]| Value {
        json: Json::object([("type", kind.into()), ("redacted", redacted(data))]),
        opaque: true,
    };
    let [t] = children.as_slice() else {
        return Ok(opaque("sequence", &b[container.value.clone()]));
    };
    let raw = &b[t.value.clone()];
    if t.context {
        return Ok(opaque("context", raw));
    }
    let (kind, value) = match (t.number, raw) {
        (0, _) => ("null", Json::Null),
        (1, _) => ("boolean", (t.boolean == Some(true)).into()),
        (2, _) => ("unsigned", uint(raw, false)?.to_string().into()),
        (3, _) => ("signed", signed(raw, false)?.to_string().into()),
        (4, &[a, b, c, d]) => ("real", f32::from_be_bytes([a, b, c, d]).to_string().into()),
        (5, &[a, b, c, d, e, f, g, h]) => (
            "double",
            f64::from_be_bytes([a, b, c, d, e, f, g, h])
                .to_string()
                .into(),
        ),
        (6, _) => return Ok(opaque("octet-string", raw)),
        (7, _) => return Ok(opaque("character-string", raw)),
        (8, &[4, bits]) if property_id == 111 && bits & 15 == 0 => (
            "status-flags",
            Json::object([
                ("in_alarm", (bits & 0x80 != 0).into()),
                ("fault", (bits & 0x40 != 0).into()),
                ("overridden", (bits & 0x20 != 0).into()),
                ("out_of_service", (bits & 0x10 != 0).into()),
            ]),
        ),
        (8, _) => return Ok(opaque("bit-string", raw)),
        (9, _) => ("enumerated", uint(raw, false)?.to_string().into()),
        (10, _) => return Ok(opaque("date", raw)),
        (11, _) => return Ok(opaque("time", raw)),
        (12, _) => {
            let id = uint(raw, false)?;
            (
                "object-identifier",
                Json::object([
                    ("object_type", (id >> 22).to_string().into()),
                    ("object_instance", (id & 0x3fffff).to_string().into()),
                ]),
            )
        }
        _ => return Ok(opaque("unknown-application-tag", raw)),
    };
    let mut attributes = vec![("type", kind.into()), ("value", value)];
    if matches!(t.number, 4 | 5) {
        attributes.push(("bits", sha256::hex(raw).into()));
    }
    Ok(Value {
        json: Json::object(attributes),
        opaque: false,
    })
}

/// Flatten a validated subtree into the original framing trace, including
/// both delimiters. The outer pair is excluded from the reported interval.
pub(super) fn trace(container: &Tag) -> Result<Json> {
    fn walk(tags: &[Tag], depth: usize, out: &mut Vec<Json>) -> Result<()> {
        if depth > 16 {
            return Err(Error::limit("bacnet_value_depth"));
        }
        for tag in tags {
            let entry = |opening: bool, closing: bool, start: usize, value: usize, end: usize| {
                Json::object([
                    ("tag", tag.number.into()),
                    ("context", tag.context.into()),
                    ("opening", opening.into()),
                    ("closing", closing.into()),
                    ("start", start.to_string().into()),
                    ("value_start", value.to_string().into()),
                    ("end", end.to_string().into()),
                ])
            };
            if tag.constructed() {
                out.push(entry(
                    true,
                    false,
                    tag.range.start,
                    tag.value.start,
                    tag.value.start,
                ));
                walk(&tag.children, depth + 1, out)?;
                out.push(entry(
                    false,
                    true,
                    tag.value.end,
                    tag.range.end,
                    tag.range.end,
                ));
            } else {
                out.push(entry(
                    false,
                    false,
                    tag.range.start,
                    tag.value.start,
                    tag.range.end,
                ));
            }
            // One of 256 positions belongs to the outer closing tag.
            if out.len() >= 256 {
                return Err(Error::limit("bacnet_value_tags"));
            }
        }
        Ok(())
    }
    let mut items = Vec::new();
    walk(&container.children, 1, &mut items)?;
    Ok(Json::Array(items))
}
