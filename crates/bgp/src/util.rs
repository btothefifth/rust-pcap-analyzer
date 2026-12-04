//! Small helpers shared across the BGP modules. Nothing here depends on another
//! module of this crate.
use pcap_evidence_core::depth::bad;
use pcap_evidence_core::{json::Json, Error, Result};

/// Checked `usize` addition; overflow is the named limit error.
pub(crate) fn checked_add(a: usize, b: usize, field: &'static str) -> Result<usize> {
    a.checked_add(b).ok_or_else(|| Error::limit(field))
}

// Strict accessors for stored or caller-supplied JSON shapes. Errors carry
// the candidate-state field names that the stored formats were first checked under.
pub(crate) fn object(v: &Json) -> Result<&[(&'static str, Json)]> {
    match v {
        Json::Object(items) => Ok(items),
        _ => Err(bad("bgp_state_shape", 0, "expected object")),
    }
}
pub(crate) fn member<'a>(v: &'a Json, name: &str) -> Result<&'a Json> {
    object(v)?
        .iter()
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value)
        .ok_or_else(|| bad("bgp_state_shape", 0, "required field absent"))
}
pub(crate) fn text(v: &Json) -> Result<&str> {
    match v {
        Json::String(s) => Ok(s),
        _ => Err(bad("bgp_state_shape", 0, "expected string")),
    }
}
pub(crate) fn array(v: &Json) -> Result<&[Json]> {
    match v {
        Json::Array(a) => Ok(a),
        _ => Err(bad("bgp_state_shape", 0, "expected array")),
    }
}
pub(crate) fn number(v: &Json) -> Result<u64> {
    match v {
        Json::Number(n) => Ok(*n),
        Json::String(s) => s
            .parse::<u64>()
            .ok()
            .filter(|n| n.to_string() == *s)
            .ok_or_else(|| bad("bgp_state_number", 0, "expected exact unsigned decimal")),
        _ => Err(bad("bgp_state_number", 0, "expected unsigned integer")),
    }
}
pub(crate) fn byte(v: &Json) -> Result<u8> {
    u8::try_from(number(v)?).map_err(|_| bad("bgp_state_byte", 0, "octet out of range"))
}
pub(crate) fn optional_direction(v: &Json) -> Result<Option<u8>> {
    if v == &Json::Null {
        return Ok(None);
    }
    let d = byte(v)?;
    if d > 1 {
        return Err(bad(
            "bgp_state_direction",
            0,
            "direction must be zero or one",
        ));
    }
    Ok(Some(d))
}
pub(crate) fn optional_text(v: &Json) -> Result<Option<String>> {
    if v == &Json::Null {
        Ok(None)
    } else {
        Ok(Some(text(v)?.into()))
    }
}

// Lenient accessors for projected events: absence and a wrong type are both `None`.
pub(crate) fn event_value<'a>(event: &'a Json, name: &str) -> Option<&'a Json> {
    match event {
        Json::Object(fields) => fields
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value),
        _ => None,
    }
}

pub(crate) fn event_text<'a>(event: &'a Json, name: &str) -> Option<&'a str> {
    match event_value(event, name)? {
        Json::String(value) => Some(value),
        _ => None,
    }
}

pub(crate) fn event_number(event: &Json, name: &str) -> Option<u64> {
    match event_value(event, name)? {
        Json::Number(value) => Some(*value),
        _ => None,
    }
}
