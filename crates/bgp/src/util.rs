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
/// A narrow (32 bits or fewer) unsigned member: a JSON number within `u32`.
pub(crate) fn number(v: &Json) -> Result<u64> {
    match v {
        Json::Number(n) if *n <= u64::from(u32::MAX) => Ok(*n),
        _ => Err(bad("bgp_state_number", 0, "expected unsigned integer")),
    }
}
/// A wide (`u64`/`usize`) unsigned member: a canonical decimal string. One value has
/// one spelling, so a reader that commits the JSON it accepted cannot see two forms.
pub(crate) fn wide(v: &Json) -> Result<u64> {
    match v {
        Json::String(s) => s
            .parse::<u64>()
            .ok()
            .filter(|n| n.to_string() == *s)
            .ok_or_else(|| bad("bgp_state_number", 0, "expected exact unsigned decimal")),
        _ => Err(bad(
            "bgp_state_number",
            0,
            "expected unsigned decimal string",
        )),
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

/// Checked `u64` addition that also enforces `cap`; overflow or a total above
/// the cap is the named limit error.
pub(crate) fn add_capped(value: u64, amount: u64, cap: u64, field: &'static str) -> Result<u64> {
    value
        .checked_add(amount)
        .filter(|value| *value <= cap)
        .ok_or_else(|| Error::limit(field))
}

// Lenient accessors for projected JSON: a missing key, a non-object and a
// value of the wrong type are all `None`. The first member with the key wins.
pub(crate) fn value_at<'a>(value: &'a Json, key: &str) -> Option<&'a Json> {
    match value {
        Json::Object(fields) => fields
            .iter()
            .find(|(name, _)| *name == key)
            .map(|(_, value)| value),
        _ => None,
    }
}

pub(crate) fn text_at<'a>(value: &'a Json, key: &str) -> Option<&'a str> {
    match value_at(value, key)? {
        Json::String(value) => Some(value),
        _ => None,
    }
}

/// A narrow unsigned member (a JSON number within `u32`).
pub(crate) fn number_at(value: &Json, key: &str) -> Option<u64> {
    number(value_at(value, key)?).ok()
}

/// A wide unsigned member (a canonical decimal string).
#[cfg(test)]
pub(crate) fn wide_at(value: &Json, key: &str) -> Option<u64> {
    wide(value_at(value, key)?).ok()
}

/// Recursively orders object members by key. The sort is stable, so members
/// with equal keys keep their order; array order is preserved. Hashes and
/// identities are computed over this form, so it must not change.
pub(crate) fn canonical_json(value: &Json) -> Json {
    match value {
        Json::Object(fields) => {
            let mut fields: Vec<_> = fields
                .iter()
                .map(|(key, value)| (*key, canonical_json(value)))
                .collect();
            fields.sort_by_key(|(key, _)| *key);
            Json::Object(fields)
        }
        Json::Array(values) => Json::array(values.iter().map(canonical_json)),
        _ => value.clone(),
    }
}

/// The in-place form of [`canonical_json`], for a tree the caller owns; the
/// resulting value is the same.
pub(crate) fn canonicalize(value: &mut Json) {
    match value {
        Json::Object(fields) => {
            fields.sort_by_key(|(key, _)| *key);
            for (_, v) in fields {
                canonicalize(v)
            }
        }
        Json::Array(values) => {
            for v in values {
                canonicalize(v)
            }
        }
        _ => {}
    }
}

/// Exactly 64 lowercase hexadecimal digits: the text form of a SHA-256 digest.
pub(crate) fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// [`is_sha256_hex`] as a check; each caller keeps its own error field and text.
pub(crate) fn require_sha256_hex(
    value: &str,
    field: &'static str,
    detail: &'static str,
) -> Result<()> {
    if is_sha256_hex(value) {
        Ok(())
    } else {
        Err(bad(field, 0, detail))
    }
}
