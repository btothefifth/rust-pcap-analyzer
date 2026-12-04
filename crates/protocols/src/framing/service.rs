//! Helpers shared by the bounded service-field extensions, not device execution
//! or conformance. Public contract: docs/product/SERVICE_FIELDS.md.
use super::{Field, Frame};
use pcap_evidence_core::{json::Json, Error, ErrorCode, Result};

pub(crate) fn invalid(field: &'static str, detail: &'static str) -> Error {
    Error::new(ErrorCode::ProtocolFraming, 0, field, detail)
}
pub(crate) fn take(b: &[u8], start: usize, length: usize) -> Result<&[u8]> {
    b.get(
        start
            ..start
                .checked_add(length)
                .ok_or_else(|| Error::limit("service_extent"))?,
    )
    .ok_or_else(|| invalid("service_extent", "field extends beyond framed message"))
}
pub(crate) fn number(b: &[u8]) -> Result<u64> {
    if b.is_empty() || b.len() > 4 {
        return Err(invalid("unsigned", "unsigned field length outside 1..4"));
    }
    Ok(b.iter().fold(0u64, |n, v| (n << 8) | u64::from(*v)))
}
pub(crate) fn add(d: &mut Frame, name: &'static str, value: Json, start: usize, end: usize) {
    d.fields.push(Field {
        name,
        value,
        start,
        end,
    });
}
pub(crate) fn n(d: &mut Frame, name: &'static str, value: u64, start: usize, end: usize) {
    add(d, name, value.to_string().into(), start, end);
}
