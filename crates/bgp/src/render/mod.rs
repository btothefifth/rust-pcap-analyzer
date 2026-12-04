//! JSON projections of typed BGP values; the bytes they produce are pinned
//! output. The renderers are not read back by the crate, but [`claims`] is:
//! readers of stored or caller-supplied documents take the claim values they
//! require from the same tables the renderers write.
pub(crate) mod analysis;
pub(crate) mod candidate_state_v1;
pub(crate) mod claims;
pub(crate) mod import;
pub(crate) mod persisted;
pub(crate) mod pipeline;
pub(crate) mod route_evidence_v2;
pub(crate) mod semantic_identity;
pub(crate) mod session;
pub(crate) mod store;

use pcap_evidence_core::json::Json;

/// Set `key` of a locally rendered object to `value`, replacing the member in
/// place or appending it. Callers hold objects they rendered, never input.
pub(crate) fn set_member(object: &mut Json, key: &'static str, value: Json) {
    if let Json::Object(fields) = object {
        if let Some((_, old)) = fields.iter_mut().find(|(name, _)| *name == key) {
            *old = value;
        } else {
            fields.push((key, value));
        }
    }
}

/// An AS number width (2 or 4 octets, typed `usize` by the layout) renders as
/// the narrow number it is; a width that does not fit a byte stays a decimal
/// string under the integer rule.
pub(crate) fn asn_width(width: usize) -> Json {
    u8::try_from(width).map_or_else(|_| Json::int(width), Json::from)
}
