//! JSON projections of typed BGP values; the bytes they produce are pinned
//! output. The renderers are not read back by the crate, but [`claims`] is:
//! readers of stored or caller-supplied documents take the claim values they
//! require from the same tables the renderers write.
pub(crate) mod candidate_state_v1;
pub(crate) mod claims;
pub(crate) mod route_evidence_v1;
pub(crate) mod semantic_identity;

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
