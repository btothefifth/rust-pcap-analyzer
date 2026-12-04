//! JSON projections of typed BGP values; the bytes they produce are pinned
//! output. The renderers are not read back by the crate, but [`claims`] is:
//! readers of stored or caller-supplied documents take the claim values they
//! require from the same tables the renderers write.
pub(crate) mod candidate_state_v1;
pub(crate) mod claims;
pub(crate) mod route_evidence_v1;
pub(crate) mod semantic_identity;
