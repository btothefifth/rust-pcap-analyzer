//! JSON projections of typed BGP values. Nothing in this module is read
//! back by the crate; the bytes it produces are pinned output.
pub(crate) mod candidate_state_v1;
pub(crate) mod route_evidence_v1;
pub(crate) mod semantic_identity;
