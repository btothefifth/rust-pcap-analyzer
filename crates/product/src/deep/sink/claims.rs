//! The fixed claims of the depth sink's output objects: the members in which
//! an object states what this tool does not establish. Each renderer appends
//! its object's table as the object's last members; nothing else writes these
//! keys, and every value is `false` (changing one is a change of evidence
//! semantics, `docs/adr/0001-evidence-policy.md`).
use pcap_evidence_core::claims::{members, Claims};
use pcap_evidence_core::json::Json;

/// A depth decode outcome (`depth_observation`, `depth_message`).
pub(super) const DEPTH_OUTCOME: Claims = &[("device_effect_established", false)];

/// `fields` followed by the members of `claims`, as one object.
pub(super) fn object(
    fields: impl IntoIterator<Item = (&'static str, Json)>,
    claims: Claims,
) -> Json {
    Json::object(fields.into_iter().chain(members(claims)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_claim_is_false_and_made_once_per_object() {
        assert!(pcap_evidence_core::claims::all_false_and_unique(&[
            DEPTH_OUTCOME
        ]));
    }
}
