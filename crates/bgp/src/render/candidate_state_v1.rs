//! Projections retained by a candidate-state observation and the
//! `pcap-evidence.bgp.candidate-state.v1` document.
//!
//! An observation built from a decoded message retains the same values that
//! the stored-journal reader takes from the message's `route-evidence.v1`
//! projection, so these functions render exactly the canonical form of the
//! matching parts of that projection.
use crate::model::attrs::{AttributeRange, PathAttributes};
use crate::render::route_evidence_v1::{attribute_range, attributes};
use crate::util::canonical_json;
use pcap_evidence_core::json::Json;
use pcap_evidence_core::provenance::Evidence;
use pcap_evidence_core::Result;

/// The canonical `routes[].attributes` object.
pub(crate) fn route_attributes(value: &PathAttributes) -> Json {
    canonical_json(&attributes(value))
}

/// The canonical identity of one attribute occurrence: its
/// `routes[].attribute_ranges[]` object without the source offsets and the
/// raw value.
pub(crate) fn attribute_identity(range: &AttributeRange) -> Json {
    let Json::Object(fields) = attribute_range(range) else {
        unreachable!("an attribute range renders as an object")
    };
    canonical_json(&Json::Object(
        fields
            .into_iter()
            .filter(|(key, _)| {
                !matches!(
                    *key,
                    "start" | "end" | "value_start" | "value_end" | "value_hex"
                )
            })
            .collect(),
    ))
}

/// The encoded canonical `{packets, spans}` of captured source evidence: the
/// locator that distinguishes repeated wire messages in an observation's
/// identity.
pub(crate) fn captured_locator(evidence: &Evidence, maximum: usize) -> Result<String> {
    let Json::Object(fields) = evidence.json() else {
        unreachable!("source evidence renders as an object")
    };
    let mut packets = Json::Null;
    let mut spans = Json::Null;
    for (key, value) in fields {
        match key {
            "packets" => packets = value,
            "spans" => spans = value,
            _ => {}
        }
    }
    canonical_json(&Json::object([("packets", packets), ("spans", spans)])).encode_bounded(maximum)
}
