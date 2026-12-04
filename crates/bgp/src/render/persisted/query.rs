//! The `pcap-evidence.bgp.persisted-query.v4` documents of the evidence
//! profile and their match rows.
use crate::persisted::SelectorVersion;
use crate::render::claims;
use pcap_evidence_core::json::{Integer, Json};

/// The query document of a route selector: the matching route rows and the
/// attribute matches that cite their occurrences.
pub(crate) fn route_query(
    store: Json,
    routes: Vec<Json>,
    selector_coverage: Json,
    selectors: Json,
    attribute_matches: Vec<Json>,
) -> Json {
    claims::object!([
        ("schema", "pcap-evidence.bgp.persisted-query.v4".into()),
        ("store", store),
        ("routes", Json::Array(routes)),
        ("selector_coverage", selector_coverage),
        ("selectors", selectors),
        ("attribute_matches", Json::Array(attribute_matches)),
        ("observation_matches", Json::array([])),
        ..claims::PERSISTED_QUERY,
    ])
}

/// The query document of an observation-event selector: its matching source
/// occurrences.
pub(crate) fn observation_query(
    store: Json,
    observation_matches: Vec<Json>,
    selectors: Json,
    selector_coverage: Json,
) -> Json {
    claims::object!([
        ("schema", "pcap-evidence.bgp.persisted-query.v4".into()),
        ("store", store),
        ("routes", Json::array([])),
        ("attribute_matches", Json::array([])),
        ("observation_matches", Json::Array(observation_matches)),
        ("selectors", selectors),
        ("selector_coverage", selector_coverage),
        ..claims::PERSISTED_QUERY,
    ])
}

/// One `attribute_matches[]` row: a version of a route row and, when cited,
/// the occurrence that matched.
pub(crate) fn attribute_match(
    row_id: &str,
    index: usize,
    version: &SelectorVersion,
    occurrence: Option<&Json>,
) -> Json {
    Json::object([
        ("row_id", row_id.into()),
        ("version_index", index.json()),
        (
            "attribute_identity",
            version.attribute_identity.clone().into(),
        ),
        (
            "disposition",
            format!("{:?}", version.disposition).to_lowercase().into(),
        ),
        ("occurrence", occurrence.cloned().unwrap_or(Json::Null)),
    ])
}

/// One `observation_matches[]` row.
pub(crate) fn observation_match(reference: Option<&Json>, semantics_unknown: bool) -> Json {
    claims::object!([
        ("occurrence", reference.cloned().unwrap_or(Json::Null)),
        ("semantics_unknown", semantics_unknown.into()),
        ("raw_extended_community_semantics", "unknown".into()),
        ..claims::OBSERVATION_MATCH,
    ])
}
