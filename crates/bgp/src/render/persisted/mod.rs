//! The persisted analysis documents of a verified store: queries, policy
//! results, association, expectations, changes and evidence exports, and the
//! occurrence references they cite.
pub(crate) mod analysis;
pub(crate) mod evidence;
pub(crate) mod query;

use crate::analysis::association::AssociationReport;
use crate::model::source::ObservationClock;
use crate::persisted::{clock_json, observation_occurrence_id};
use crate::render::claims;
use crate::rib::adj_rib_in::{NativeVersionOccurrence, RouteKey};
use crate::rib::legacy::candidate_state::Observation;
use crate::session::observer::PartitionKind;
use crate::store::captured as bgp_store;
use crate::util::value_at;
use pcap_evidence_core::json::{Integer, Json};
use pcap_evidence_core::sha256;

/// The `pcap-evidence.bgp.persisted-query.v3` document over `routes`.
pub(crate) fn persisted_query_v3(store: Json, routes: Json) -> Json {
    claims::object!([
        ("schema", "pcap-evidence.bgp.persisted-query.v3".into()),
        ("store", store),
        ("routes", routes),
        ..claims::PERSISTED_QUERY,
    ])
}

/// The persisted policy result document: v6 with the evidence profile, which
/// adds the selector coverage and selectors, else v5.
pub(crate) fn persisted_policy_result(
    evidence_profile: bool,
    store: Json,
    policy_results: Json,
    alternatives: Json,
    selector_coverage: Json,
    selectors: Json,
) -> Json {
    let mut fields = claims::members!([
        (
            "schema",
            if evidence_profile {
                "pcap-evidence.bgp.persisted-policy-result.v6"
            } else {
                "pcap-evidence.bgp.persisted-policy-result.v5"
            }
            .into(),
        ),
        ("store", store),
        ("policy_results", policy_results),
        ("alternatives", alternatives),
        ..claims::PERSISTED_POLICY_RESULT,
    ]);
    if evidence_profile {
        fields.push(("selector_coverage", selector_coverage));
        fields.push(("selectors", selectors));
    }
    Json::Object(fields)
}

/// The persisted association document of two stores: v4 with the evidence
/// profile, else v3.
pub(crate) fn persisted_association(
    evidence_profile: bool,
    stores: [Json; 2],
    namespace: &str,
    report: &AssociationReport,
) -> Json {
    claims::object!([
        (
            "schema",
            if evidence_profile {
                "pcap-evidence.bgp.persisted-association.v4"
            } else {
                "pcap-evidence.bgp.persisted-association.v3"
            }
            .into(),
        ),
        ("stores", Json::array(stores)),
        ("comparison_namespace", namespace.into()),
        ("association_report", report.to_json()),
        ("occurrences_merged", false.into()),
        ..claims::PERSISTED_ASSOCIATION,
    ])
}

/// The `pcap-evidence.bgp.route-occurrence-reference.v3` document of one
/// route of a stored observation.
pub(crate) fn occurrence_reference(
    o: &Observation,
    index: usize,
    key: &RouteKey,
    capture: Option<&bgp_store::CapturedObservationEvidence>,
    namespace: &str,
    clock: &ObservationClock,
) -> Json {
    let context = o.import_context();
    Json::object([
        (
            "schema",
            "pcap-evidence.bgp.route-occurrence-reference.v3".into(),
        ),
        ("record_id", o.source().record_id.clone().into()),
        (
            "source_occurrence_id",
            observation_occurrence_id(o, capture).into(),
        ),
        (
            "normalized_observation_sha256",
            sha256::hex(&o.sha256()).into(),
        ),
        ("route_index", index.json()),
        (
            "route_key",
            Json::object([
                ("source_id", key.scope.source.source_id.clone().into()),
                ("partition_id", key.scope.source.partition_id.clone().into()),
                (
                    "source_kind",
                    if key.scope.source.kind == PartitionKind::Captured {
                        "captured"
                    } else {
                        "imported"
                    }
                    .into(),
                ),
                ("session", key.scope.session.clone().into()),
                ("generation", key.scope.generation.json()),
                (
                    "direction",
                    key.scope.direction.map_or(Json::Null, Json::from),
                ),
                (
                    "peer",
                    key.scope.peer.clone().map_or(Json::Null, Json::from),
                ),
                ("afi", key.family.afi.into()),
                ("safi", key.family.safi.into()),
                (
                    "prefix",
                    format!("{}/{}", key.prefix.address, key.prefix.length).into(),
                ),
                ("path_id", crate::model::path_id::key_json(key.path_id)),
            ]),
        ),
        ("original_namespace", namespace.into()),
        (
            "captured_lifecycle",
            capture.map_or(Json::Null, |e| e.lifecycle.json()),
        ),
        (
            "source_record_index",
            capture.map_or(Json::Null, |e| e.source_record_index.json()),
        ),
        (
            "source_start",
            capture.map_or(Json::Null, |e| e.source_start.json()),
        ),
        (
            "source_end",
            capture.map_or(Json::Null, |e| e.source_end.json()),
        ),
        (
            "journal_record_sha256",
            capture.map_or(Json::Null, |e| sha256::hex(&e.journal_record_sha256).into()),
        ),
        (
            "checkpoint_id",
            context.map_or(Json::Null, |c| c.checkpoint_id.clone().into()),
        ),
        ("clock", clock_json(clock)),
        (
            "observed_at_ns",
            o.source()
                .observed_at_ns
                .map_or(Json::Null, |v| v.to_string().into()),
        ),
        (
            "semantic_identity",
            o.routes()[index].semantic_identity().clone(),
        ),
        (
            "provenance",
            Json::object([
                (
                    "coordinate_system",
                    if context.is_some() {
                        "source_relative"
                    } else {
                        "captured_packet"
                    }
                    .into(),
                ),
                ("import_context", context.map_or(Json::Null, |c| c.json())),
                (
                    "captured_evidence",
                    if context.is_none() {
                        value_at(o.normalized(), "evidence")
                            .cloned()
                            .unwrap_or(Json::Null)
                    } else {
                        Json::Null
                    },
                ),
            ]),
        ),
        ("normalized_observation", o.normalized().clone()),
    ])
}

/// The `pcap-evidence.bgp.route-occurrence-reference.v4` document: a v3
/// reference bound to the native version occurrence that admitted it.
pub(crate) fn native_occurrence_reference(
    mut reference: Json,
    origin: &NativeVersionOccurrence,
    version_index: usize,
) -> Json {
    if let Json::Object(fields) = &mut reference {
        if let Some((_, schema)) = fields.iter_mut().find(|(key, _)| *key == "schema") {
            *schema = "pcap-evidence.bgp.route-occurrence-reference.v4".into();
        }
        let mut native_origin = origin.json();
        if let Json::Object(origin_fields) = &mut native_origin {
            origin_fields.push(("version_index", version_index.json()));
        }
        fields.push(("native_origin", native_origin));
    }
    reference
}
