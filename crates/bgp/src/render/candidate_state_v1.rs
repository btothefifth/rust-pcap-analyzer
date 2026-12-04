//! Projections retained by a candidate-state observation and the
//! `pcap-evidence.bgp.candidate-state.v1` document.
//!
//! An observation built from a decoded message retains the same values that
//! the stored-journal reader takes from the message's `route-evidence.v1`
//! projection, so these functions render exactly the canonical form of the
//! matching parts of that projection.
use crate::model::attrs::{AttributeRange, PathAttributes};
use crate::model::source::ImportPartition;
use crate::render::route_evidence_v1::{attribute_range, attributes};
use crate::rib::legacy::candidate_state::{
    ApplyOutcome, CandidateRoute, Observation, ObservationKind, RouteEffect, RoutePathId,
    SessionView, Source, SCHEMA,
};
use crate::util::canonical_json;
use pcap_evidence_core::json::Json;
use pcap_evidence_core::provenance::Evidence;
use pcap_evidence_core::{sha256, Result};

const BOUNDARY_SCHEMA: &str = "pcap-evidence.bgp.candidate-boundary.v1";

/// The canonical `routes[].attributes` object.
pub(crate) fn route_attributes(value: &PathAttributes) -> Json {
    canonical_json(&attributes(value))
}

/// The canonical `routes[].attributes` object of a replayed imported UPDATE,
/// which also states whether the message carried ATOMIC_AGGREGATE.
pub(crate) fn imported_route_attributes(value: &PathAttributes, atomic_aggregate: bool) -> Json {
    let Json::Object(mut fields) = attributes(value) else {
        unreachable!("route attributes render as an object")
    };
    fields.push(("atomic_aggregate", atomic_aggregate.into()));
    canonical_json(&Json::Object(fields))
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

pub(crate) fn snapshot(
    observations: &[Observation],
    routes: &[CandidateRoute],
    sessions: &[SessionView],
    outcomes: &[ApplyOutcome],
) -> Json {
    Json::object([
        ("schema", SCHEMA.into()),
        ("endpoint_state_established", false.into()),
        ("rib_established", false.into()),
        ("best_path_selected", false.into()),
        ("causality_established", false.into()),
        ("source_authority_established", false.into()),
        ("reachability_established", false.into()),
        ("normative_conformance_certified", false.into()),
        (
            "issues",
            Json::array(
                [
                    "candidate_state_is_not_endpoint_rib",
                    "caller_order_is_not_causality",
                    "input_provenance_inherited_not_independently_verified",
                    "attribute_identity_tokens_are_opaque_not_verified_digests",
                    "upstream_unknown_or_lossy_semantics_not_repaired",
                    "import_context_is_caller_asserted_not_wire_evidence",
                    "legacy_import_context_is_unknown_when_present",
                ]
                .into_iter()
                .map(Json::from),
            ),
        ),
        (
            "observations",
            Json::array(observations.iter().map(observation)),
        ),
        (
            "outcomes",
            Json::array(outcomes.iter().map(|o| {
                Json::object([
                    ("observation", o.observation.to_string().into()),
                    ("status", o.status.as_str().into()),
                    ("effects", Json::array(o.effects.iter().map(effect))),
                ])
            })),
        ),
        (
            "sessions",
            Json::array(sessions.iter().map(|s| {
                Json::object([
                    ("source_kind", s.source_kind.as_str().into()),
                    ("source_id", s.source_id.clone().into()),
                    ("session", s.session.clone().into()),
                    ("generation", s.generation.to_string().into()),
                    ("closed", s.closed.into()),
                    ("identity_conflict", s.identity_conflict.into()),
                    (
                        "generation_witness",
                        s.generation_witness.to_string().into(),
                    ),
                    (
                        "import_partition",
                        s.import_partition
                            .as_ref()
                            .map_or(Json::Null, ImportPartition::json),
                    ),
                ])
            })),
        ),
        ("routes", Json::array(routes.iter().map(candidate))),
    ])
}
fn effect(effect: &RouteEffect) -> Json {
    let mut fields = vec![
        ("prefix", effect.prefix.json()),
        ("status", effect.kind.as_str().into()),
        (
            "routes",
            Json::array(effect.routes.iter().map(|route| route.to_string().into())),
        ),
    ];
    if let RoutePathId::Present(path_id) = effect.path_id {
        fields.push(("path_id", path_id.into()));
    }
    Json::Object(fields)
}
fn candidate(route: &CandidateRoute) -> Json {
    let mut fields = vec![
        ("source_kind", route.source_kind.as_str().into()),
        ("source_id", route.source_id.clone().into()),
        ("session", route.session.clone().into()),
        ("generation", route.generation.to_string().into()),
        ("direction", route.direction.into()),
        ("prefix", route.prefix.json()),
        (
            "import_partition",
            route
                .import_partition
                .as_ref()
                .map_or(Json::Null, ImportPartition::json),
        ),
        (
            "status",
            if route.conflicting() {
                "conflict"
            } else {
                "candidate"
            }
            .into(),
        ),
        (
            "alternatives",
            Json::array(route.alternatives.iter().map(|alternative| {
                Json::object([
                    ("action", alternative.action.as_str().into()),
                    ("attributes", alternative.attributes.clone()),
                    ("attribute_identity", alternative.attribute_identity.clone()),
                    (
                        "ambiguous_attributes",
                        alternative.ambiguous_attributes.into(),
                    ),
                    (
                        "witnesses",
                        Json::array(alternative.witnesses.iter().map(|witness| {
                            Json::object([
                                ("observation", witness.observation.to_string().into()),
                                ("route", witness.route.to_string().into()),
                            ])
                        })),
                    ),
                ])
            })),
        ),
    ];
    if let RoutePathId::Present(path_id) = route.path_id {
        fields.push(("path_id", path_id.into()));
    }
    Json::Object(fields)
}
pub(crate) fn source(s: &Source) -> Json {
    Json::object([
        ("source_kind", s.kind.as_str().into()),
        ("source_id", s.source_id.clone().into()),
        ("record_id", s.record_id.clone().into()),
        ("session", optional_string(&s.session)),
        (
            "generation",
            s.generation.map_or(Json::Null, |n| n.to_string().into()),
        ),
        ("direction", s.direction.map_or(Json::Null, Json::from)),
        (
            "observed_at_ns",
            s.observed_at_ns
                .map_or(Json::Null, |n| n.to_string().into()),
        ),
        ("peer", optional_string(&s.peer)),
        ("local", optional_string(&s.local)),
    ])
}
fn optional_string(s: &Option<String>) -> Json {
    s.clone().map_or(Json::Null, Json::String)
}

/// One journal entry of the snapshot.
fn observation(o: &Observation) -> Json {
    Json::object([
        ("source", source(o.source())),
        ("kind", o.kind().as_str().into()),
        ("observation_sha256", sha256::hex(&o.sha256()).into()),
        ("normalized", o.normalized().clone()),
    ])
}

/// The encoding an observation's `observation_sha256` hashes.
pub(crate) fn observation_commitment(s: &Source, kind: ObservationKind, normalized: &Json) -> Json {
    Json::object([
        ("source", source(s)),
        ("kind", kind.as_str().into()),
        ("normalized", normalized.clone()),
    ])
}

/// The caller-asserted generation boundary an `Observation::reset` retains.
pub(crate) fn caller_boundary(s: &Source, reason: &str, evidence: Json) -> Json {
    Json::object([
        ("schema", BOUNDARY_SCHEMA.into()),
        ("source", source(s)),
        ("reason", reason.into()),
        ("evidence", evidence),
        (
            "basis",
            "caller_asserted_boundary_not_wire_notification".into(),
        ),
    ])
}
