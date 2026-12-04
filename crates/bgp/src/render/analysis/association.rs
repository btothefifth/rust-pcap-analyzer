//! The association documents: the route and internal evidence inputs and
//! the association report.
use crate::analysis::association::{
    coverage_name, dimensions_json, internal_name, optional, ranges_json, source_identity_json,
    time_json, wide, Association, EvidenceEntry, InternalInput, InternalKind, Selection,
    SelectionNote, INPUT_SCHEMA, ROUTE_INPUT_SCHEMA,
};
use crate::render::claims;
use pcap_evidence_core::json::Json;

/// The `pcap-evidence.association-input.v4` document of one normalized BGP
/// route: the retained record and the route's index in it.
pub(crate) fn route_input(record: Json, route: usize) -> Json {
    Json::object([
        ("schema", INPUT_SCHEMA.into()),
        ("side", "bgp_route".into()),
        ("record", record),
        ("route_index", route.to_string().into()),
        (
            "selection",
            Selection::NormalizedObservation.as_str().into(),
        ),
        ("selection_snapshot_sha256", Json::Null),
    ])
}

/// The association input document of caller-adapted internal evidence:
/// `pcap-evidence.association-input.v3` for route evidence, else v4.
pub(crate) fn internal_input(input: &InternalInput) -> Json {
    Json::object([
        (
            "schema",
            if input.kind == InternalKind::RouteEvidence {
                ROUTE_INPUT_SCHEMA
            } else {
                INPUT_SCHEMA
            }
            .into(),
        ),
        ("side", internal_name(input.kind).into()),
        ("source", source_identity_json(&input.source)),
        ("dimensions", dimensions_json(&input.dimensions)),
        ("time", time_json(&input.time)),
        ("coverage", coverage_name(input.coverage).into()),
        (
            "provenance",
            Json::object([
                ("record_sha256", optional(&input.provenance.record_sha256)),
                ("ranges", ranges_json(&input.provenance.ranges)),
                ("details", input.provenance.details.clone()),
            ]),
        ),
        (
            "basis",
            "independently_produced_caller_adapted_not_verified_here".into(),
        ),
    ])
}

/// The association report document under `schema`.
pub(crate) fn report(
    route_entries: &[EvidenceEntry],
    internal_entries: &[EvidenceEntry],
    associations: &[Association],
    notes: &[SelectionNote],
    policy_json: Json,
    snapshot: Option<&str>,
    schema: &'static str,
) -> Json {
    claims::object!([
        ("schema", schema.into()),
        ("policy", policy_json),
        (
            "candidate_snapshot_sha256",
            snapshot.map_or(Json::Null, Json::from),
        ),
        ..claims::ASSOCIATION_REPORT,
        (
            "issues",
            Json::array(
                [
                    "candidate_evidence_association_only",
                    "source_verification_and_ingestion_are_caller_responsibilities",
                    "clock_labels_are_not_order_or_causality",
                    "no_preferred_source_or_attribute_vote",
                    "all_cartesian_comparisons_retained_within_explicit_limits",
                    "input_provenance_is_not_authenticated_here",
                ]
                .into_iter()
                .map(Json::from),
            ),
        ),
        (
            "route_evidence",
            Json::array(route_entries.iter().map(entry_json)),
        ),
        (
            "internal_evidence",
            Json::array(internal_entries.iter().map(entry_json)),
        ),
        (
            "selection_notes",
            Json::array(notes.iter().map(|n| {
                let mut fields = vec![
                    ("reason", n.reason().name().into()),
                    ("witness", n.witness().clone()),
                ];
                if let Some(kind) = n.source_event_kind() {
                    fields.push(("source_event_kind", kind.name().into()));
                }
                Json::Object(fields)
            })),
        ),
        (
            "associations",
            Json::array(associations.iter().map(association_json)),
        ),
    ])
}

fn entry_json(e: &EvidenceEntry) -> Json {
    Json::object([
        ("evidence", e.data().clone()),
        ("input_sha256", e.input_sha256().into()),
        ("occurrences", e.occurrences().to_string().into()),
        (
            "reasons",
            Json::array(e.reasons().iter().map(|r| r.name().into())),
        ),
    ])
}

fn association_json(a: &Association) -> Json {
    let mut fields = vec![
        (
            "route",
            a.route.map_or(Json::Null, |n| n.to_string().into()),
        ),
        (
            "internal",
            a.internal.map_or(Json::Null, |n| n.to_string().into()),
        ),
        ("status", a.status.name().into()),
        (
            "reasons",
            Json::array(a.reasons.iter().map(|r| r.name().into())),
        ),
        (
            "time",
            Json::object([
                ("label_distance_ns", wide(a.time.label_distance_ns)),
                ("minimum_distance_ns", wide(a.time.minimum_distance_ns)),
                ("maximum_distance_ns", wide(a.time.maximum_distance_ns)),
                ("uncertainty_used", a.time.uncertainty_used.into()),
            ]),
        ),
    ];
    if let Some(relation) = a.semantic_relation {
        fields.push(("semantic_relation", relation.name().into()));
    }
    Json::Object(fields)
}
