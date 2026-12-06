//! The historical evidence export documents: the source sequence, the
//! provisional rows, their field availability, and the final manifest.
use crate::persisted::evidence::{
    mrt_ns, mrt_time_validity, ComparisonFields, Coverage, EvidenceManifest, RowClass,
    SequenceEntry, SourceSequence, WindowQuery, FIELD_AVAILABILITY_SCHEMA, MANIFEST_SCHEMA,
    MANIFEST_SCHEMA_V2, ROW_SCHEMA, ROW_SCHEMA_V2, SEQUENCE_SCHEMA,
};
use crate::render::claims;
use crate::rib::candidate_state::{PathId, RouteObservation};
use crate::store::mrt_stream_visit::StreamEvent;
use crate::wire as bgp;
use pcap_evidence_core::json::Json;

impl WindowQuery {
    pub fn json(&self) -> Json {
        claims::object!([
            ("time_basis", self.time_basis.name().into()),
            ("clock_scope", self.clock_scope.label().into()),
            ("clock_scope_kind", self.clock_scope.kind().into()),
            (
                "clock_scope_semantics",
                "independent_source_checkpoint_labels".into(),
            ),
            ("start_ns", self.start_ns.to_string().into()),
            ("end_ns", self.end_ns.to_string().into()),
            ("interval", "half_open".into()),
            ..claims::EVIDENCE_WINDOW,
            (
                "asn",
                self.asn.map_or(Json::Null, |selector| {
                    Json::object([
                        ("number", selector.asn.into()),
                        ("role", selector.role.name().into()),
                    ])
                }),
            ),
        ])
    }
}

impl SequenceEntry {
    /// The members the entry digest commits to.
    pub(crate) fn payload(&self) -> Json {
        Json::object([
            ("ordinal", self.ordinal.to_string().into()),
            ("source_id", self.source_id.clone().into()),
            ("checkpoint_id", self.checkpoint_id.clone().into()),
            ("source_sha256", self.source_sha256.clone().into()),
            ("source_bytes", self.source_bytes.to_string().into()),
            ("record_count", self.record_count.to_string().into()),
            ("final_chain", self.final_chain.clone().into()),
            ("store_seal", self.store_seal.clone().into()),
            ("predecessor_digest", self.predecessor_digest.clone().into()),
        ])
    }
    pub fn json(&self) -> Json {
        let Json::Object(mut fields) = self.payload() else {
            unreachable!()
        };
        fields.push(("entry_digest", self.entry_digest.clone().into()));
        Json::Object(fields)
    }
}

impl SourceSequence {
    pub fn json(&self) -> Json {
        Json::object([
            ("schema", SEQUENCE_SCHEMA.into()),
            ("ordering", "caller_file_order".into()),
            ("independent_checkpoints", true.into()),
            (
                "entries",
                Json::array(self.entries.iter().map(SequenceEntry::json)),
            ),
            ("sequence_digest", self.sequence_digest.clone().into()),
        ])
    }
}

impl Coverage {
    pub fn json(&self) -> Json {
        Json::object([
            ("records", self.records.to_string().into()),
            ("rows", self.rows.to_string().into()),
            ("observations", self.observations.to_string().into()),
            ("route_free", self.route_free.to_string().into()),
            ("opaque", self.opaque.to_string().into()),
            ("rejected", self.rejected.to_string().into()),
            ("quarantined", self.quarantined.to_string().into()),
            ("unsupported", self.unsupported.to_string().into()),
            ("unknown_time", self.unknown_time.to_string().into()),
            (
                "unknown_mrt_record_time",
                self.unknown_mrt_record_time.to_string().into(),
            ),
            ("unknown_asn", self.unknown_asn.to_string().into()),
            ("selected", self.selected.to_string().into()),
            (
                "timestamp_regressions",
                self.timestamp_regressions.to_string().into(),
            ),
            ("witnesses", Json::array(self.witnesses.iter().cloned())),
            (
                "witnesses_truncated",
                self.witnesses_truncated.to_string().into(),
            ),
            (
                "count_unit",
                "rows_except_records_unknown_mrt_record_time_and_timestamp_regressions".into(),
            ),
        ])
    }
}

impl EvidenceManifest {
    /// The members the manifest's semantic identity commits to.
    pub(crate) fn payload(&self) -> Json {
        let mut payload = claims::object!([
            (
                "schema",
                if self.comparison_fields == ComparisonFields::Legacy {
                    MANIFEST_SCHEMA
                } else {
                    MANIFEST_SCHEMA_V2
                }
                .into(),
            ),
            ("complete", true.into()),
            ("rows", self.rows.to_string().into()),
            ("rows_bytes", self.rows_bytes.to_string().into()),
            ("rows_sha256", self.rows_sha256.clone().into()),
            (
                "rows_digest_scope",
                "exact_ndjson_rows_including_newlines_excluding_manifest".into(),
            ),
            ("sequence", self.sequence.json()),
            ("semantic_profile", bgp::SEMANTIC_IDENTITY_SCHEMA.into()),
            (
                "replay_relationship",
                self.replay_relationship.clone().into(),
            ),
            (
                "window",
                self.window.as_ref().map_or(Json::Null, WindowQuery::json),
            ),
            ("coverage", self.coverage.json()),
            ..claims::EVIDENCE_MANIFEST,
            ("resume_cursor_supported", false.into()),
        ]);
        if self.comparison_fields == ComparisonFields::PerFieldV2 {
            let Json::Object(fields) = &mut payload else {
                unreachable!()
            };
            fields.push(("comparison_fields", "per-field-v2".into()));
            fields.push((
                "field_availability_schema",
                FIELD_AVAILABILITY_SCHEMA.into(),
            ));
        }
        payload
    }
    pub fn json(&self) -> Json {
        let Json::Object(mut fields) = self.payload() else {
            unreachable!()
        };
        fields.push(("semantic_identity", self.semantic_identity.clone().into()));
        Json::Object(fields)
    }
}

/// One provisional `pcap-evidence.bgp.evidence-row` document: v5 with the
/// shared-attribute `route-evidence.v3` layout, v4 with per-field comparison
/// mode on v2, else v3.
pub(crate) fn evidence_row(
    entry: &SequenceEntry,
    event: &StreamEvent<'_>,
    class: &RowClass,
    mode: ComparisonFields,
    layout: crate::store::mrt_blob::EvidenceLayout,
    field_availability: Option<Json>,
) -> Json {
    let RowClass {
        observation_time,
        originated,
        time_disposition,
        asn_disposition,
        selected,
    } = *class;
    let schema = if layout == crate::store::mrt_blob::EvidenceLayout::SharedV3 {
        crate::persisted::evidence::ROW_SCHEMA_V5
    } else if mode == ComparisonFields::Legacy {
        ROW_SCHEMA
    } else {
        ROW_SCHEMA_V2
    };
    let mut row = claims::object!([
        ("schema", schema.into()),
        ("provisional", true.into()),
        ("sequence_ordinal", entry.ordinal.to_string().into()),
        ("source_id", entry.source_id.clone().into()),
        ("checkpoint_id", entry.checkpoint_id.clone().into()),
        ("source_sha256", entry.source_sha256.clone().into()),
        ("full_source_bytes", entry.source_bytes.to_string().into()),
        ("store_seal", entry.store_seal.clone().into()),
        ("record_ordinal", event.record_ordinal.to_string().into()),
        ("record_offset", event.record_offset.to_string().into()),
        ("record_bytes", event.record_bytes.to_string().into()),
        ("record_type", event.record_type.into()),
        ("subtype", event.subtype.into()),
        ("record_sha256", event.record_sha256.into()),
        (
            "entry_index",
            event
                .entry_index
                .map_or(Json::Null, |value| value.to_string().into()),
        ),
        (
            "mrt_record_time",
            Json::object([
                ("seconds", event.time.seconds.into()),
                (
                    "microseconds",
                    event.time.microseconds.map_or(Json::Null, Json::from),
                ),
                ("validity", mrt_time_validity(event).into()),
                (
                    "precision",
                    match mrt_time_validity(event) {
                        "seconds" => "seconds",
                        "microseconds" => "microseconds",
                        _ => "unknown",
                    }
                    .into(),
                ),
                ("time_ns", optional_integer(mrt_ns(event))),
            ]),
        ),
        ("rib_originated_time_ns", optional_integer(originated)),
        ("observation_time_ns", optional_integer(observation_time)),
        ("event", event.event.clone()),
        (
            "observation",
            event.observation.cloned().unwrap_or(Json::Null),
        ),
        (
            "window_disposition",
            time_disposition.map_or(Json::Null, Json::from),
        ),
        (
            "asn_disposition",
            asn_disposition.map_or(Json::Null, Json::from),
        ),
        ("selected", selected.into()),
        ..claims::EVIDENCE_ROW,
    ]);
    if let Some(declaration) = field_availability {
        let Json::Object(fields) = &mut row else {
            unreachable!()
        };
        fields.push(("field_availability", declaration));
    }
    row
}

/// One `routes[]` row of a field availability declaration.
pub(crate) fn field_availability_route(index: usize, route: &RouteObservation) -> Json {
    let prefix = route.prefix();
    let path_id = match route.path_id() {
        PathId::Absent => Json::Null,
        PathId::Present(value) => value.into(),
    };
    Json::object([
        ("route_index", index.to_string().into()),
        ("action", route.action().as_str().into()),
        ("prefix", prefix.json()),
        ("path_id", path_id),
    ])
}

/// The `pcap-evidence.bgp.route-field-availability.v1` declaration of a row.
pub(crate) fn route_field_availability(
    entry: &SequenceEntry,
    event: &StreamEvent<'_>,
    projection_complete: bool,
    status: &str,
    routes: Vec<Json>,
) -> Json {
    Json::object([
        ("schema", FIELD_AVAILABILITY_SCHEMA.into()),
        (
            "source_reference",
            Json::object([
                ("sequence_ordinal", entry.ordinal.to_string().into()),
                ("source_sha256", entry.source_sha256.clone().into()),
                ("store_seal", entry.store_seal.clone().into()),
                ("record_ordinal", event.record_ordinal.to_string().into()),
                ("record_offset", event.record_offset.to_string().into()),
                ("record_sha256", event.record_sha256.into()),
                (
                    "entry_index",
                    event
                        .entry_index
                        .map_or(Json::Null, |value| value.to_string().into()),
                ),
            ]),
        ),
        ("route_projection_complete", projection_complete.into()),
        ("status", status.into()),
        ("routes", Json::Array(routes)),
    ])
}

fn optional_integer(value: Option<i128>) -> Json {
    value.map_or(Json::Null, |value| value.to_string().into())
}
