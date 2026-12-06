//! The documents of imported sources: the import context an imported
//! observation carries, the MRT session and BMP events of a replay, an
//! imported UPDATE's attribute occurrences, and the import receipts.
use crate::import::bmp::container::{self as bgp_bmp, BmpBatch, BmpPeer, BmpRecord};
use crate::import::event::{affected_scopes_json, AffectedScope, Bgp4mpEventKind, ParseStatus};
use crate::import::mrt::bgp4mp_replay::{record_source_range, EventContext, RecordContext};
use crate::import::mrt::container::{MrtBatch, MrtRecord};
use crate::model::attrs::AttributeRange;
use crate::model::source::{
    optional, optional_number, ImportContext, SourceBatch, SourceRange, CONTEXT_SCHEMA,
};
use crate::model::status::PeerRelationshipBasis;
use crate::render::claims;
use crate::render::route_evidence_v2::attribute_range;
use crate::store::bmp_blob::BmpReplayArchive;
use crate::store::mrt_blob::MrtReplayArchive;
use crate::wire::PeerRelationship;
use pcap_evidence_core::json::{Integer, Json};

impl SourceBatch {
    pub(crate) fn json(&self) -> Json {
        Json::object([
            ("batch_id", optional(&self.batch_id)),
            ("sha256", optional(&self.sha256)),
            ("byte_length", optional_number(self.byte_length)),
        ])
    }
}

impl ImportContext {
    /// The `pcap-evidence.bgp.import-context.v1` document.
    pub(crate) fn json(&self) -> Json {
        claims::object!([
            ("schema", CONTEXT_SCHEMA.into()),
            ("source_id", self.source_id.clone().into()),
            ("source_schema", self.source_schema.clone().into()),
            ("source_version", optional(&self.source_version)),
            (
                "clock",
                claims::object!([
                    ("policy", self.clock.policy.name().into()),
                    ("clock_id", optional(&self.clock.clock_id)),
                    (
                        "reported_uncertainty_ns",
                        optional_number(self.clock.reported_uncertainty_ns),
                    ),
                    ..claims::IMPORT_CLOCK,
                ]),
            ),
            ("batch", self.batch.json()),
            ("checkpoint_id", self.checkpoint_id.clone().into()),
            ("session", self.session.clone().into()),
            ("generation", self.generation.to_string().into()),
            ("direction", self.direction.map_or(Json::Null, Json::from)),
            ("peer", optional(&self.peer)),
            ("local", optional(&self.local)),
            (
                "provenance",
                Json::array(self.provenance.iter().map(|s| {
                    Json::object([
                        ("start", s.start.to_string().into()),
                        ("end", s.end.to_string().into()),
                        ("sha256", optional(&s.sha256)),
                    ])
                })),
            ),
            ..claims::IMPORT_CONTEXT,
        ])
    }
}

/// A `{start, end, sha256}` source range.
pub(crate) fn range_json(range: &SourceRange) -> Json {
    Json::object([
        ("start", range.start.json()),
        ("end", range.end.json()),
        (
            "sha256",
            range.sha256.clone().map_or(Json::Null, Json::String),
        ),
    ])
}

/// The `pcap-evidence.bgp.mrt-session-event.v2` document of one BGP4MP record
/// in a resolved session.
pub(crate) fn session_event(
    context: &EventContext<'_>,
    event_kind: Bgp4mpEventKind,
    parse_status: ParseStatus,
    issues: Vec<&'static str>,
    detail: Option<Json>,
    message_range: Option<SourceRange>,
) -> Json {
    let RecordContext {
        batch,
        record_index,
        record,
        outer,
    } = context.source;
    claims::object!([
        ("schema", "pcap-evidence.bgp.mrt-session-event.v2".into()),
        ("source_id", batch.source.source_id.clone().into()),
        ("checkpoint_id", batch.source.checkpoint_id.clone().into()),
        ("record_index", record_index.json()),
        ("record_offset", record.offset.json()),
        ("record_sha256", record.sha256.clone().into()),
        (
            "record_range",
            record_source_range(record).map_or(Json::Null, |r| range_json(&r)),
        ),
        ("event_kind", event_kind.as_str().into()),
        ("parse_status", parse_status.as_str().into()),
        ("session", context.key.into()),
        ("generation", context.generation.json()),
        (
            "direction",
            context.direction.map_or(Json::Null, Json::from)
        ),
        ("peer_asn", outer.peer_asn.into()),
        ("local_asn", outer.local_asn.into()),
        ("peer_address", outer.peer_address.to_string().into()),
        ("local_address", outer.local_address.to_string().into()),
        ("interface_index", outer.interface_index.into()),
        ("address_afi", outer.address_afi.into()),
        ("locally_generated", outer.locally_generated.into()),
        ("container_add_path", outer.add_path.into()),
        ("asn_width", outer.asn_width.into()),
        ("timestamp_seconds", record.time.seconds.into()),
        (
            "timestamp_microseconds",
            record.time.microseconds.map_or(Json::Null, Json::from),
        ),
        (
            "message_range",
            message_range.map_or(Json::Null, |range| range_json(&range)),
        ),
        ("issues", Json::array(issues.into_iter().map(Json::from))),
        ("detail", detail.unwrap_or(Json::Null)),
        ..claims::MRT_SESSION_EVENT,
    ])
}

/// The `pcap-evidence.bgp.mrt-session-event.v2` document of a malformed
/// record whose session cannot be recovered: every session of the source
/// checkpoint is affected.
pub(crate) fn malformed_record_event(
    batch: &MrtBatch,
    record_index: usize,
    record: &MrtRecord,
    record_range: &SourceRange,
    affected: &[AffectedScope],
) -> Json {
    claims::object!([
        ("schema", "pcap-evidence.bgp.mrt-session-event.v2".into()),
        ("source_id", batch.source.source_id.clone().into()),
        ("checkpoint_id", batch.source.checkpoint_id.clone().into()),
        ("record_index", record_index.json()),
        ("record_offset", record.offset.json()),
        ("record_sha256", record.sha256.clone().into()),
        ("record_range", range_json(record_range)),
        (
            "event_kind",
            Bgp4mpEventKind::MalformedRecord.as_str().into(),
        ),
        (
            "parse_status",
            ParseStatus::QuarantinedCoverageUnknown.as_str().into(),
        ),
        ("session", Json::Null),
        ("generation", Json::Null),
        ("direction", Json::Null),
        ("peer_asn", Json::Null),
        ("local_asn", Json::Null),
        ("peer_address", Json::Null),
        ("local_address", Json::Null),
        ("interface_index", Json::Null),
        ("address_afi", Json::Null),
        ("locally_generated", Json::Null),
        ("container_add_path", Json::Null),
        ("asn_width", Json::Null),
        ("timestamp_seconds", record.time.seconds.into()),
        (
            "timestamp_microseconds",
            record.time.microseconds.map_or(Json::Null, Json::from),
        ),
        ("message_range", Json::Null),
        (
            "issues",
            Json::array(["malformed_bgp4mp_scope_unrecoverable".into()]),
        ),
        (
            "detail",
            Json::object([
                ("coverage_scope", "source_checkpoint".into()),
                ("affected_scopes", affected_scopes_json(affected)),
                ("decoder_generation_advanced", false.into()),
            ]),
        ),
        ..claims::MRT_SESSION_EVENT,
    ])
}

/// One `occurrences[]` row of an imported UPDATE: the attribute range with
/// the value bytes reconstructed from the imported message.
pub(crate) fn imported_attribute_occurrence(range: &AttributeRange, value_hex: String) -> Json {
    imported_attribute_occurrence_with(attribute_range(range), value_hex)
}

pub(crate) fn imported_attribute_occurrence_compact(
    range: &AttributeRange,
    value_hex: String,
) -> Json {
    imported_attribute_occurrence_with(
        crate::render::route_evidence_v2::attribute_range_compact(range),
        value_hex,
    )
}

fn imported_attribute_occurrence_with(mut occurrence: Json, value_hex: String) -> Json {
    let Json::Object(fields) = &mut occurrence else {
        unreachable!()
    };
    // The captured type-16 carrier already includes raw bytes. The imported
    // replay reconstructs values for every code; retain exactly one key.
    fields.retain(|(key, _)| *key != "value_hex");
    fields.push(("value_hex", value_hex.into()));
    occurrence
}

pub(crate) const IMPORTED_ATTRIBUTE_OCCURRENCES_SCHEMA: &str =
    "pcap-evidence.bgp.imported-attribute-occurrences.v2";

/// The `pcap-evidence.bgp.imported-attribute-occurrences.v2` inventory of an
/// imported UPDATE message.
pub(crate) fn imported_attribute_occurrences(
    message_length: usize,
    message_sha256: String,
    occurrences: Vec<Json>,
    prefix_hex: String,
    suffix_hex: String,
) -> Json {
    Json::object([
        ("schema", IMPORTED_ATTRIBUTE_OCCURRENCES_SCHEMA.into()),
        ("coordinate_system", "bgp-message-relative".into()),
        ("message_length", message_length.json()),
        ("message_sha256", message_sha256.into()),
        ("occurrences", Json::Array(occurrences)),
        ("message_prefix_hex", prefix_hex.into()),
        ("message_suffix_hex", suffix_hex.into()),
    ])
}

/// The values of one `pcap-evidence.bgp.bmp-event.v2` document.
pub(crate) struct BmpEventDocument<'a> {
    pub(crate) batch: &'a BmpBatch,
    pub(crate) index: usize,
    pub(crate) record: &'a BmpRecord,
    pub(crate) session: Option<String>,
    pub(crate) generation: u64,
    pub(crate) status: &'static str,
    pub(crate) issues: Vec<&'static str>,
    pub(crate) monitor_coverage_uncertain: bool,
    pub(crate) detail: Json,
}

/// The `pcap-evidence.bgp.bmp-event.v2` document of one BMP record.
pub(crate) fn bmp_event(event: BmpEventDocument<'_>) -> Json {
    claims::object!([
        ("schema", "pcap-evidence.bgp.bmp-event.v2".into()),
        ("source_id", event.batch.source.source_id.clone().into()),
        (
            "checkpoint_id",
            event.batch.source.checkpoint_id.clone().into()
        ),
        ("batch_sha256", event.batch.sha256.clone().into()),
        ("record_index", event.index.json()),
        (
            "record_range",
            bgp_bmp::range_json(&event.batch.record_range(event.record)),
        ),
        ("message_type", event.record.message_type.into()),
        ("session", event.session.map_or(Json::Null, Json::String),),
        ("generation", event.generation.json()),
        (
            "peer",
            event.record.peer.as_ref().map_or(Json::Null, BmpPeer::json),
        ),
        ("status", event.status.into()),
        (
            "issues",
            Json::array(event.issues.into_iter().map(Json::from))
        ),
        (
            "monitor_coverage_uncertain",
            event.monitor_coverage_uncertain.into(),
        ),
        ("detail", event.detail),
        ..claims::BMP_EVENT,
    ])
}

/// The `pcap-evidence.bgp.bmp-import-receipt.v2` document `import-bmp` writes.
pub(crate) fn bmp_import_receipt(archive: &BmpReplayArchive) -> Json {
    claims::object!([
        ("schema", "pcap-evidence.bgp.bmp-import-receipt.v2".into()),
        ("store", archive.receipt.json()),
        ..claims::BMP_IMPORT_RECEIPT,
    ])
}

/// The `pcap-evidence.bgp.mrt-import-receipt.v2` document `import-mrt` writes.
pub(crate) fn mrt_import_receipt(
    archive: &MrtReplayArchive,
    peer_relationship: Option<PeerRelationship>,
) -> Json {
    claims::object!([
        ("schema", "pcap-evidence.bgp.mrt-import-receipt.v2".into()),
        ("store", archive.receipt.json()),
        (
            "collector_candidates",
            archive.candidates.len().to_string().into(),
        ),
        (
            "bgp4mp_route_candidates",
            archive.bgp4mp_candidates.len().to_string().into(),
        ),
        (
            "bgp4mp_events",
            archive.bgp4mp_events.len().to_string().into(),
        ),
        (
            "bgp4mp_peer_relationship",
            peer_relationship
                .map_or("unknown", PeerRelationship::as_str)
                .into(),
        ),
        (
            "bgp4mp_peer_relationship_basis",
            PeerRelationshipBasis::from_configured(peer_relationship.is_some())
                .as_str()
                .into(),
        ),
        (
            "unsupported_rib_entries",
            archive.unsupported_rib_entries.to_string().into(),
        ),
        ..claims::MRT_IMPORT_RECEIPT,
    ])
}
