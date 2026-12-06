//! Projection of typed decode results into the
//! `pcap-evidence.bgp.route-evidence.v2` JSON shape.
//!
//! These bytes are pinned: `observation_sha256` hashes the canonical encoding
//! of this projection and sealed stores embed it. Key order and spelling here
//! must not change without a schema version bump.
use crate::model::attrs::{
    As4Reconstruction, AsPathSegment, AttributeRange, AttributeValidation,
    MalformedAttributeEnvelope, PathAttributes,
};
use crate::model::message::{DecodedUpdate, MessageSource, OpaqueNlri, RouteRecord};
use crate::model::prefix::Prefix;
use crate::model::source::{GenerationBoundary, ImportContext};
use crate::model::status::{RouteAction, SourceKind};
use crate::render::claims;
use crate::render::semantic_identity::{capture_semantic_identity, RenderedIdentity};
use pcap_evidence_core::depth::{bad, Limits};
use pcap_evidence_core::json::Integer;
use pcap_evidence_core::{json::Json, Error, Result};

pub const SCHEMA: &str = "pcap-evidence.bgp.route-evidence.v2";
pub(crate) const SCHEMA_V3: &str = "pcap-evidence.bgp.route-evidence.v3";

fn optional<T: Into<Json>>(value: Option<T>) -> Json {
    value.map_or(Json::Null, Into::into)
}

/// `[{kind, values}]`, the one AS_PATH segment list shape in every BGP output.
pub(crate) fn as_path(path: &[AsPathSegment]) -> Json {
    Json::array(path.iter().map(|segment| {
        Json::object([
            ("kind", segment.kind.into()),
            (
                "values",
                Json::array(segment.values.iter().map(|n| (*n).into())),
            ),
        ])
    }))
}

pub(crate) fn shared_attributes(a: &PathAttributes) -> Json {
    Json::object([
        ("origin", optional(a.origin)),
        ("as_path", as_path(&a.as_path)),
        ("next_hop", optional(a.next_hop.clone())),
        ("med", optional(a.med)),
        ("local_preference", optional(a.local_preference)),
        ("aggregator", optional(a.aggregator.clone())),
        (
            "communities",
            Json::array(a.communities.iter().map(|n| (*n).into())),
        ),
        ("originator_id", optional(a.originator_id.clone())),
        (
            "cluster_list",
            Json::array(a.cluster_list.iter().cloned().map(Json::String)),
        ),
    ])
}

pub(crate) fn compact_mp_decoded(code: u8, decoded: &Json) -> Json {
    match code {
        14 => {
            if let Json::Object(fields) = decoded {
                let next_hop = fields
                    .iter()
                    .find_map(|(k, v)| (*k == "next_hop").then(|| v.clone()))
                    .unwrap_or(Json::Null);
                let count = fields.iter().find_map(|(k, v)| match v {
                    Json::Array(items) if *k == "prefixes" => Some(items.len()),
                    _ => None,
                });
                if let Some(count) = count {
                    return Json::object([
                        ("next_hop", next_hop),
                        ("prefix_count", Json::int(count)),
                    ]);
                }
            }
            decoded.clone()
        }
        15 => {
            if let Json::Array(items) = decoded {
                return Json::object([("prefix_count", Json::int(items.len()))]);
            }
            decoded.clone()
        }
        _ => decoded.clone(),
    }
}

pub(crate) fn attributes(a: &PathAttributes) -> Json {
    Json::object([
        ("origin", optional(a.origin)),
        ("as_path", as_path(&a.as_path)),
        ("next_hop", optional(a.next_hop.clone())),
        ("med", optional(a.med)),
        ("local_preference", optional(a.local_preference)),
        ("aggregator", optional(a.aggregator.clone())),
        (
            "communities",
            Json::array(a.communities.iter().map(|n| (*n).into())),
        ),
        ("originator_id", optional(a.originator_id.clone())),
        (
            "cluster_list",
            Json::array(a.cluster_list.iter().cloned().map(Json::String)),
        ),
        (
            "mp_reach",
            Json::array(a.mp_reach.iter().map(Prefix::<Vec<u8>>::json)),
        ),
        (
            "mp_unreach",
            Json::array(a.mp_unreach.iter().map(Prefix::<Vec<u8>>::json)),
        ),
    ])
}

fn validation(v: &AttributeValidation) -> Json {
    Json::object([
        ("known", v.known().into()),
        ("expected_flags", optional(v.expected_flags)),
        ("flags_valid", v.flags_valid.into()),
        ("reserved_bits_nonzero", v.reserved_bits_nonzero.into()),
        ("partial_bit_unexpected", v.partial_bit_unexpected.into()),
        ("length_valid", v.length_valid.into()),
        ("multiplicity_valid", v.multiplicity_valid.into()),
    ])
}

pub(crate) fn attribute_range(a: &AttributeRange) -> Json {
    attribute_range_with(a, a.value.clone())
}

pub(crate) fn attribute_range_compact(a: &AttributeRange) -> Json {
    attribute_range_with(a, compact_mp_decoded(a.code, &a.value))
}

fn attribute_range_with(a: &AttributeRange, decoded: Json) -> Json {
    let mut fields = vec![
        ("type", a.code.into()),
        ("flags", a.flags.into()),
        ("start", a.start.json()),
        ("end", a.end.json()),
        ("sha256", a.sha256.clone().into()),
        ("value_start", a.value_start.json()),
        ("value_end", a.end.json()),
        ("decoded", decoded),
        ("interpretation", a.interpretation.as_str().into()),
        ("repetition", a.repetition.as_str().into()),
        ("validation", validation(&a.validation)),
        ("disposition", a.disposition.as_str().into()),
        (
            "peer_relationship",
            optional(a.peer_relationship.map(|r| r.as_str())),
        ),
        (
            "peer_relationship_unresolved",
            a.peer_relationship_unresolved.into(),
        ),
        (
            "peer_relationship_basis",
            optional(a.peer_relationship_basis.map(|b| b.as_str())),
        ),
    ];
    if let Some(value) = &a.value_hex {
        fields.push(("value_hex", value.clone().into()));
    }
    Json::Object(fields)
}

pub(crate) fn as4_reconstruction(r: &As4Reconstruction) -> Json {
    Json::object([
        ("status", r.status.as_str().into()),
        ("effective_as_path", as_path(&r.effective_as_path)),
        (
            "effective_aggregator",
            optional(r.effective_aggregator.clone()),
        ),
        (
            "base_as_path_start",
            r.base_as_path_start.map_or(Json::Null, Json::int),
        ),
        (
            "as4_path_start",
            r.as4_path_start.map_or(Json::Null, Json::int),
        ),
        (
            "base_aggregator_start",
            r.base_aggregator_start.map_or(Json::Null, Json::int),
        ),
        (
            "as4_aggregator_start",
            r.as4_aggregator_start.map_or(Json::Null, Json::int),
        ),
    ])
}

pub(crate) fn malformed_attribute_envelope(m: Option<&MalformedAttributeEnvelope>) -> Json {
    let Some(m) = m else {
        return Json::Null;
    };
    Json::object([
        ("reason", m.reason.as_str().into()),
        ("type", optional(m.code)),
        ("start", m.start.json()),
        ("end", m.end.json()),
        ("sha256", m.sha256.clone().into()),
    ])
}

pub(crate) fn opaque_nlri(o: &OpaqueNlri) -> Json {
    let Some(route) = &o.route else {
        return Json::object([
            ("kind", o.kind.as_str().into()),
            ("start", o.start.json()),
            ("end", o.end.json()),
            ("sha256", o.sha256.clone().into()),
        ]);
    };
    let mut fields = vec![
        ("kind", o.kind.as_str().into()),
        ("action", route.action.as_str().into()),
        ("start", o.start.json()),
        ("end", o.end.json()),
        ("sha256", o.sha256.clone().into()),
        ("prefix", route.prefix.json()),
    ];
    if let Some(path_id) = route.path_id {
        fields.push(("path_id", path_id.into()));
    }
    Json::Object(fields)
}

pub(crate) fn opaque_nlri_list(items: &[OpaqueNlri]) -> Json {
    Json::array(items.iter().map(opaque_nlri))
}

fn families(items: &[(u16, u8)]) -> Json {
    Json::array(
        items
            .iter()
            .map(|(afi, safi)| Json::object([("afi", (*afi).into()), ("safi", (*safi).into())])),
    )
}

fn codes(items: &[u8]) -> Json {
    Json::array(items.iter().map(|code| (*code).into()))
}

/// `message_detail` of a captured UPDATE.
pub(crate) fn captured_update_detail(u: &DecodedUpdate) -> Json {
    Json::object([
        (
            "attribute_ranges",
            Json::array(u.attribute_ranges.iter().map(attribute_range)),
        ),
        ("update_disposition", u.disposition.as_str().into()),
        (
            "known_update_disposition",
            u.known_disposition.as_str().into(),
        ),
        (
            "internal_local_pref_missing",
            u.internal_local_pref_missing.into(),
        ),
        (
            "malformed_attribute_envelope",
            malformed_attribute_envelope(u.malformed_attribute_envelope.as_ref()),
        ),
        ("peer_relationship", u.peer_relationship.as_str().into()),
        (
            "peer_relationship_basis",
            u.peer_relationship_basis.as_str().into(),
        ),
        (
            "peer_relationship_unresolved",
            u.peer_relationship_unresolved.into(),
        ),
        ("end_of_rib", families(&u.end_of_rib)),
        (
            "as4_reconstruction",
            as4_reconstruction(&u.as4_reconstruction),
        ),
        ("opaque_nlri", opaque_nlri_list(&u.opaque_nlri)),
        ("missing_mandatory", codes(&u.missing_mandatory)),
        (
            "path_replacement_performed",
            u.as4_reconstruction
                .status
                .path_replacement_performed()
                .into(),
        ),
    ])
}

/// The fields an MRT BGP4MP or BMP route-monitoring UPDATE detail shares;
/// each importer appends its own container fields.
pub(crate) fn imported_update_fields(
    u: &DecodedUpdate,
    route_projection_incomplete: bool,
    capability_context_basis: &str,
) -> Vec<(&'static str, Json)> {
    imported_update_fields_with(
        u,
        route_projection_incomplete,
        capability_context_basis,
        attribute_range,
    )
}

pub(crate) fn imported_update_fields_v3(
    u: &DecodedUpdate,
    route_projection_incomplete: bool,
    capability_context_basis: &str,
) -> Vec<(&'static str, Json)> {
    imported_update_fields_with(
        u,
        route_projection_incomplete,
        capability_context_basis,
        attribute_range_compact,
    )
}

fn imported_update_fields_with(
    u: &DecodedUpdate,
    route_projection_incomplete: bool,
    capability_context_basis: &str,
    render_range: fn(&AttributeRange) -> Json,
) -> Vec<(&'static str, Json)> {
    vec![
        (
            "attribute_ranges",
            Json::array(u.attribute_ranges.iter().map(render_range)),
        ),
        ("disposition", u.disposition.as_str().into()),
        ("known_disposition", u.known_disposition.as_str().into()),
        (
            "route_projection_incomplete",
            route_projection_incomplete.into(),
        ),
        (
            "internal_local_pref_missing",
            u.internal_local_pref_missing.into(),
        ),
        (
            "malformed_attribute_envelope",
            malformed_attribute_envelope(u.malformed_attribute_envelope.as_ref()),
        ),
        ("peer_relationship", u.peer_relationship.as_str().into()),
        (
            "peer_relationship_basis",
            u.peer_relationship_basis.as_str().into(),
        ),
        (
            "peer_relationship_unresolved",
            u.peer_relationship_unresolved.into(),
        ),
        ("end_of_rib", families(&u.end_of_rib)),
        (
            "as4_reconstruction",
            as4_reconstruction(&u.as4_reconstruction),
        ),
        ("opaque_nlri", opaque_nlri_list(&u.opaque_nlri)),
        ("missing_mandatory_attributes", codes(&u.missing_mandatory)),
        ("capability_context_basis", capability_context_basis.into()),
    ]
}

pub(crate) struct EnvelopeDetails {
    pub(crate) message_detail: Option<Json>,
    pub(crate) evidence: Option<Json>,
    pub(crate) import_context: Option<Json>,
}

pub(crate) fn envelope(
    source: MessageSource,
    generation: u64,
    message_type: u8,
    records: &[RouteRecord],
    issues: Vec<&'static str>,
    details: EnvelopeDetails,
    limits: &Limits,
) -> Result<Json> {
    if records.len() > limits.elements || issues.len() > limits.elements {
        return Err(Error::limit("bgp_route_output"));
    }
    let routes = records
        .iter()
        .map(|record| route_json(record, source.kind, limits))
        .collect::<Result<Vec<_>>>()?;
    Ok(envelope_json(
        source,
        generation.json(),
        message_type,
        routes,
        issues,
        details,
    ))
}

/// The `routes[].attributes` object of a TABLE_DUMP_V2 RIB entry: the
/// attribute projection, whether the entry carried ATOMIC_AGGREGATE, and its
/// LARGE_COMMUNITY values (`large_communities`, sorted and deduplicated).
pub(crate) fn rib_entry_attributes(
    a: &PathAttributes,
    atomic_aggregate: bool,
    large_communities: &[[u32; 3]],
) -> Json {
    let Json::Object(mut fields) = attributes(a) else {
        unreachable!("route attributes render as an object")
    };
    fields.push(("atomic_aggregate", atomic_aggregate.into()));
    fields.push((
        "large_communities",
        Json::array(
            large_communities
                .iter()
                .map(|tuple| Json::array(tuple.iter().copied().map(Json::from))),
        ),
    ));
    Json::Object(fields)
}

pub(crate) fn rib_entry_attributes_v3(
    a: &PathAttributes,
    atomic_aggregate: bool,
    large_communities: &[[u32; 3]],
) -> Json {
    let Json::Object(mut fields) = shared_attributes(a) else {
        unreachable!("route attributes render as an object")
    };
    fields.push(("atomic_aggregate", atomic_aggregate.into()));
    fields.push((
        "large_communities",
        Json::array(
            large_communities
                .iter()
                .map(|tuple| Json::array(tuple.iter().copied().map(Json::from))),
        ),
    ));
    Json::Object(fields)
}

/// The `route-evidence.v3` envelope of one TABLE_DUMP_V2 RIB entry.
pub(crate) fn rib_entry_v3(
    source: MessageSource,
    context: &ImportContext,
    prefix: &Prefix,
    attributes: Json,
    semantic_identity: Json,
    limits: &Limits,
) -> Result<Json> {
    let issues = vec!["imported_observation_not_wire_verified"];
    if limits.elements == 0 {
        return Err(Error::limit("bgp_route_output"));
    }
    let route = Json::object([
        ("action", RouteAction::Announce.as_str().into()),
        ("prefix", prefix.json()),
        ("field_start", 0u64.json()),
        ("field_end", 0u64.json()),
        ("attributes_ref", 0u32.into()),
        ("semantic_identity", semantic_identity),
    ]);
    Ok(envelope_json_v3(
        source,
        context.generation.to_string().into(),
        0,
        vec![route],
        vec![attributes],
        Json::Null,
        issues,
        EnvelopeDetails {
            message_detail: None,
            evidence: None,
            import_context: Some(context.json()),
        },
    ))
}

/// The `route-evidence.v3` envelope of an imported UPDATE: shared attributes
/// and `imported_attribute_occurrences` appear once on the envelope rather than
/// repeating on every route.
#[allow(clippy::too_many_arguments)]
pub(crate) fn imported_update_v3(
    source: MessageSource,
    generation: u64,
    records: &[RouteRecord],
    identities: &[RenderedIdentity],
    inventory: Json,
    atomic_aggregate: bool,
    issues: Vec<&'static str>,
    details: EnvelopeDetails,
    limits: &Limits,
) -> Result<Json> {
    if records.len() > limits.elements || issues.len() > limits.elements {
        return Err(Error::limit("bgp_route_output"));
    }
    if records.len() != identities.len() {
        return Err(bad(
            "bgp_mrt_import",
            0,
            "identity fanout does not match routes",
        ));
    }
    let mut shared_ptrs: Vec<*const PathAttributes> = Vec::new();
    let mut shared_attrs: Vec<Json> = Vec::new();
    let mut routes = Vec::with_capacity(records.len());
    for (record, identity) in records.iter().zip(identities) {
        let ptr = std::sync::Arc::as_ptr(&record.attributes);
        let attr_idx = if let Some(pos) = shared_ptrs.iter().position(|&p| p == ptr) {
            pos
        } else {
            let Json::Object(mut fields) = shared_attributes(&record.attributes) else {
                unreachable!()
            };
            fields.push(("atomic_aggregate", atomic_aggregate.into()));
            let idx = shared_attrs.len();
            shared_ptrs.push(ptr);
            shared_attrs.push(Json::Object(fields));
            idx
        };
        let mut route_fields = vec![
            ("action", record.action.as_str().into()),
            ("prefix", record.prefix.json()),
            ("field_start", record.start.json()),
            ("field_end", record.end.json()),
            ("attributes_ref", (attr_idx as u32).into()),
            ("semantic_identity", identity.json.clone()),
        ];
        if let Some(path_id) = record.path_id {
            route_fields.push(("path_id", path_id.into()));
        }
        routes.push(Json::Object(route_fields));
    }
    let envelope = envelope_json_v3(
        source,
        generation.json(),
        0,
        routes,
        shared_attrs,
        inventory,
        issues,
        details,
    );
    let cap = limits
        .input_bytes
        .min(limits.output_bytes)
        .min(limits.retained_bytes);
    envelope.encoded_len_bounded(cap)?;
    Ok(envelope)
}

#[allow(clippy::too_many_arguments)]
fn envelope_json_v3(
    source: MessageSource,
    generation: Json,
    message_type: u8,
    routes: Vec<Json>,
    shared_attributes: Vec<Json>,
    imported_attribute_occurrences: Json,
    mut issues: Vec<&'static str>,
    details: EnvelopeDetails,
) -> Json {
    let non_authoritative = [
        "route_candidates_are_not_endpoint_state",
        "cross_source_correlation_requires_explicit_join",
    ];
    issues.extend(non_authoritative);
    claims::object!([
        ("schema", SCHEMA_V3.into()),
        ("source_kind", source.kind.as_str().into()),
        ("source_id", source.source_id.into()),
        ("record_id", source.record_id.into()),
        (
            "observed_at_ns",
            source
                .observed_at_ns
                .map_or(Json::Null, |n| n.to_string().into()),
        ),
        ("session", source.session.map_or(Json::Null, Json::String)),
        ("direction", source.direction.map_or(Json::Null, Json::from)),
        ("peer", source.peer.map_or(Json::Null, Json::String)),
        ("local", source.local.map_or(Json::Null, Json::String)),
        ("generation", generation),
        (
            "import_context",
            details.import_context.unwrap_or(Json::Null),
        ),
        ("import_boundary", Json::Null),
        ("message_type", message_type.into()),
        ("shared_attributes", Json::Array(shared_attributes)),
        (
            "imported_attribute_occurrences",
            imported_attribute_occurrences,
        ),
        ("routes", Json::Array(routes)),
        (
            "message_detail",
            details.message_detail.unwrap_or(Json::Null),
        ),
        ("issues", Json::array(issues.into_iter().map(Json::from))),
        ("evidence", details.evidence.unwrap_or(Json::Null)),
        ..claims::ROUTE_EVIDENCE,
    ])
}

/// The `route-evidence.v2` envelope of one TABLE_DUMP_V2 RIB entry imported
/// under `context`: one announced route without source spans or attribute
/// ranges, its [`rib_entry_attributes`] and its semantic identity.
pub(crate) fn rib_entry(
    source: MessageSource,
    context: &ImportContext,
    prefix: &Prefix,
    attributes: Json,
    semantic_identity: Json,
    limits: &Limits,
) -> Result<Json> {
    let issues = vec!["imported_observation_not_wire_verified"];
    if limits.elements == 0 {
        return Err(Error::limit("bgp_route_output"));
    }
    let route = Json::object([
        ("action", RouteAction::Announce.as_str().into()),
        ("prefix", prefix.json()),
        ("field_start", 0u64.json()),
        ("field_end", 0u64.json()),
        ("attributes", attributes),
        ("attribute_ranges", Json::Array(Vec::new())),
        ("semantic_identity", semantic_identity),
    ]);
    Ok(envelope_json(
        source,
        context.generation.to_string().into(),
        0,
        vec![route],
        issues,
        EnvelopeDetails {
            message_detail: None,
            evidence: None,
            import_context: Some(context.json()),
        },
    ))
}

/// The `route-evidence.v2` envelope of a caller generation boundary: a route
/// free imported observation carrying its import context and boundary.
pub(crate) fn generation_boundary(
    context: &ImportContext,
    boundary: &GenerationBoundary,
    record_id: &str,
    observed_at_ns: Option<i64>,
) -> Json {
    let optional = |value: &Option<String>| value.clone().map_or(Json::Null, Json::String);
    claims::object!([
        ("schema", SCHEMA.into()),
        ("source_kind", "imported".into()),
        ("source_id", context.source_id.clone().into()),
        ("record_id", record_id.into()),
        (
            "observed_at_ns",
            observed_at_ns.map_or(Json::Null, |n| n.to_string().into()),
        ),
        ("session", context.session.clone().into()),
        ("direction", Json::Null),
        ("peer", optional(&context.peer)),
        ("local", optional(&context.local)),
        ("generation", context.generation.to_string().into()),
        ("message_type", 0u8.into()),
        ("routes", Json::Array(Vec::new())),
        ("message_detail", Json::Null),
        (
            "issues",
            Json::array(
                [
                    "imported_observation_not_wire_verified",
                    "caller_import_generation_boundary",
                    "route_candidates_are_not_endpoint_state",
                    "cross_source_correlation_requires_explicit_join",
                ]
                .into_iter()
                .map(Json::from),
            ),
        ),
        ("evidence", Json::Null),
        ..claims::ROUTE_EVIDENCE,
        ("import_context", context.json()),
        ("import_boundary", boundary.json()),
    ])
}

/// The envelope of `routes` already rendered, with the two non-authority
/// issues appended to `issues`.
fn envelope_json(
    source: MessageSource,
    generation: Json,
    message_type: u8,
    routes: Vec<Json>,
    mut issues: Vec<&'static str>,
    details: EnvelopeDetails,
) -> Json {
    let non_authoritative = [
        "route_candidates_are_not_endpoint_state",
        "cross_source_correlation_requires_explicit_join",
    ];
    issues.extend(non_authoritative);
    claims::object!([
        ("schema", SCHEMA.into()),
        ("source_kind", source.kind.as_str().into()),
        ("source_id", source.source_id.into()),
        ("record_id", source.record_id.into()),
        (
            "observed_at_ns",
            source
                .observed_at_ns
                .map_or(Json::Null, |n| n.to_string().into()),
        ),
        ("session", source.session.map_or(Json::Null, Json::String)),
        ("direction", source.direction.map_or(Json::Null, Json::from)),
        ("peer", source.peer.map_or(Json::Null, Json::String)),
        ("local", source.local.map_or(Json::Null, Json::String)),
        ("generation", generation),
        (
            "import_context",
            details.import_context.unwrap_or(Json::Null),
        ),
        ("import_boundary", Json::Null),
        ("message_type", message_type.into()),
        ("routes", Json::Array(routes)),
        (
            "message_detail",
            details.message_detail.unwrap_or(Json::Null),
        ),
        ("issues", Json::array(issues.into_iter().map(Json::from))),
        ("evidence", details.evidence.unwrap_or(Json::Null)),
        ..claims::ROUTE_EVIDENCE,
    ])
}

pub(crate) fn route_json(
    record: &RouteRecord,
    source_kind: SourceKind,
    limits: &Limits,
) -> Result<Json> {
    let mut value = Json::object([
        ("action", record.action.as_str().into()),
        ("prefix", record.prefix.json()),
        ("field_start", record.start.json()),
        ("field_end", record.end.json()),
        ("attributes", attributes(&record.attributes)),
        (
            "attribute_ranges",
            Json::array(record.attribute_ranges.iter().map(attribute_range)),
        ),
    ]);
    if source_kind == SourceKind::Captured {
        let Json::Object(fields) = &mut value else {
            return Err(bad(
                "bgp_semantic_identity",
                record.start,
                "normalized route envelope is not an object",
            ));
        };
        fields.push((
            "semantic_identity",
            capture_semantic_identity(record, limits)?,
        ));
    }
    if let (Some(path_id), Json::Object(fields)) = (record.path_id, &mut value) {
        fields.push(("path_id", path_id.into()));
    }
    Ok(value)
}

/// Attach the preflighted source proof to an imported envelope. BMP and MRT
/// share this join rather than maintaining separate semantic carrier rules.
pub(crate) fn finish_imported_update(
    normalized: &mut Json,
    identities: &[RenderedIdentity],
    inventory: Json,
    atomic_aggregate: bool,
    limits: &Limits,
) -> Result<()> {
    let cap = limits
        .input_bytes
        .min(limits.output_bytes)
        .min(limits.retained_bytes);
    let mut size = normalized.encoded_len_bounded(cap)?;
    let Json::Object(fields) = normalized else {
        return Err(bad("bgp_mrt_import", 0, "route envelope absent"));
    };
    let routes = fields
        .iter_mut()
        .find_map(|(key, value)| (*key == "routes").then_some(value))
        .ok_or_else(|| bad("bgp_mrt_import", 0, "routes absent"))?;
    let Json::Array(routes) = routes else {
        return Err(bad("bgp_mrt_import", 0, "routes not array"));
    };
    if routes.len() != identities.len() {
        return Err(bad(
            "bgp_mrt_import",
            0,
            "identity fanout does not match routes",
        ));
    }
    let inventory_size = inventory.encoded_len_bounded(cap)?;
    let identity_key = Json::from("semantic_identity").encoded_len_bounded(cap)? + 2;
    let inventory_key = Json::from("imported_attribute_occurrences").encoded_len_bounded(cap)? + 2;
    let atomic_key = Json::from("atomic_aggregate").encoded_len_bounded(cap)? + 1;
    for (route, identity) in routes.iter().zip(identities) {
        let Json::Object(route) = route else {
            return Err(bad("bgp_mrt_import", 0, "route not object"));
        };
        let atom = route
            .iter()
            .find_map(|(key, value)| (*key == "attributes").then_some(value))
            .and_then(|value| match value {
                Json::Object(attrs) => Some(attrs),
                _ => None,
            });
        let growth = identity_key
            .checked_add(identity.json.encoded_len_bounded(cap)?)
            .and_then(|size| size.checked_add(inventory_key))
            .and_then(|size| size.checked_add(inventory_size))
            .and_then(|size| {
                size.checked_add(atom.map_or(0, |attrs| {
                    atomic_key
                        + usize::from(!attrs.is_empty())
                        + if atomic_aggregate { 4 } else { 5 }
                }))
            })
            .ok_or_else(|| Error::limit("bgp_mrt_imported_occurrence_fanout"))?;
        size = size
            .checked_add(growth)
            .filter(|size| *size <= cap.min(limits.work))
            .ok_or_else(|| Error::limit("bgp_mrt_imported_occurrence_fanout"))?;
    }
    for (route, identity) in routes.iter_mut().zip(identities) {
        let Json::Object(route) = route else {
            unreachable!("preflighted route")
        };
        route.push(("semantic_identity", identity.json.clone()));
        route.push(("imported_attribute_occurrences", inventory.clone()));
        if let Some(Json::Object(attributes)) = route
            .iter_mut()
            .find_map(|(key, value)| (*key == "attributes").then_some(value))
        {
            attributes.push(("atomic_aggregate", atomic_aggregate.into()));
        }
    }
    let actual = normalized.encoded_len_bounded(cap)?;
    if actual != size {
        return Err(bad(
            "bgp_mrt_import",
            0,
            "imported proof size changed after preflight",
        ));
    }
    Ok(())
}
