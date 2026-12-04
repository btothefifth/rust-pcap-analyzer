//! Projection of typed decode results into the
//! `pcap-evidence.bgp.route-evidence.v1` JSON shape.
//!
//! These bytes are pinned: `observation_sha256` hashes the canonical encoding
//! of this projection and sealed stores embed it. Key order and spelling here
//! must not change without a schema version bump.
use crate::model::attrs::{
    As4Reconstruction, AsPathSegment, AttributeRange, AttributeValidation,
    MalformedAttributeEnvelope, PathAttributes,
};
use crate::model::message::{DecodedUpdate, OpaqueNlri};
use crate::model::prefix::Prefix;
use pcap_evidence_core::json::Json;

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
        ("mp_reach", Json::array(a.mp_reach.iter().map(Prefix::json))),
        (
            "mp_unreach",
            Json::array(a.mp_unreach.iter().map(Prefix::json)),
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
    let mut fields = vec![
        ("type", a.code.into()),
        ("flags", a.flags.into()),
        ("start", a.start.into()),
        ("end", a.end.into()),
        ("sha256", a.sha256.clone().into()),
        ("value_start", a.value_start.into()),
        ("value_end", a.end.into()),
        ("decoded", a.value.clone()),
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
        ("base_as_path_start", optional(r.base_as_path_start)),
        ("as4_path_start", optional(r.as4_path_start)),
        ("base_aggregator_start", optional(r.base_aggregator_start)),
        ("as4_aggregator_start", optional(r.as4_aggregator_start)),
    ])
}

pub(crate) fn malformed_attribute_envelope(m: Option<&MalformedAttributeEnvelope>) -> Json {
    let Some(m) = m else {
        return Json::Null;
    };
    Json::object([
        ("reason", m.reason.as_str().into()),
        ("type", optional(m.code)),
        ("start", m.start.into()),
        ("end", m.end.into()),
        ("sha256", m.sha256.clone().into()),
    ])
}

pub(crate) fn opaque_nlri(o: &OpaqueNlri) -> Json {
    let Some(route) = &o.route else {
        return Json::object([
            ("kind", o.kind.as_str().into()),
            ("start", o.start.into()),
            ("end", o.end.into()),
            ("sha256", o.sha256.clone().into()),
        ]);
    };
    let mut fields = vec![
        ("kind", o.kind.as_str().into()),
        ("action", route.action.as_str().into()),
        ("start", o.start.into()),
        ("end", o.end.into()),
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
    vec![
        (
            "attribute_ranges",
            Json::array(u.attribute_ranges.iter().map(attribute_range)),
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
