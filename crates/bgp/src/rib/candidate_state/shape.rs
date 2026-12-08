//! The typed shape of an accepted `route-evidence.v2` document and of the
//! documents nested in it by id (import context, producer context, semantic
//! route identity, imported attribute occurrences).
//!
//! The tables mirror the schema files under `docs/schemas/`; the test below
//! holds each table to its file. Where the crate has a closed vocabulary for a
//! member the schema types only as a string, the table names the vocabulary,
//! and where the schema's string is a wide integer, the table requires the
//! canonical decimal spelling.
//!
//! [`conform`] rebuilds a document from the leaves it checked against these
//! tables: every member is known, present when required and of its type,
//! open data keeps its integers within 32 bits, and nothing else is carried.
//! The journal reader retains the rebuilt document, so the candidate-state,
//! association and replay outputs that render a read observation render only
//! values of the schema's types.
use crate::model::status::{
    As4Status, AttributeDisposition, EnvelopeDefect, Interpretation, OpaqueNlriKind,
    PeerRelationship, PeerRelationshipBasis, Repetition, RouteAction, SourceKind, UpdateAction,
    UpdateDisposition, Vocabulary,
};
use pcap_evidence_core::depth::bad;
use pcap_evidence_core::{json::Json, Error, Result};
use std::collections::BTreeSet;

/// The type of one value.
#[derive(Clone, Copy)]
pub(super) enum Shape {
    Bool,
    /// A claim: the literal `false`.
    False,
    /// A JSON number within `u32`.
    U32,
    /// A canonical signed decimal string (no sign on zero, no leading zero).
    Dec,
    /// 64 lowercase hexadecimal digits.
    Sha256,
    Text,
    Const(&'static str),
    /// A string one of the crate's closed vocabularies spells.
    Vocab(fn(&str) -> bool),
    /// Open data: any value whose integers fit 32 bits; an object member
    /// `width_established` is `false`, and no object has a `schema` or
    /// `decoder_version` member.
    Data,
    Nullable(&'static Shape),
    Array(&'static Shape),
    /// A closed object.
    Object(&'static [Member]),
}
use Shape::{Array, Bool, Const, Data, Dec, False, Nullable, Object, Sha256, Text, Vocab, U32};

pub(super) struct Member {
    pub(super) name: &'static str,
    pub(super) shape: Shape,
    pub(super) required: bool,
}
const fn req(name: &'static str, shape: Shape) -> Member {
    Member {
        name,
        shape,
        required: true,
    }
}
const fn opt(name: &'static str, shape: Shape) -> Member {
    Member {
        name,
        shape,
        required: false,
    }
}

fn known<T: Vocabulary>(name: &str) -> bool {
    T::from_name(name).is_some()
}

const PREFIX: Shape = Object(&[
    req("afi", U32),
    req("safi", U32),
    req("length", U32),
    req("address", Text),
]);
const FAMILY: Shape = Object(&[req("afi", U32), req("safi", U32)]);
const DIRECTION_FAMILY: Shape = Object(&[req("direction", U32), req("afi", U32), req("safi", U32)]);
const AS_PATH_SEGMENT: Shape = Object(&[req("kind", U32), req("values", Array(&U32))]);

const PACKET: Shape = Object(&[req("frame", Dec), req("record_offset", Dec)]);
const SPAN: Shape = Object(&[
    req("frame", Dec),
    req("record_offset", Dec),
    req("packet_start", Dec),
    req("start", Dec),
    req("end", Dec),
]);
/// Captured source evidence.
const EVIDENCE: Shape = Object(&[
    req("byte_length", Nullable(&Dec)),
    req("reconstructed_sha256", Sha256),
    req("packets", Array(&PACKET)),
    req("spans", Array(&SPAN)),
]);

const VALIDATION: Shape = Object(&[
    req("known", Bool),
    req("expected_flags", Nullable(&U32)),
    req("flags_valid", Bool),
    req("reserved_bits_nonzero", Bool),
    req("partial_bit_unexpected", Bool),
    req("length_valid", Bool),
    req("multiplicity_valid", Bool),
]);
/// One path-attribute occurrence of a captured or imported UPDATE.
const ATTRIBUTE_RANGE: Shape = Object(&[
    req("type", U32),
    req("flags", U32),
    req("start", Dec),
    req("end", Dec),
    req("sha256", Sha256),
    req("value_start", Dec),
    req("value_end", Dec),
    req("decoded", Data),
    req("interpretation", Vocab(known::<Interpretation>)),
    req("repetition", Vocab(known::<Repetition>)),
    req("validation", VALIDATION),
    req("disposition", Vocab(known::<AttributeDisposition>)),
    req(
        "peer_relationship",
        Nullable(&Vocab(known::<PeerRelationship>)),
    ),
    req("peer_relationship_unresolved", Bool),
    req(
        "peer_relationship_basis",
        Nullable(&Vocab(known::<PeerRelationshipBasis>)),
    ),
    opt("value_hex", Text),
]);
/// [`ATTRIBUTE_RANGE`] with its raw value, as an imported inventory carries it.
const IMPORTED_OCCURRENCE: Shape = Object(&[
    req("type", U32),
    req("flags", U32),
    req("start", Dec),
    req("end", Dec),
    req("sha256", Sha256),
    req("value_start", Dec),
    req("value_end", Dec),
    req("decoded", Data),
    req("interpretation", Vocab(known::<Interpretation>)),
    req("repetition", Vocab(known::<Repetition>)),
    req("validation", VALIDATION),
    req("disposition", Vocab(known::<AttributeDisposition>)),
    req(
        "peer_relationship",
        Nullable(&Vocab(known::<PeerRelationship>)),
    ),
    req("peer_relationship_unresolved", Bool),
    req(
        "peer_relationship_basis",
        Nullable(&Vocab(known::<PeerRelationshipBasis>)),
    ),
    req("value_hex", Text),
]);

const AS4_RECONSTRUCTION: Shape = Object(&[
    req("status", Vocab(known::<As4Status>)),
    req("effective_as_path", Array(&AS_PATH_SEGMENT)),
    req("effective_aggregator", Nullable(&Text)),
    req("base_as_path_start", Nullable(&Dec)),
    req("as4_path_start", Nullable(&Dec)),
    req("base_aggregator_start", Nullable(&Dec)),
    req("as4_aggregator_start", Nullable(&Dec)),
]);
const MALFORMED_ATTRIBUTE_ENVELOPE: Shape = Object(&[
    req("reason", Vocab(known::<EnvelopeDefect>)),
    req("type", Nullable(&U32)),
    req("start", Dec),
    req("end", Dec),
    req("sha256", Sha256),
]);
const OPAQUE_NLRI: Shape = Object(&[
    req("kind", Vocab(known::<OpaqueNlriKind>)),
    opt("action", Vocab(known::<RouteAction>)),
    req("start", Dec),
    req("end", Dec),
    req("sha256", Sha256),
    opt("prefix", PREFIX),
]);
const CONTAINER_LAYOUT: Shape = Object(&[
    req("asn_width", Nullable(&U32)),
    req("layout_source", Text),
    opt("add_path", Bool),
]);
const MESSAGE_RANGE: Shape = Object(&[req("start", Dec), req("end", Dec), req("sha256", Sha256)]);

const FIELD_RANGE: Shape = Object(&[req("name", Text), req("start", Dec), req("end", Dec)]);
const OPEN_PARAMETER: Shape = Object(&[
    req("type", U32),
    req("start", Dec),
    req("end", Dec),
    req("value_start", Dec),
    req("sha256", Sha256),
    req("interpretation", Text),
]);
const CAPABILITY_OCCURRENCE: Shape = Object(&[
    req("code", U32),
    req("length", U32),
    req("start", Dec),
    req("end", Dec),
    req("value_start", Dec),
    req("value_end", Dec),
    req("parameter_start", Dec),
    req("parameter_end", Dec),
    req("sha256", Sha256),
    req("decoded", Data),
    req("valid", Bool),
    req("invalid_reason", Nullable(&Text)),
    req("repetition", Text),
    req("interpretation", Text),
]);

/// The union of the message details every producer writes: a captured
/// UPDATE, OPEN, NOTIFICATION or ROUTE-REFRESH, and an MRT or BMP UPDATE.
const MESSAGE_DETAIL: Shape = Object(&[
    // UPDATE (captured and imported).
    opt("attribute_ranges", Array(&ATTRIBUTE_RANGE)),
    opt("internal_local_pref_missing", Bool),
    opt(
        "malformed_attribute_envelope",
        Nullable(&MALFORMED_ATTRIBUTE_ENVELOPE),
    ),
    opt(
        "peer_relationship",
        Nullable(&Vocab(known::<PeerRelationship>)),
    ),
    opt(
        "peer_relationship_basis",
        Nullable(&Vocab(known::<PeerRelationshipBasis>)),
    ),
    opt("peer_relationship_unresolved", Bool),
    opt("end_of_rib", Nullable(&Array(&FAMILY))),
    opt("as4_reconstruction", AS4_RECONSTRUCTION),
    opt("opaque_nlri", Array(&OPAQUE_NLRI)),
    // Captured UPDATE.
    opt("update_disposition", Vocab(known::<UpdateDisposition>)),
    opt("known_update_disposition", Vocab(known::<UpdateAction>)),
    opt("missing_mandatory", Array(&U32)),
    opt("path_replacement_performed", Bool),
    // Imported UPDATE.
    opt("disposition", Vocab(known::<UpdateDisposition>)),
    opt("known_disposition", Vocab(known::<UpdateAction>)),
    opt("route_projection_incomplete", Bool),
    opt("missing_mandatory_attributes", Array(&U32)),
    opt("capability_context_basis", Text),
    opt("container_layout", CONTAINER_LAYOUT),
    opt("message_range", Nullable(&MESSAGE_RANGE)),
    opt("message_sha256", Nullable(&Sha256)),
    opt("bmp_policy_view", Text),
    // OPEN.
    opt("version", U32),
    opt("autonomous_system", U32),
    opt("hold_time", U32),
    opt("identifier", Text),
    opt("four_octet_asn", Nullable(&U32)),
    opt("capabilities", Array(&U32)),
    opt("extended_optional_parameters", Bool),
    opt("field_ranges", Array(&FIELD_RANGE)),
    opt("parameters", Array(&OPEN_PARAMETER)),
    opt("capability_occurrences", Array(&CAPABILITY_OCCURRENCE)),
    opt("ambiguous", Bool),
    opt("negotiation_established", False),
    // ROUTE-REFRESH.
    opt("afi", U32),
    opt("reserved", U32),
    opt("subtype_kind", Text),
    opt("safi", U32),
    opt("enhanced_layout_context", Bool),
    // NOTIFICATION.
    opt("code", U32),
    opt("subcode", U32),
    opt("data_len", Dec),
    opt("data_sha256", Sha256),
]);

const ATTRIBUTES: Shape = Object(&[
    req("origin", Nullable(&U32)),
    req("as_path", Array(&AS_PATH_SEGMENT)),
    req("next_hop", Nullable(&Text)),
    req("med", Nullable(&U32)),
    req("local_preference", Nullable(&U32)),
    req("aggregator", Nullable(&Text)),
    req("communities", Array(&U32)),
    req("originator_id", Nullable(&Text)),
    req("cluster_list", Array(&Text)),
    req("mp_reach", Array(&PREFIX)),
    req("mp_unreach", Array(&PREFIX)),
    opt("atomic_aggregate", Bool),
    opt("large_communities", Array(&Array(&U32))),
]);

/// `pcap-evidence.bgp.semantic-route-identity.v2`: the identity alternative.
/// The opaque-only status belongs to collector RIB candidates, never to a
/// route of route evidence.
const SEMANTIC_IDENTITY: Shape = Object(&[
    req(
        "schema",
        Const("pcap-evidence.bgp.semantic-route-identity.v2"),
    ),
    req("completeness", Text),
    req("fingerprint_sha256", Nullable(&Sha256)),
    req("canonical_payload", Nullable(&IDENTITY_PAYLOAD)),
    req("opaque_occurrence_fingerprints", Array(&OPAQUE_FINGERPRINT)),
    req("incompleteness_reasons", Array(&Text)),
]);
const IDENTITY_PAYLOAD: Shape = Object(&[
    req("route_key", Object(&[req("prefix", PREFIX)])),
    req("attributes", IDENTITY_ATTRIBUTES),
]);
const IDENTITY_ATTRIBUTES: Shape = Object(&[
    req("origin", U32),
    req("as_path", Array(&AS_PATH_SEGMENT)),
    req("next_hop", Nullable(&Text)),
    req("med", Nullable(&U32)),
    req("local_preference", Nullable(&U32)),
    req("aggregator", Nullable(&Text)),
    req("atomic_aggregate", Bool),
    req("communities", Array(&U32)),
    req("large_communities", Array(&Array(&U32))),
    req("originator_id", Nullable(&Text)),
    req("cluster_list", Array(&Text)),
]);
const OPAQUE_FINGERPRINT: Shape = Object(&[
    req("type", U32),
    req("flags", U32),
    req("value_sha256", Sha256),
]);

/// `pcap-evidence.bgp.imported-attribute-occurrences.v2`.
const IMPORTED_OCCURRENCES: Shape = Object(&[
    req(
        "schema",
        Const("pcap-evidence.bgp.imported-attribute-occurrences.v2"),
    ),
    req("coordinate_system", Text),
    req("message_length", Dec),
    req("message_sha256", Nullable(&Sha256)),
    req("message_prefix_hex", Text),
    req("message_suffix_hex", Text),
    req("occurrences", Array(&IMPORTED_OCCURRENCE)),
]);

const SHARED_ATTRIBUTES: Shape = Object(&[
    req("origin", Nullable(&U32)),
    req("as_path", Array(&AS_PATH_SEGMENT)),
    req("next_hop", Nullable(&Text)),
    req("med", Nullable(&U32)),
    req("local_preference", Nullable(&U32)),
    req("aggregator", Nullable(&Text)),
    req("communities", Array(&U32)),
    req("originator_id", Nullable(&Text)),
    req("cluster_list", Array(&Text)),
    opt("atomic_aggregate", Bool),
    opt("large_communities", Array(&Array(&U32))),
]);

const ROUTE_V3: Shape = Object(&[
    req("action", Vocab(known::<RouteAction>)),
    req("prefix", PREFIX),
    opt("path_id", Nullable(&U32)),
    req("field_start", Dec),
    req("field_end", Dec),
    req("attributes_ref", U32),
    opt("semantic_identity", SEMANTIC_IDENTITY),
]);

const ROUTE: Shape = Object(&[
    req("action", Vocab(known::<RouteAction>)),
    req("prefix", PREFIX),
    opt("path_id", Nullable(&U32)),
    req("field_start", Dec),
    req("field_end", Dec),
    req("attributes", ATTRIBUTES),
    req("attribute_ranges", Array(&ATTRIBUTE_RANGE)),
    opt("semantic_identity", SEMANTIC_IDENTITY),
    opt("imported_attribute_occurrences", IMPORTED_OCCURRENCES),
]);

/// `pcap-evidence.bgp.import-context.v1`.
const IMPORT_CONTEXT: Shape = Object(&[
    req("schema", Const("pcap-evidence.bgp.import-context.v1")),
    req("source_schema", Text),
    req("source_version", Nullable(&Text)),
    req("source_id", Nullable(&Text)),
    req(
        "batch",
        Object(&[
            req("batch_id", Nullable(&Text)),
            req("byte_length", Nullable(&Dec)),
            req("sha256", Nullable(&Sha256)),
        ]),
    ),
    req("checkpoint_id", Nullable(&Text)),
    req("session", Nullable(&Text)),
    req("generation", Nullable(&Dec)),
    req("direction", Nullable(&U32)),
    req("peer", Nullable(&Text)),
    req("local", Nullable(&Text)),
    req(
        "clock",
        Object(&[
            req("clock_id", Nullable(&Text)),
            req("policy", Text),
            req("reported_uncertainty_ns", Nullable(&Text)),
            req("ordering_established", False),
        ]),
    ),
    req(
        "provenance",
        Array(&Object(&[
            req("start", Dec),
            req("end", Dec),
            req("sha256", Nullable(&Sha256)),
        ])),
    ),
    req("source_authenticated", False),
    req("wire_verified", False),
]);

/// `pcap-evidence.bgp.producer-context.v2`.
const PRODUCER_CONTEXT: Shape = Object(&[
    req("schema", Const("pcap-evidence.bgp.producer-context.v2")),
    req("scope_bound", Bool),
    req("asn_width", Nullable(&U32)),
    req("asn_width_basis", Text),
    req(
        "capability_layout",
        Object(&[
            req("multiprotocol", Array(&FAMILY)),
            req("add_path", Array(&DIRECTION_FAMILY)),
            req("unresolved_add_path", Array(&DIRECTION_FAMILY)),
            req("extended_messages", Bool),
            req("extended_message_senders", Array(&U32)),
            req("enhanced_refresh", Bool),
            req("enhanced_refresh_senders", Array(&U32)),
            req("basis", Text),
        ]),
    ),
    req("open_sides", Array(&OPEN_SIDE)),
    req("causality_established", False),
    req("endpoint_state_established", False),
    req("negotiation_established", False),
    req("source_authority_established", False),
]);
const OPEN_SIDE: Shape = Object(&[
    req("direction", Nullable(&U32)),
    req("advertised_asn_width", Nullable(&U32)),
    req(
        "observations",
        Array(&Object(&[
            req(
                "source",
                Object(&[
                    req("source_id", Nullable(&Text)),
                    req("record_id", Nullable(&Text)),
                    req("session", Nullable(&Dec)),
                    req("direction", Nullable(&U32)),
                    req("peer", Nullable(&Text)),
                    req("local", Nullable(&Text)),
                    req("observed_at_ns", Nullable(&Dec)),
                ]),
            ),
            req("open", OPEN),
            req("evidence", EVIDENCE),
            req("wire_source_authentication_established", False),
        ])),
    ),
]);
/// The OPEN detail a producer context retains for each side.
const OPEN: Shape = Object(&[
    req("version", U32),
    req("autonomous_system", U32),
    req("hold_time", U32),
    req("identifier", Text),
    req("four_octet_asn", Nullable(&U32)),
    req("capabilities", Array(&U32)),
    req("extended_optional_parameters", Bool),
    req("field_ranges", Array(&FIELD_RANGE)),
    req("parameters", Array(&OPEN_PARAMETER)),
    req("capability_occurrences", Array(&CAPABILITY_OCCURRENCE)),
    req("ambiguous", Bool),
    req("negotiation_established", False),
]);

/// `pcap-evidence.bgp.route-evidence.v2` as the reader accepts it: the
/// failure-only members (`status`, `code`, `field`, `offset`) are absent.
const ROUTE_EVIDENCE: Shape = Object(&[
    req("schema", Const("pcap-evidence.bgp.route-evidence.v2")),
    opt("source_kind", Vocab(known::<SourceKind>)),
    opt("source_id", Nullable(&Text)),
    opt("record_id", Nullable(&Text)),
    opt("observed_at_ns", Nullable(&Dec)),
    opt("session", Nullable(&Text)),
    opt("direction", Nullable(&U32)),
    opt("peer", Nullable(&Text)),
    opt("local", Nullable(&Text)),
    opt("generation", Nullable(&Dec)),
    opt("import_context", Nullable(&IMPORT_CONTEXT)),
    opt(
        "import_boundary",
        Nullable(&Object(&[
            req("previous_generation", Dec),
            req("reason", Text),
        ])),
    ),
    opt("producer_context", PRODUCER_CONTEXT),
    opt("message_type", U32),
    opt("routes", Array(&ROUTE)),
    opt("message_detail", Nullable(&MESSAGE_DETAIL)),
    opt("issues", Array(&Text)),
    opt("evidence", Nullable(&EVIDENCE)),
    req("causality_established", False),
    req("endpoint_state_established", False),
    opt("attack_established", False),
    opt("best_path_selected", False),
    opt("negotiation_established", False),
    opt("normative_conformance_certified", False),
    opt("reachability_established", False),
    opt("rib_established", False),
    opt("source_authority_established", False),
]);

const ROUTE_EVIDENCE_V3: Shape = Object(&[
    req("schema", Const("pcap-evidence.bgp.route-evidence.v3")),
    opt("source_kind", Vocab(known::<SourceKind>)),
    opt("source_id", Nullable(&Text)),
    opt("record_id", Nullable(&Text)),
    opt("observed_at_ns", Nullable(&Dec)),
    opt("session", Nullable(&Text)),
    opt("direction", Nullable(&U32)),
    opt("peer", Nullable(&Text)),
    opt("local", Nullable(&Text)),
    opt("generation", Nullable(&Dec)),
    opt("import_context", Nullable(&IMPORT_CONTEXT)),
    opt(
        "import_boundary",
        Nullable(&Object(&[
            req("previous_generation", Dec),
            req("reason", Text),
        ])),
    ),
    opt("producer_context", PRODUCER_CONTEXT),
    opt("message_type", U32),
    req("shared_attributes", Array(&SHARED_ATTRIBUTES)),
    req(
        "imported_attribute_occurrences",
        Nullable(&IMPORTED_OCCURRENCES),
    ),
    opt("routes", Array(&ROUTE_V3)),
    opt("message_detail", Nullable(&MESSAGE_DETAIL)),
    opt("issues", Array(&Text)),
    opt("evidence", Nullable(&EVIDENCE)),
    req("causality_established", False),
    req("endpoint_state_established", False),
    opt("attack_established", False),
    opt("best_path_selected", False),
    opt("negotiation_established", False),
    opt("normative_conformance_certified", False),
    opt("reachability_established", False),
    opt("rib_established", False),
    opt("source_authority_established", False),
]);

fn outside(detail: &'static str) -> Error {
    bad("bgp_state_schema", 0, detail)
}

/// The route-evidence document `value` rebuilt from its checked leaves, in
/// its own member order. Refuses any member or value outside the document's
/// typed shape; an accepted document rebuilds to itself.
pub(super) fn conform(value: &Json) -> Result<Json> {
    let schema = match value {
        Json::Object(fields) => fields.iter().find_map(|(k, v)| match v {
            Json::String(s) if *k == "schema" => Some(s.as_str()),
            _ => None,
        }),
        _ => None,
    };
    let shape = if schema == Some("pcap-evidence.bgp.route-evidence.v3") {
        &ROUTE_EVIDENCE_V3
    } else {
        &ROUTE_EVIDENCE
    };
    let rebuilt = rebuild(value, shape)?;
    if &rebuilt != value {
        return Err(outside("route evidence does not rebuild to itself"));
    }
    Ok(rebuilt)
}

fn rebuild(value: &Json, shape: &Shape) -> Result<Json> {
    match (shape, value) {
        (Bool, Json::Bool(flag)) => Ok(Json::Bool(*flag)),
        (False, Json::Bool(false)) => Ok(Json::Bool(false)),
        (U32, Json::Number(n)) if *n <= u64::from(u32::MAX) => Ok(Json::Number(*n)),
        (Dec, Json::String(s)) if canonical_decimal(s) => Ok(Json::String(s.clone())),
        (Sha256, Json::String(s)) if pcap_evidence_core::hex::is_digest(s) => {
            Ok(Json::String(s.clone()))
        }
        (Text, Json::String(s)) => Ok(Json::String(s.clone())),
        (Const(expected), Json::String(s)) if s == expected => Ok(Json::from(*expected)),
        (Vocab(known), Json::String(s)) if known(s) => Ok(Json::String(s.clone())),
        (Data, _) => data(value),
        (Nullable(_), Json::Null) => Ok(Json::Null),
        (Nullable(inner), _) => rebuild(value, inner),
        (Array(item), Json::Array(values)) => values
            .iter()
            .map(|value| rebuild(value, item))
            .collect::<Result<Vec<_>>>()
            .map(Json::Array),
        (Object(members), Json::Object(fields)) => {
            let mut seen = BTreeSet::new();
            let mut rebuilt = Vec::new();
            for (name, value) in fields {
                let member = members
                    .iter()
                    .find(|member| member.name == *name)
                    .ok_or_else(|| outside("unknown member"))?;
                if !seen.insert(member.name) {
                    return Err(outside("repeated member"));
                }
                rebuilt.push((member.name, rebuild(value, &member.shape)?));
            }
            if members
                .iter()
                .any(|member| member.required && !seen.contains(member.name))
            {
                return Err(outside("required member absent"));
            }
            Ok(Json::Object(rebuilt))
        }
        _ => Err(outside("value outside its schema type")),
    }
}

/// Open data: integers within 32 bits, members named once, a
/// `width_established` member only as `false`, and no `schema` or
/// `decoder_version` member, so no object inside it names a document schema.
fn data(value: &Json) -> Result<Json> {
    match value {
        Json::Null | Json::Bool(_) | Json::String(_) => Ok(value.clone()),
        Json::Number(n) if *n <= u64::from(u32::MAX) => Ok(Json::Number(*n)),
        Json::Number(_) => Err(outside("open data integer wider than 32 bits")),
        Json::Array(values) => values
            .iter()
            .map(data)
            .collect::<Result<Vec<_>>>()
            .map(Json::Array),
        Json::Object(fields) => {
            let mut seen = BTreeSet::new();
            let mut rebuilt = Vec::new();
            for (name, value) in fields {
                if !seen.insert(*name) {
                    return Err(outside("repeated member"));
                }
                if *name == "width_established" && value != &Json::Bool(false) {
                    return Err(outside("open data claims an established width"));
                }
                if matches!(*name, "schema" | "decoder_version") {
                    return Err(outside("open data names a document schema"));
                }
                rebuilt.push((*name, data(value)?));
            }
            Ok(Json::Object(rebuilt))
        }
    }
}

/// `^-?[0-9]+$` in its one spelling: no leading zero and no negative zero.
fn canonical_decimal(s: &str) -> bool {
    let digits = s.strip_prefix('-').unwrap_or(s);
    !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && (digits == "0" || !digits.starts_with('0'))
        && !(s.starts_with('-') && digits == "0")
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_evidence_testkit::json::{self, Value};

    fn schema(name: &str) -> Value {
        let path = format!(
            "{}/../../docs/schemas/{name}.schema.json",
            env!("CARGO_MANIFEST_DIR")
        );
        json::document(std::fs::read(path).unwrap())
    }

    /// The nested document a stub `{schema: {const: id}}` names.
    fn nested(id: &str) -> Option<(Value, &'static str)> {
        let file = match id {
            "pcap-evidence.bgp.import-context.v1" => "bgp.import-context.v1",
            "pcap-evidence.bgp.producer-context.v2" => "bgp.producer-context.v2",
            "pcap-evidence.bgp.semantic-route-identity.v2" => "bgp.semantic-route-identity.v2",
            "pcap-evidence.bgp.imported-attribute-occurrences.v2" => {
                "bgp.imported-attribute-occurrences.v2"
            }
            _ => return None,
        };
        Some((schema(file), file))
    }

    fn resolve<'a>(node: &'a Value, root: &'a Value) -> &'a Value {
        match node.member("$ref").and_then(Value::as_str) {
            Some(reference) => {
                let name = reference.rsplit('/').next().unwrap();
                match name {
                    "u32" | "dec" | "sha256" | "data" => node,
                    _ => root.get(&format!("$defs.{name}")).unwrap(),
                }
            }
            None => node,
        }
    }

    /// Holds `shape` to the schema `node` (with `$defs` in `root`): every
    /// object has exactly the schema's members and required set, and every
    /// leaf is the schema's type or a narrower one (a vocabulary or a
    /// canonical decimal for a string).
    fn check(shape: &Shape, node: &Value, root: &Value, path: &str) {
        let node = resolve(node, root);
        let reference = node.member("$ref").and_then(Value::as_str);
        let kind = node.member("type").and_then(Value::as_str);
        match shape {
            U32 => assert_eq!(reference, Some("#/$defs/u32"), "{path}"),
            Sha256 => assert_eq!(reference, Some("#/$defs/sha256"), "{path}"),
            Data => assert_eq!(reference, Some("#/$defs/data"), "{path}"),
            Dec => assert!(
                reference == Some("#/$defs/dec") || kind == Some("string"),
                "{path}"
            ),
            Text | Vocab(_) => assert_eq!(kind, Some("string"), "{path}"),
            Bool => assert_eq!(kind, Some("boolean"), "{path}"),
            False => assert_eq!(node.member("const"), Some(&Value::Bool(false)), "{path}"),
            Const(value) => assert_eq!(
                node.member("const").and_then(Value::as_str),
                Some(*value),
                "{path}"
            ),
            Nullable(inner) => {
                let alternatives = node.member("anyOf").and_then(Value::as_array);
                let alternatives = alternatives.unwrap_or_else(|| panic!("{path}: not nullable"));
                assert_eq!(alternatives.len(), 2, "{path}");
                let null = alternatives
                    .iter()
                    .position(|a| a.member("type").and_then(Value::as_str) == Some("null"))
                    .unwrap_or_else(|| panic!("{path}: no null alternative"));
                check(inner, &alternatives[1 - null], root, path);
            }
            Array(item) => {
                assert_eq!(kind, Some("array"), "{path}");
                check(
                    item,
                    node.member("items").unwrap(),
                    root,
                    &format!("{path}[]"),
                );
            }
            Object(members) => {
                let properties = node.member("properties").and_then(Value::as_object);
                let properties = properties.unwrap_or_else(|| panic!("{path}: not an object"));
                if let [(name, value)] = properties {
                    let id = value.member("const").and_then(Value::as_str);
                    if let (true, Some((file, _))) = (name == "schema", id.and_then(nested)) {
                        let mut root = file;
                        // The identity file's first alternative is the identity.
                        if let Some(first) = root.member("anyOf").and_then(Value::as_array) {
                            let mut first = first[0].clone();
                            if let (Value::Object(fields), Some(defs)) =
                                (&mut first, root.member("$defs"))
                            {
                                fields.push(("$defs".into(), defs.clone()));
                            }
                            root = first;
                        }
                        return check(shape, &root, &root, path);
                    }
                }
                assert_eq!(kind, Some("object"), "{path}");
                assert_eq!(
                    node.member("additionalProperties"),
                    Some(&Value::Bool(false)),
                    "{path}"
                );
                let required: Vec<&str> = node
                    .member("required")
                    .and_then(Value::as_array)
                    .unwrap_or(&[])
                    .iter()
                    .map(|v| v.as_str().unwrap())
                    .collect();
                for (name, _) in properties {
                    let failure_only = path == "route-evidence"
                        && matches!(name.as_str(), "status" | "code" | "field" | "offset");
                    assert!(
                        failure_only || members.iter().any(|m| m.name == name),
                        "{path}.{name}: schema member missing from the shape"
                    );
                }
                for member in *members {
                    let property = properties
                        .iter()
                        .find(|(name, _)| name == member.name)
                        .unwrap_or_else(|| panic!("{path}.{}: not in the schema", member.name));
                    assert_eq!(
                        member.required,
                        required.contains(&member.name),
                        "{path}.{}: requiredness",
                        member.name
                    );
                    check(
                        &member.shape,
                        &property.1,
                        root,
                        &format!("{path}.{}", member.name),
                    );
                }
            }
        }
    }

    #[test]
    fn shapes_hold_to_their_schema_files() {
        let root = schema("bgp.route-evidence.v2");
        check(&ROUTE_EVIDENCE, &root, &root, "route-evidence");
    }

    #[test]
    fn decimals_have_one_spelling() {
        for good in [
            "0",
            "7",
            "-7",
            "18446744073709551615",
            "-9223372036854775808",
        ] {
            assert!(canonical_decimal(good), "{good}");
        }
        for wrong in ["", "-", "-0", "007", "+7", "7 ", "0x7", "1e3"] {
            assert!(!canonical_decimal(wrong), "{wrong}");
        }
    }

    #[test]
    fn open_data_keeps_the_integer_rule() {
        assert!(data(&Json::array([Json::Number(u64::from(u32::MAX))])).is_ok());
        assert!(data(&Json::array([Json::Number(u64::from(u32::MAX) + 1)])).is_err());
        assert!(data(&Json::object([("width_established", true.into())])).is_err());
        assert!(data(&Json::object([("width_established", false.into())])).is_ok());
        assert!(data(&Json::Object(vec![("a", 1u32.into()), ("a", 1u32.into())])).is_err());
        let claimed = Json::object([("schema", "pcap-evidence.bgp.route-evidence.v2".into())]);
        assert!(data(&Json::array([claimed])).is_err());
        let framed = Json::object([("decoder_version", "product-framing/2".into())]);
        assert!(data(&framed).is_err());
    }
}
