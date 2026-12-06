//! The stored-journal reader: an [`Observation`] from a `route-evidence.v2`
//! document read back from a journal, a store or a caller. This is the one
//! place the candidate state parses route-evidence JSON; every field and
//! cross-field rule of the document is checked here.
use super::shape;
use super::{
    ImportScope, Observation, ObservationKind, ObservationParts, PathId, Prefix, RouteObservation,
    Source,
};
use crate::budget::tree_budget;
use crate::model::source::{GenerationBoundary, ImportContext};
use crate::render::claims;
use crate::render::import::IMPORTED_ATTRIBUTE_OCCURRENCES_SCHEMA;
use crate::render::route_evidence_v2::SCHEMA_V3 as ROUTE_SCHEMA_V3;
use crate::util::{
    array, byte, canonical_json as canonical, checked_add as add, member, number, object,
    optional_direction, optional_text, require_sha256_hex, text, wide,
};
use crate::wire::{RouteAction, SourceKind, SCHEMA as ROUTE_SCHEMA};
use pcap_evidence_core::depth::{bad, Limits};
use pcap_evidence_core::{json::Json, sha256, Error, Result};
use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

impl Observation {
    pub fn from_normalized(
        value: &Json,
        imported_scope: Option<ImportScope>,
        limits: &Limits,
    ) -> Result<Self> {
        limits.validate()?;
        let stats = tree_budget(value, limits)?;
        value.encode_bounded(limits.input_bytes)?;
        let schema_id = text(member(value, "schema")?)?;
        let is_v3 = match schema_id {
            ROUTE_SCHEMA => false,
            ROUTE_SCHEMA_V3 => true,
            _ => {
                return Err(bad(
                    "bgp_state_schema",
                    0,
                    "expected normalized route evidence",
                ));
            }
        };
        // Stored documents are untrusted: every claim a route-evidence
        // document carries must hold its renderer's value. Only documents
        // decoded from a captured message carry the captured claims.
        for (name, claim) in claims::ROUTE_EVIDENCE.members() {
            if member(value, name)? != &claim {
                return Err(bad(
                    "bgp_state_authority",
                    0,
                    "authority claims are not accepted",
                ));
            }
        }
        for (name, claim) in claims::CAPTURED_ROUTE_EVIDENCE.members() {
            if optional_member(value, name)?.is_some_and(|stored| stored != &claim) {
                return Err(bad(
                    "bgp_state_authority",
                    0,
                    "optional authority claims must be absent or false",
                ));
            }
        }
        let kind = SourceKind::from_name(text(member(value, "source_kind")?)?)
            .ok_or_else(|| bad("bgp_state_source", 0, "unknown source kind"))?;
        let mut source = Source {
            kind,
            source_id: identity_text(member(value, "source_id")?)?,
            record_id: identity_text(member(value, "record_id")?)?,
            session: optional_identity(member(value, "session")?)?,
            generation: if member(value, "generation")? == &Json::Null {
                None
            } else {
                Some(wide(member(value, "generation")?)?)
            },
            direction: optional_direction(member(value, "direction")?)?,
            observed_at_ns: optional_time(member(value, "observed_at_ns")?)?,
            peer: optional_text(member(value, "peer")?)?,
            local: optional_text(member(value, "local")?)?,
        };
        let message = number(member(value, "message_type")?)?;
        let mut observation_kind = match (kind, message) {
            (SourceKind::Imported, 0) | (SourceKind::Captured, 2) => ObservationKind::Routes,
            (SourceKind::Captured, 1) => ObservationKind::Open,
            (SourceKind::Captured, 3) => ObservationKind::Notification,
            (SourceKind::Captured, 4) => ObservationKind::Keepalive,
            (SourceKind::Captured, 5) => ObservationKind::RouteRefresh,
            _ => return Err(bad("bgp_state_message", 0, "source/message type mismatch")),
        };
        for issue in array(member(value, "issues")?)? {
            text(issue)?;
        }
        let import_context = match optional_member(value, "import_context")? {
            None | Some(Json::Null) => None,
            Some(context) => Some(ImportContext::from_json(context, limits)?),
        };
        let import_boundary = match optional_member(value, "import_boundary")? {
            None | Some(Json::Null) => None,
            Some(boundary) => {
                let context = import_context
                    .as_ref()
                    .ok_or_else(|| bad("bgp_import_boundary", 0, "boundary context missing"))?;
                Some(GenerationBoundary::from_json(boundary, context, limits)?)
            }
        };
        let evidence = member(value, "evidence")?;
        let (extent, span_count, locator) = match kind {
            SourceKind::Captured => {
                if imported_scope.is_some() || import_context.is_some() || import_boundary.is_some()
                {
                    return Err(bad(
                        "bgp_state_scope",
                        0,
                        "cannot override captured scope or assert import context",
                    ));
                }
                if source.generation.is_none() {
                    return Err(bad("bgp_state_scope", 0, "captured generation is required"));
                }
                captured_evidence(evidence, limits)?
            }
            SourceKind::Imported => {
                if evidence != &Json::Null {
                    return Err(bad(
                        "bgp_state_import",
                        0,
                        "imported observations cannot assert wire evidence",
                    ));
                }
                if let Some(context) = &import_context {
                    if imported_scope.is_some()
                        || source.source_id != context.source_id
                        || source.session.as_deref() != Some(context.session.as_str())
                        || source.generation != Some(context.generation)
                        || source.direction != context.direction
                        || source.peer != context.peer
                        || source.local != context.local
                    {
                        return Err(bad(
                            "bgp_import_context",
                            0,
                            "envelope and context identities disagree or scope was overridden",
                        ));
                    }
                    if import_boundary.is_some() {
                        observation_kind = ObservationKind::Reset;
                    }
                    // Record identity is immutable inside its batch/checkpoint.
                    // Changing generation/direction on the SAME record is not a
                    // fresh observation; canonical content then exposes conflict.
                    let locator = context
                        .partition()
                        .json()
                        .encode_bounded(limits.input_bytes)?;
                    (0, context.provenance.len(), locator)
                } else {
                    // v1 compatibility: old zero was a placeholder, never evidence.
                    if source.direction.is_some() || !matches!(source.generation, None | Some(0)) {
                        return Err(bad(
                            "bgp_state_import",
                            0,
                            "unscoped legacy import cannot assert generation or direction",
                        ));
                    }
                    source.generation = imported_scope.map(|s| s.generation);
                    source.direction = imported_scope.map(|s| s.direction);
                    if source.direction.is_some_and(|d| d > 1) {
                        return Err(bad(
                            "bgp_state_direction",
                            0,
                            "direction must be zero or one",
                        ));
                    }
                    (0, 0, String::new())
                }
            }
        };
        let raw_routes = array(member(value, "routes")?)?;
        if raw_routes.len() > limits.elements {
            return Err(Error::limit("bgp_state_routes"));
        }
        if observation_kind != ObservationKind::Routes && !raw_routes.is_empty() {
            return Err(bad(
                "bgp_state_message",
                0,
                "control message contains routes",
            ));
        }
        let shared_attrs = if is_v3 {
            Some(array(member(value, "shared_attributes")?)?)
        } else {
            None
        };
        let validated_envelope_inventory = if is_v3 {
            match optional_member(value, "imported_attribute_occurrences")? {
                None | Some(Json::Null) => None,
                Some(inventory) => {
                    if kind != SourceKind::Imported {
                        return Err(identity_attribute_mismatch(
                            "imported inventory on captured route",
                        ));
                    }
                    let context = import_context.as_ref().ok_or_else(|| {
                        identity_attribute_mismatch("imported inventory needs source context")
                    })?;
                    if optional_member(inventory, "message_prefix_hex")?.is_some()
                        && optional_member(inventory, "message_suffix_hex")?.is_some()
                    {
                        let work = imported_message_closure_work(inventory)?;
                        if work > limits.work {
                            return Err(Error::limit("bgp_state_semantic_identity"));
                        }
                    }
                    Some(validate_imported_inventory(inventory, context, limits)?)
                }
            }
        } else {
            None
        };
        if !is_v3 && kind == SourceKind::Imported {
            let mut closure_work = 0usize;
            for route in raw_routes {
                if let Some(inventory) = optional_member(route, "imported_attribute_occurrences")? {
                    if optional_member(inventory, "message_prefix_hex")?.is_some()
                        && optional_member(inventory, "message_suffix_hex")?.is_some()
                    {
                        let work = imported_message_closure_work(inventory)?;
                        closure_work = add(closure_work, work, "bgp_state_semantic_identity")?;
                        if closure_work > limits.work {
                            return Err(Error::limit("bgp_state_semantic_identity"));
                        }
                    }
                }
            }
        }
        if !is_v3 && kind == SourceKind::Captured {
            // Aggregate repeated route inventories before any raw-value allocation.
            let mut bytes = 0usize;
            let mut work = 0usize;
            for route in raw_routes {
                for range in array(member(route, "attribute_ranges")?)? {
                    if let Some(raw) = optional_member(range, "value_hex")? {
                        let length = text(raw)?.len();
                        bytes = add(bytes, length / 2, "bgp_state_raw_extended")?;
                        work = add(
                            work,
                            length
                                .checked_mul(6)
                                .ok_or_else(|| Error::limit("bgp_state_raw_extended"))?,
                            "bgp_state_raw_extended",
                        )?;
                    }
                }
            }
            if bytes > limits.retained_bytes || work > limits.work {
                return Err(Error::limit("bgp_state_raw_extended"));
            }
        }
        let mut routes = Vec::new();
        let mut shared = SharedRouteValues::default();
        for raw in raw_routes {
            routes.push(parse_route(
                raw,
                kind,
                extent,
                import_context.as_ref(),
                shared_attrs,
                validated_envelope_inventory,
                &mut shared,
                limits,
            )?);
        }
        let parts = ObservationParts {
            source,
            kind: observation_kind,
            routes,
            locator,
            nodes: stats.nodes,
            spans: span_count,
        };
        // The retained document is rebuilt from leaves checked against its
        // typed shape, so no value outside the schema reaches an output that
        // renders this observation.
        let document = shape::conform(value)?;
        let mut observation = Self::finish(parts, &document, limits)?;
        observation.import_context = import_context;
        observation.import_boundary = import_boundary;
        Ok(observation)
    }
}

fn validate_imported_inventory<'a>(
    inventory: &'a Json,
    context: &ImportContext,
    limits: &Limits,
) -> Result<(&'a [Json], usize)> {
    let fields = object(inventory)?;
    let names = [
        "schema",
        "coordinate_system",
        "message_length",
        "message_sha256",
        "occurrences",
        "message_prefix_hex",
        "message_suffix_hex",
    ];
    if fields.len() != names.len()
        || fields.iter().any(|(name, _)| !names.contains(name))
        || text(member(inventory, "schema")?)? != IMPORTED_ATTRIBUTE_OCCURRENCES_SCHEMA
        || text(member(inventory, "coordinate_system")?)? != "bgp-message-relative"
    {
        return Err(identity_attribute_mismatch(
            "imported occurrence inventory schema",
        ));
    }
    let length = position(member(inventory, "message_length")?)?;
    let digest = text(member(inventory, "message_sha256")?)?;
    validate_hash(digest)?;
    if length < 19
        || length > limits.input_bytes
        || !context.provenance.iter().any(|range| {
            range.end.checked_sub(range.start) == Some(length as u64)
                && range.sha256.as_deref() == Some(digest)
        })
    {
        return Err(identity_attribute_mismatch(
            "imported message source extent or digest",
        ));
    }
    let occurrences = array(member(inventory, "occurrences")?)?;
    validate_imported_message_closure(inventory, occurrences, length, digest, limits)?;
    validate_imported_occurrence_values(occurrences, length, limits)?;
    Ok((occurrences, length))
}

#[allow(clippy::too_many_arguments)]
fn parse_route(
    raw: &Json,
    kind: SourceKind,
    extent: usize,
    import_context: Option<&ImportContext>,
    shared_attrs: Option<&[Json]>,
    validated_envelope_inventory: Option<(&[Json], usize)>,
    shared: &mut SharedRouteValues,
    limits: &Limits,
) -> Result<RouteObservation> {
    let action = RouteAction::from_name(text(member(raw, "action")?)?)
        .ok_or_else(|| bad("bgp_state_action", 0, "unknown route action"))?;
    let p = member(raw, "prefix")?;
    let path_id = match optional_member(raw, "path_id")? {
        Some(value) => PathId::Present(
            u32::try_from(number(value)?)
                .map_err(|_| bad("bgp_state_path_id", 0, "path identifier out of range"))?,
        ),
        None => PathId::Absent,
    };
    let prefix = Prefix::<String> {
        afi: u16::try_from(number(member(p, "afi")?)?)
            .map_err(|_| bad("bgp_state_prefix", 0, "AFI out of range"))?,
        safi: byte(member(p, "safi")?)?,
        length: byte(member(p, "length")?)?,
        address: text(member(p, "address")?)?.to_owned(),
    };
    let address: Vec<u8> = match prefix.afi {
        1 => prefix
            .address
            .parse::<Ipv4Addr>()
            .map_err(|_| bad("bgp_state_prefix", 0, "invalid IPv4 address"))?
            .octets()
            .to_vec(),
        2 => prefix
            .address
            .parse::<Ipv6Addr>()
            .map_err(|_| bad("bgp_state_prefix", 0, "invalid IPv6 address"))?
            .octets()
            .to_vec(),
        _ => Vec::new(),
    };
    if !address.is_empty()
        && (usize::from(prefix.length) > address.len() * 8
            || (usize::from(prefix.length)..address.len() * 8)
                .any(|bit| address[bit / 8] & (0x80 >> (bit % 8)) != 0))
    {
        return Err(bad(
            "bgp_state_prefix",
            0,
            "noncanonical prefix or excessive prefix length",
        ));
    }
    // Use one spelling for semantically identical IP prefix keys; retain original
    // spelling unchanged in normalized provenance. No host bits are modified.
    let mut prefix = prefix;
    if prefix.afi == 1 {
        prefix.address = Ipv4Addr::new(address[0], address[1], address[2], address[3]).to_string();
    }
    if prefix.afi == 2 {
        let mut a = [0; 16];
        a.copy_from_slice(&address);
        prefix.address = Ipv6Addr::from(a).to_string();
    }
    let route_key = Json::object([(
        "prefix",
        Json::object([
            ("afi", prefix.afi.into()),
            ("safi", prefix.safi.into()),
            ("length", prefix.length.into()),
            ("address", prefix.address.clone().into()),
        ]),
    )]);
    let field_start = position(member(raw, "field_start")?)?;
    let field_end = position(member(raw, "field_end")?)?;
    if (kind == SourceKind::Captured && (field_start >= field_end || field_end > extent))
        || (kind == SourceKind::Imported && (field_start != 0 || field_end != 0))
    {
        return Err(bad(
            "bgp_state_range",
            field_start,
            "route range outside source evidence",
        ));
    }
    let is_v3 = shared_attrs.is_some();
    let (attributes, attributes_ref) = if let Some(table) = shared_attrs {
        let index = usize::try_from(number(member(raw, "attributes_ref")?)?)
            .map_err(|_| bad("bgp_state_schema", 0, "invalid attributes_ref"))?;
        let attributes = table
            .get(index)
            .ok_or_else(|| bad("bgp_state_schema", 0, "attributes_ref out of range"))?;
        (attributes, Some(index))
    } else {
        (member(raw, "attributes")?, None)
    };
    object(attributes)?;
    let (ranges, extent) = if is_v3 {
        if kind == SourceKind::Imported
            && import_context.is_some_and(|context| context.direction.is_some())
            && validated_envelope_inventory.is_none()
            && optional_member(raw, "semantic_identity")?.is_some_and(|identity| {
                matches!(optional_member(identity, "completeness"), Ok(Some(Json::String(value))) if value == "complete")
            })
        {
            return Err(identity_attribute_mismatch(
                "complete imported wire identity needs occurrence inventory",
            ));
        }
        validated_envelope_inventory.unwrap_or((&[], extent))
    } else {
        let ranges = array(member(raw, "attribute_ranges")?)?;
        if kind == SourceKind::Imported && !ranges.is_empty() {
            return Err(bad(
                "bgp_state_import",
                0,
                "imported attributes cannot assert wire ranges",
            ));
        }
        if kind == SourceKind::Captured {
            validate_captured_raw_extended_values(ranges, limits)?;
        }
        let imported_inventory = optional_member(raw, "imported_attribute_occurrences")?;
        if kind == SourceKind::Imported
            && import_context.is_some_and(|context| context.direction.is_some())
            && imported_inventory.is_none()
            && optional_member(raw, "semantic_identity")?.is_some_and(|identity| {
                matches!(optional_member(identity, "completeness"), Ok(Some(Json::String(value))) if value == "complete")
            })
        {
            return Err(identity_attribute_mismatch(
                "complete imported wire identity needs occurrence inventory",
            ));
        }
        if let Some(inventory) = imported_inventory {
            if kind != SourceKind::Imported {
                return Err(identity_attribute_mismatch(
                    "imported inventory on captured route",
                ));
            }
            let context = import_context.ok_or_else(|| {
                identity_attribute_mismatch("imported inventory needs source context")
            })?;
            validate_imported_inventory(inventory, context, limits)?
        } else {
            (ranges, extent)
        }
    };
    let semantic_identity = match optional_member(raw, "semantic_identity")? {
        None => Json::Null,
        Some(identity) => validate_semantic_identity(
            identity, &route_key, attributes, ranges, kind, is_v3, limits,
        )?,
    };
    let identity_incomplete = match &semantic_identity {
        // Older v1 route envelopes do not carry the additive identity sidecar.
        // Their historical replay/cursor commitments and candidate semantics
        // remain valid; only a supplied incomplete identity blocks trust.
        Json::Null => false,
        identity => match optional_member(identity, "completeness")? {
            None => false,
            Some(Json::String(state)) => state != "complete",
            Some(_) => true,
        },
    };
    let mut ambiguous_attributes = action == RouteAction::Announce && identity_incomplete;
    // A v3 observation's routes share one occurrence inventory and refer to
    // shared attribute values: check and canonicalize each once, and let the
    // routes share the results, so retained memory and work do not grow with
    // the route count times the attribute size.
    let cached = if is_v3 {
        shared.occurrences.clone()
    } else {
        None
    };
    let (attribute_identity, ranges_ambiguous) = match cached {
        Some(cached) => cached,
        None => {
            let computed = occurrence_identity(ranges, extent)?;
            if is_v3 {
                shared.occurrences = Some(computed.clone());
            }
            computed
        }
    };
    ambiguous_attributes |= ranges_ambiguous;
    let attributes = match attributes_ref {
        Some(index) => Arc::clone(
            shared
                .attributes
                .entry(index)
                .or_insert_with(|| Arc::new(canonical(attributes))),
        ),
        None => Arc::new(canonical(attributes)),
    };
    Ok(RouteObservation {
        prefix,
        path_id,
        action,
        attributes,
        attribute_identity,
        semantic_identity,
        field_start,
        field_end,
        ambiguous_attributes,
    })
}

/// Shared values of one v3 observation's routes: its checked occurrence
/// identity and each canonical shared attribute value, by `attributes_ref`.
#[derive(Default)]
pub(super) struct SharedRouteValues {
    occurrences: Option<(Arc<Json>, bool)>,
    attributes: std::collections::BTreeMap<usize, Arc<Json>>,
}

/// The canonical identity of every attribute occurrence, after checking each
/// range against the evidence extent, and whether any occurrence leaves the
/// attributes ambiguous.
fn occurrence_identity(ranges: &[Json], extent: usize) -> Result<(Arc<Json>, bool)> {
    let mut types = BTreeSet::new();
    let mut ambiguous_attributes = false;
    let mut identities = Vec::new();
    for range in ranges {
        let code = byte(member(range, "type")?)?;
        byte(member(range, "flags")?)?;
        let start = position(member(range, "start")?)?;
        let end = position(member(range, "end")?)?;
        if start >= end || end > extent {
            return Err(bad(
                "bgp_state_range",
                start,
                "attribute range outside evidence",
            ));
        }
        text(member(range, "sha256")?)?;
        let value_start = optional_member(range, "value_start")?;
        let value_end = optional_member(range, "value_end")?;
        if let (Some(a), Some(b)) = (value_start, value_end) {
            let expected = add(
                start,
                if number(member(range, "flags")?)? & 0x10 != 0 {
                    4
                } else {
                    3
                },
                "bgp_state_range",
            )?;
            if position(a)? != expected || position(b)? != end || expected > end {
                return Err(bad(
                    "bgp_state_range",
                    start,
                    "attribute value range disagrees with envelope",
                ));
            }
        } else if value_start.is_some() || value_end.is_some() {
            return Err(bad(
                "bgp_state_range",
                start,
                "partial attribute value range",
            ));
        }
        let duplicate = !types.insert(code);
        let duplicate_discarded = duplicate
            && text(member(range, "disposition")?)? == "discard_later_occurrence"
            && !matches!(code, 14 | 15);
        ambiguous_attributes |= duplicate && !duplicate_discarded;
        ambiguous_attributes |= object(range)?.iter().any(|(key, value)|
            *key == "interpretation" && matches!(value, Json::String(s) if matches!(s.as_str(), "unresolved_asn_width" | "unresolved_next_hop_context" | "unresolved_capability_context")));
        identities.push(canonical(&Json::Object(
            object(range)?
                .iter()
                .filter(|(key, _)| {
                    !matches!(
                        *key,
                        "start" | "end" | "value_start" | "value_end" | "value_hex"
                    )
                })
                .cloned()
                .collect(),
        )));
    }
    Ok((Arc::new(Json::Array(identities)), ambiguous_attributes))
}

fn validate_semantic_identity(
    identity: &Json,
    route_key: &Json,
    route_attributes: &Json,
    ranges: &[Json],
    source_kind: SourceKind,
    is_v3: bool,
    limits: &Limits,
) -> Result<Json> {
    let completeness = text(member(identity, "completeness")?)?;
    let schema = text(member(identity, "schema")?)?;
    if schema != crate::wire::SEMANTIC_IDENTITY_SCHEMA {
        return Err(bad(
            "bgp_state_semantic_identity",
            0,
            "unsupported semantic identity schema",
        ));
    }
    let names = [
        "schema",
        "completeness",
        "fingerprint_sha256",
        "canonical_payload",
        "opaque_occurrence_fingerprints",
        "incompleteness_reasons",
    ];
    let fields = object(identity)?;
    if fields.len() != names.len() || fields.iter().any(|(name, _)| !names.contains(name)) {
        return Err(identity_attribute_mismatch("semantic identity field shape"));
    }
    let fingerprint = member(identity, "fingerprint_sha256")?;
    let payload = member(identity, "canonical_payload")?;
    let reasons = array(member(identity, "incompleteness_reasons")?)?;
    let opaque = array(member(identity, "opaque_occurrence_fingerprints")?)?;
    for reason in reasons {
        text(reason)?;
    }
    for occurrence in opaque {
        let _ = byte(member(occurrence, "type")?)?;
        byte(member(occurrence, "flags")?)?;
        validate_hash(text(member(occurrence, "value_sha256")?)?)?;
    }

    match completeness {
        "complete" => {
            if !reasons.is_empty() || !opaque.is_empty() || object(payload).is_err() {
                return Err(bad(
                    "bgp_state_semantic_identity",
                    0,
                    "complete identity requires a payload and no unresolved or opaque evidence",
                ));
            }
            if canonical(member(payload, "route_key")?) != canonical(route_key) {
                return Err(bad(
                    "bgp_state_semantic_identity",
                    0,
                    "identity payload disagrees with route envelope",
                ));
            }
            validate_complete_occurrences(ranges)?;
            validate_identity_attributes(
                member(payload, "attributes")?,
                route_attributes,
                ranges,
                source_kind,
                is_v3,
                limits,
            )?;
            let fields = object(payload)?;
            if fields.len() != 2
                || fields
                    .iter()
                    .any(|(name, _)| !["route_key", "attributes"].contains(name))
            {
                return Err(identity_attribute_mismatch("semantic payload field shape"));
            }
            let encoded = payload.encode_bounded(limits.input_bytes)?;
            if encoded != canonical(payload).encode_bounded(limits.input_bytes)? {
                return Err(identity_attribute_mismatch(
                    "semantic payload canonical field order",
                ));
            }
            let payload_len = u64::try_from(encoded.len())
                .map_err(|_| Error::limit("bgp_state_semantic_identity"))?;
            let mut domain = schema.as_bytes().to_vec();
            domain.push(0);
            let total = domain
                .len()
                .checked_add(8)
                .and_then(|size| size.checked_add(encoded.len()))
                .ok_or_else(|| Error::limit("bgp_state_semantic_identity"))?;
            let mut preimage = Vec::new();
            preimage
                .try_reserve_exact(total)
                .map_err(|_| Error::limit("bgp_state_semantic_identity"))?;
            preimage.extend_from_slice(&domain);
            preimage.extend_from_slice(&payload_len.to_be_bytes());
            preimage.extend_from_slice(encoded.as_bytes());
            let actual = sha256::hex(&sha256::digest(&preimage));
            if text(fingerprint)? != actual {
                return Err(bad(
                    "bgp_state_semantic_identity",
                    0,
                    "fingerprint does not match canonical payload",
                ));
            }
        }
        "incomplete" | "unresolved" => {
            if !matches!(fingerprint, Json::Null)
                || !matches!(payload, Json::Null)
                || reasons.is_empty()
            {
                return Err(bad(
                    "bgp_state_semantic_identity",
                    0,
                    "incomplete identity must omit its fingerprint and payload",
                ));
            }
        }
        _ => {
            return Err(bad(
                "bgp_state_semantic_identity",
                0,
                "unknown completeness state",
            ));
        }
    }
    Ok(canonical(identity))
}

fn validate_identity_attributes(
    identity_attributes: &Json,
    route_attributes: &Json,
    ranges: &[Json],
    source_kind: SourceKind,
    is_v3: bool,
    limits: &Limits,
) -> Result<()> {
    const IDENTITY_FIELDS: [&str; 10] = [
        "origin",
        "as_path",
        "next_hop",
        "med",
        "local_preference",
        "aggregator",
        "communities",
        "large_communities",
        "originator_id",
        "cluster_list",
    ];
    let identity_fields = object(identity_attributes)?;
    if identity_fields.len() != IDENTITY_FIELDS.len() + 1
        || identity_fields
            .iter()
            .any(|(name, _)| !IDENTITY_FIELDS.contains(name) && *name != "atomic_aggregate")
    {
        return Err(identity_attribute_mismatch("identity attribute shape"));
    }
    let expected = if !ranges.is_empty() || source_kind == SourceKind::Captured {
        first_effective_attribute(ranges, 6)?.is_some()
    } else {
        boolean(member(route_attributes, "atomic_aggregate")?)?
    };
    if boolean(member(identity_attributes, "atomic_aggregate")?)? != expected {
        return Err(identity_attribute_mismatch(
            "ATOMIC_AGGREGATE source projection",
        ));
    }
    for name in [
        "origin",
        "next_hop",
        "med",
        "local_preference",
        "aggregator",
        "originator_id",
        "cluster_list",
    ] {
        if canonical(member(identity_attributes, name)?)
            != canonical(member(route_attributes, name)?)
        {
            return Err(identity_attribute_mismatch("normalized route attributes"));
        }
    }

    if canonical_as_path(member(identity_attributes, "as_path")?, limits)?
        != canonical_as_path(member(route_attributes, "as_path")?, limits)?
        || canonical_communities(member(identity_attributes, "communities")?, limits)?
            != canonical_communities(member(route_attributes, "communities")?, limits)?
    {
        return Err(identity_attribute_mismatch("AS_PATH or Communities"));
    }

    // Captured and BGP4MP envelopes retain the first effective occurrence;
    // directionless TABLE_DUMP envelopes carry a separate validated projection.
    let identity_large_communities =
        canonical_large_communities(member(identity_attributes, "large_communities")?, limits)?;
    if source_kind == SourceKind::Captured || !ranges.is_empty() {
        validate_captured_attribute_projection(route_attributes, ranges, is_v3, limits)?;
        let empty = Json::Array(Vec::new());
        let source_value = first_effective_attribute(ranges, 32)?.unwrap_or(&empty);
        if identity_large_communities != canonical_large_communities(source_value, limits)? {
            return Err(identity_attribute_mismatch("Large Communities"));
        }
    } else if identity_large_communities
        != canonical_large_communities(member(route_attributes, "large_communities")?, limits)?
    {
        return Err(identity_attribute_mismatch(
            "imported Large Communities projection",
        ));
    }
    Ok(())
}

fn first_effective_attribute(ranges: &[Json], code: u8) -> Result<Option<&Json>> {
    first_effective_occurrence(ranges, code)?
        .map(|range| member(range, "decoded"))
        .transpose()
}

fn boolean(value: &Json) -> Result<bool> {
    match value {
        Json::Bool(value) => Ok(*value),
        _ => Err(identity_attribute_mismatch("boolean semantic field")),
    }
}

fn raw_occurrence_value(range: &Json, limits: &Limits) -> Result<Vec<u8>> {
    raw_hex_value(text(member(range, "value_hex")?)?, limits)
}

/// Optional captured raw type-16 values bind literally to their existing value
/// digest and source ranges. Older hash-only observations remain representable.
fn validate_captured_raw_extended_values(ranges: &[Json], limits: &Limits) -> Result<()> {
    let mut raw_bytes = 0usize;
    let mut work = 0usize;
    for range in ranges {
        let Some(hex) = optional_member(range, "value_hex")? else {
            continue;
        };
        if byte(member(range, "type")?)? != 16 {
            return Err(identity_attribute_mismatch(
                "captured raw value is restricted to type 16",
            ));
        }
        let hex = text(hex)?;
        raw_bytes = add(raw_bytes, hex.len() / 2, "bgp_state_raw_extended")?;
        work = add(
            work,
            hex.len()
                .checked_mul(6)
                .ok_or_else(|| Error::limit("bgp_state_raw_extended"))?,
            "bgp_state_raw_extended",
        )?;
    }
    if raw_bytes > limits.retained_bytes || work > limits.work {
        return Err(Error::limit("bgp_state_raw_extended"));
    }
    for range in ranges {
        if optional_member(range, "value_hex")?.is_none() {
            continue;
        }
        let value = raw_occurrence_value(range, limits)?;
        let start = position(member(range, "value_start")?)?;
        let end = position(member(range, "value_end")?)?;
        let digest = text(member(range, "sha256")?)?;
        validate_hash(digest)?;
        if start.checked_add(value.len()) != Some(end)
            || sha256::hex(&sha256::digest(&value)) != digest
        {
            return Err(identity_attribute_mismatch(
                "captured raw extended-community value binding",
            ));
        }
    }
    Ok(())
}

fn raw_hex_value(hex: &str, limits: &Limits) -> Result<Vec<u8>> {
    if hex.len() % 2 != 0 {
        return Err(identity_attribute_mismatch("imported raw value length"));
    }
    if hex.len() / 2 > limits.input_bytes.min(limits.retained_bytes) || hex.len() > limits.work {
        return Err(Error::limit("bgp_state_semantic_identity"));
    }
    let nibble = |byte| match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(identity_attribute_mismatch(
            "canonical raw value hexadecimal",
        )),
    };
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(hex.len() / 2)
        .map_err(|_| Error::limit("bgp_state_semantic_identity"))?;
    for pair in hex.as_bytes().chunks_exact(2) {
        bytes.push(nibble(pair[0])? * 16 + nibble(pair[1])?);
    }
    Ok(bytes)
}

fn validate_imported_message_closure(
    inventory: &Json,
    ranges: &[Json],
    length: usize,
    digest: &str,
    limits: &Limits,
) -> Result<()> {
    if ranges.len() > limits.elements {
        return Err(Error::limit("bgp_state_semantic_identity"));
    }
    let prefix_hex = text(member(inventory, "message_prefix_hex")?)?;
    let suffix_hex = text(member(inventory, "message_suffix_hex")?)?;
    let mut hex_bytes = add(
        prefix_hex.len(),
        suffix_hex.len(),
        "bgp_state_semantic_identity",
    )?;
    let mut wire_bytes = hex_bytes / 2;
    if prefix_hex.len() % 2 != 0 || suffix_hex.len() % 2 != 0 {
        return Err(identity_attribute_mismatch(
            "imported message closure hexadecimal",
        ));
    }
    for range in ranges {
        let value_hex = text(member(range, "value_hex")?)?;
        if value_hex.len() % 2 != 0 {
            return Err(identity_attribute_mismatch(
                "imported message closure hexadecimal",
            ));
        }
        hex_bytes = add(hex_bytes, value_hex.len(), "bgp_state_semantic_identity")?;
        wire_bytes = add(
            wire_bytes,
            value_hex.len() / 2,
            "bgp_state_semantic_identity",
        )?;
        wire_bytes = add(
            wire_bytes,
            if byte(member(range, "flags")?)? & 0x10 == 0 {
                3
            } else {
                4
            },
            "bgp_state_semantic_identity",
        )?;
    }
    // Charge carrier scanning, two value decodes, reconstruction and hashing
    // before any raw allocation. Envelope tree/input budgets run before this.
    let work = imported_message_closure_work(inventory)?;
    if work > limits.work
        || length
            .checked_mul(2)
            .is_none_or(|bytes| bytes > limits.retained_bytes)
        || wire_bytes != length
    {
        return if wire_bytes != length {
            Err(identity_attribute_mismatch(
                "imported message closure inventory length",
            ))
        } else {
            Err(Error::limit("bgp_state_semantic_identity"))
        };
    }
    let prefix = raw_hex_value(prefix_hex, limits)?;
    let suffix = raw_hex_value(suffix_hex, limits)?;
    if prefix.len() < 23
        || prefix[..16] != [255; 16]
        || usize::from(u16::from_be_bytes([prefix[16], prefix[17]])) != length
        || prefix[18] != 2
    {
        return Err(identity_attribute_mismatch(
            "imported message closure UPDATE header",
        ));
    }
    let withdrawn = usize::from(u16::from_be_bytes([prefix[19], prefix[20]]));
    let attribute_start = add(23, withdrawn, "bgp_state_semantic_identity")?;
    if prefix.len() != attribute_start {
        return Err(identity_attribute_mismatch(
            "imported message closure prefix extent",
        ));
    }
    let attribute_length = usize::from(u16::from_be_bytes([
        prefix[attribute_start - 2],
        prefix[attribute_start - 1],
    ]));
    let attribute_end = add(
        attribute_start,
        attribute_length,
        "bgp_state_semantic_identity",
    )?;
    if attribute_end > length || attribute_end.checked_add(suffix.len()) != Some(length) {
        return Err(identity_attribute_mismatch(
            "imported message closure declared attribute extent",
        ));
    }
    let mut message = Vec::new();
    message
        .try_reserve_exact(length)
        .map_err(|_| Error::limit("bgp_state_semantic_identity"))?;
    message.extend_from_slice(&prefix);
    for range in ranges {
        if position(member(range, "start")?)? != message.len() {
            return Err(identity_attribute_mismatch(
                "imported message closure occurrence start",
            ));
        }
        let flags = byte(member(range, "flags")?)?;
        let value = raw_occurrence_value(range, limits)?;
        message.extend([flags, byte(member(range, "type")?)?]);
        if flags & 0x10 == 0 {
            message.push(u8::try_from(value.len()).map_err(|_| {
                identity_attribute_mismatch("imported message closure short length")
            })?);
        } else {
            message.extend(
                u16::try_from(value.len())
                    .map_err(|_| {
                        identity_attribute_mismatch("imported message closure extended length")
                    })?
                    .to_be_bytes(),
            );
        }
        if position(member(range, "value_start")?)? != message.len() {
            return Err(identity_attribute_mismatch(
                "imported message closure value start",
            ));
        }
        message.extend_from_slice(&value);
        if position(member(range, "end")?)? != message.len()
            || position(member(range, "value_end")?)? != message.len()
        {
            return Err(identity_attribute_mismatch(
                "imported message closure occurrence end",
            ));
        }
    }
    if message.len() != attribute_end {
        return Err(identity_attribute_mismatch(
            "imported message closure attribute inventory",
        ));
    }
    message.extend_from_slice(&suffix);
    if message.len() != length || sha256::hex(&sha256::digest(&message)) != digest {
        return Err(identity_attribute_mismatch(
            "imported message closure digest",
        ));
    }
    Ok(())
}

fn imported_message_closure_work(inventory: &Json) -> Result<usize> {
    let mut bytes = add(
        text(member(inventory, "message_prefix_hex")?)?.len(),
        text(member(inventory, "message_suffix_hex")?)?.len(),
        "bgp_state_semantic_identity",
    )?;
    for range in array(member(inventory, "occurrences")?)? {
        bytes = add(
            bytes,
            text(member(range, "value_hex")?)?.len(),
            "bgp_state_semantic_identity",
        )?;
    }
    add(
        bytes,
        position(member(inventory, "message_length")?)?
            .checked_mul(4)
            .ok_or_else(|| Error::limit("bgp_state_semantic_identity"))?,
        "bgp_state_semantic_identity",
    )
}

fn validate_imported_occurrence_values(
    ranges: &[Json],
    extent: usize,
    limits: &Limits,
) -> Result<()> {
    if ranges.len() > limits.elements {
        return Err(Error::limit("bgp_state_semantic_identity"));
    }
    let mut previous_end = None;
    for range in ranges {
        let start = position(member(range, "start")?)?;
        let end = position(member(range, "end")?)?;
        let value_start = position(member(range, "value_start")?)?;
        let header = if byte(member(range, "flags")?)? & 0x10 != 0 {
            4
        } else {
            3
        };
        let value = raw_occurrence_value(range, limits)?;
        if start < 23
            || previous_end.is_some_and(|previous| previous != start)
            || start.checked_add(header) != Some(value_start)
            || value_start.checked_add(value.len()) != Some(end)
            || end > extent
            || position(member(range, "value_end")?)? != end
            || text(member(range, "sha256")?)? != sha256::hex(&sha256::digest(&value))
        {
            return Err(identity_attribute_mismatch(
                "imported raw occurrence extent, order or digest",
            ));
        }
        previous_end = Some(end);
        // Invalid source occurrences remain evidence. Complete-identity admission
        // separately rejects them, so no failed decode acquires semantics here.
        if !boolean(member(member(range, "validation")?, "length_valid")?)? {
            continue;
        }
        let code = byte(member(range, "type")?)?;
        let decoded = member(range, "decoded")?;
        let scalar = |width: usize| -> Result<u64> {
            if value.len() != width {
                return Err(identity_attribute_mismatch("imported scalar width"));
            }
            Ok(value
                .iter()
                .fold(0u64, |number, byte| (number << 8) | u64::from(*byte)))
        };
        let expected = match code {
            1 => {
                let origin = scalar(1)?;
                if origin > 2 {
                    return Err(identity_attribute_mismatch("ORIGIN raw value domain"));
                }
                Some(Json::from(origin as u8))
            }
            4 | 5 | 35 => Some(Json::from(scalar(4)? as u32)),
            6 => {
                if !value.is_empty() {
                    return Err(identity_attribute_mismatch("ATOMIC_AGGREGATE raw value"));
                }
                Some(Json::Bool(true))
            }
            3 | 9 => {
                scalar(4)?;
                Some(Json::from(
                    Ipv4Addr::new(value[0], value[1], value[2], value[3]).to_string(),
                ))
            }
            7 | 18 => {
                let width = if code == 18 || value.len() == 8 { 4 } else { 2 };
                if value.len() != width + 4 {
                    return Err(identity_attribute_mismatch("AGGREGATOR raw width"));
                }
                let asn = value[..width]
                    .iter()
                    .fold(0u32, |number, byte| (number << 8) | u32::from(*byte));
                if asn == 0 {
                    return Err(identity_attribute_mismatch("AGGREGATOR raw AS zero"));
                }
                Some(Json::from(format!(
                    "{}:{}",
                    asn,
                    Ipv4Addr::new(
                        value[width],
                        value[width + 1],
                        value[width + 2],
                        value[width + 3]
                    )
                )))
            }
            8 => {
                if value.is_empty() || value.len() % 4 != 0 {
                    return Err(identity_attribute_mismatch("Communities raw width"));
                }
                Some(Json::array(value.chunks_exact(4).map(|chunk| {
                    Json::from(u32::from_be_bytes(chunk.try_into().unwrap()))
                })))
            }
            10 => {
                if value.len() % 4 != 0 {
                    return Err(identity_attribute_mismatch("CLUSTER_LIST raw width"));
                }
                Some(Json::array(value.chunks_exact(4).map(|chunk| {
                    Json::from(Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]).to_string())
                })))
            }
            32 => {
                if value.is_empty() || value.len() % 12 != 0 {
                    return Err(identity_attribute_mismatch("Large Communities raw width"));
                }
                Some(Json::array(value.chunks_exact(12).map(|chunk| {
                    Json::array(
                        chunk
                            .chunks_exact(4)
                            .map(|part| Json::from(u32::from_be_bytes(part.try_into().unwrap()))),
                    )
                })))
            }
            2 | 17 => {
                let raw_path = if code == 17 {
                    member(decoded, "raw_segments")?
                } else {
                    decoded
                };
                if matches!(raw_path, Json::Array(_)) {
                    let path = decoded_source_path(raw_path, limits)?;
                    let count: usize = path.iter().map(|segment| segment.values.len()).sum();
                    let headers = path.len() * 2;
                    let width = if code == 17 {
                        4
                    } else if value.len() == headers + count * 2 {
                        2
                    } else {
                        4
                    };
                    let actual = crate::wire::parse_as_path(&value, width, limits)?;
                    if (code == 17 && value.len() < 6)
                        || actual.iter().any(|segment| segment.values.contains(&0))
                    {
                        return Err(identity_attribute_mismatch("AS_PATH raw value domain"));
                    }
                    if canonical_as_path(
                        &crate::render::route_evidence_v2::as_path(&actual),
                        limits,
                    )? != canonical_as_path(raw_path, limits)?
                    {
                        return Err(identity_attribute_mismatch("AS_PATH raw value projection"));
                    }
                    if code == 17 {
                        let usable: Vec<_> = actual
                            .into_iter()
                            .filter(|segment| !matches!(segment.kind, 3 | 4))
                            .collect();
                        if canonical_as_path(
                            &crate::render::route_evidence_v2::as_path(&usable),
                            limits,
                        )? != canonical_as_path(member(decoded, "usable_segments")?, limits)?
                        {
                            return Err(identity_attribute_mismatch("AS4_PATH usable projection"));
                        }
                    }
                }
                None
            }
            14 | 15
                if text(member(range, "interpretation")?)?
                    == "opaque_family_capability_or_add_path_layout" =>
            {
                // A value the producer could not read under its family,
                // capability or ADD-PATH context is recorded as its family
                // and digest.
                if value.len() < 3 {
                    return Err(identity_attribute_mismatch("multiprotocol raw family"));
                }
                Some(Json::object([
                    ("afi", u16::from_be_bytes([value[0], value[1]]).into()),
                    ("safi", value[2].into()),
                    ("sha256", text(member(range, "sha256")?)?.into()),
                ]))
            }
            14 | 15 => {
                // A decoded value records every prefix (route-evidence.v2) or
                // the next hop and prefix count (v3, `compact_mp_decoded`).
                // Either must be the raw value read with or without ADD-PATH;
                // a limit reached by one reading does not refuse the other.
                let mut matched = false;
                let mut limited = None;
                for add_path in [false, true] {
                    match crate::wire::source_mp_value(&value, code, add_path, limits) {
                        Ok(source) => {
                            matched |= canonical(&source) == canonical(decoded)
                                || canonical(
                                    &crate::render::route_evidence_v2::compact_mp_decoded(
                                        code, &source,
                                    ),
                                ) == canonical(decoded);
                        }
                        Err(error)
                            if error.code == pcap_evidence_core::ErrorCode::LimitExceeded =>
                        {
                            limited = Some(error);
                        }
                        Err(_) => {}
                    }
                }
                if !matched {
                    return Err(limited.unwrap_or_else(|| {
                        identity_attribute_mismatch("multiprotocol raw value projection")
                    }));
                }
                None
            }
            _ => None,
        };
        if expected.is_some_and(|expected| canonical(&expected) != canonical(decoded)) {
            return Err(identity_attribute_mismatch(
                "imported raw scalar or collection projection",
            ));
        }
    }
    Ok(())
}

fn validate_complete_occurrences(ranges: &[Json]) -> Result<()> {
    let supported = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 14, 15, 17, 18, 32];
    let mut seen = BTreeSet::new();
    for range in ranges {
        let code = byte(member(range, "type")?)?;
        let disposition = text(member(range, "disposition")?)?;
        if !seen.insert(code)
            && disposition == "discard_later_occurrence"
            && !matches!(code, 14 | 15)
        {
            continue;
        }
        let interpretation = text(member(range, "interpretation")?)?;
        let validation = member(range, "validation")?;
        let flags = byte(member(range, "flags")?)?;
        let known_discard = disposition == "attribute_discard"
            && (matches!(code, 17 | 18)
                || (matches!(code, 5 | 9 | 10)
                    && interpretation == "decoded_but_discarded_for_external_peer"));
        if !supported.contains(&code)
            || (disposition != "accept_evidence_only" && !known_discard)
            || crate::wire::attribute_flags(code).is_some_and(|expected| flags & 0xc0 != expected)
            || flags & 0x20 != 0
            || !boolean(member(validation, "flags_valid")?)?
            || !boolean(member(validation, "length_valid")?)?
            || !boolean(member(validation, "multiplicity_valid")?)?
            || boolean(member(validation, "partial_bit_unexpected")?)?
            || matches!(
                interpretation,
                "wire_shape_only_not_negotiated"
                    | "unresolved_asn_width"
                    | "unresolved_capability_context"
                    | "unresolved_next_hop_context"
                    | "opaque_family_capability_or_add_path_layout"
            )
        {
            return Err(identity_attribute_mismatch(
                "incomplete occurrence in complete identity",
            ));
        }
    }
    Ok(())
}

fn decoded_source_path(value: &Json, limits: &Limits) -> Result<Vec<crate::wire::AsPathSegment>> {
    let value = canonical_as_path(value, limits)?;
    array(&value)?
        .iter()
        .map(|segment| {
            Ok(crate::wire::AsPathSegment {
                kind: byte(member(segment, "kind")?)?,
                values: array(member(segment, "values")?)?
                    .iter()
                    .map(|value| {
                        u32::try_from(number(value)?)
                            .map_err(|_| identity_attribute_mismatch("ASN out of range"))
                    })
                    .collect::<Result<Vec<_>>>()?,
            })
        })
        .collect()
}

/// Recompute the effective RFC 6793 values from the retained first source
/// occurrences. Neither a supplied fingerprint nor its effective summary is
/// used as the expected value.
fn effective_source_as4(ranges: &[Json], limits: &Limits) -> Result<(Json, Json)> {
    let base = canonical_source_as_path_from_ranges(ranges, limits)?;
    let mut aggregator = first_effective_attribute(ranges, 7)?
        .cloned()
        .unwrap_or(Json::Null);
    let first = |code: u8| -> Result<Option<&Json>> {
        for range in ranges {
            if byte(member(range, "type")?)? == code {
                return Ok(Some(range));
            }
        }
        Ok(None)
    };
    let as4_path = first(17)?;
    let as4_aggregator = first(18)?;
    if as4_path.is_none() && as4_aggregator.is_none() {
        return Ok((base, aggregator));
    }
    let Some(base_range) = first_effective_occurrence(ranges, 2)? else {
        return Ok((base, aggregator));
    };
    let base_path = decoded_source_path(&base, limits)?;
    let value_bytes = wide(member(base_range, "value_end")?)?
        .checked_sub(wide(member(base_range, "value_start")?)?)
        .ok_or_else(|| identity_attribute_mismatch("AS_PATH source extent"))?;
    let count: u64 = base_path
        .iter()
        .map(|segment| segment.values.len() as u64)
        .sum();
    let headers = base_path.len() as u64 * 2;
    let width = if count == 0 {
        match first_effective_occurrence(ranges, 7)? {
            Some(range) => match wide(member(range, "value_end")?)?
                .checked_sub(wide(member(range, "value_start")?)?)
            {
                Some(6) => 2,
                Some(8) => 4,
                _ => return Err(identity_attribute_mismatch("AGGREGATOR source width")),
            },
            None => 0,
        }
    } else {
        let body = value_bytes
            .checked_sub(headers)
            .ok_or_else(|| identity_attribute_mismatch("AS_PATH source length"))?;
        if body == count * 2 {
            2
        } else if body == count * 4 {
            4
        } else {
            return Err(identity_attribute_mismatch("AS_PATH source width"));
        }
    };
    let base_asn = match &aggregator {
        Json::String(value) => value
            .split(':')
            .next()
            .and_then(|value| value.parse::<u32>().ok()),
        _ => None,
    };
    let non_as_trans_pair = base_asn.is_some_and(|asn| asn != 23456) && as4_aggregator.is_some();
    let path_reconstruction = as4_path
        .map(|range| -> Result<_> {
            let path =
                decoded_source_path(member(member(range, "decoded")?, "raw_segments")?, limits)?;
            Ok(crate::wire::reconstruct_as4_suffix(&base_path, &path))
        })
        .transpose()?;
    for (code, range) in [(17, as4_path), (18, as4_aggregator)] {
        if let Some(range) = range {
            let discard = width == 4
                || non_as_trans_pair
                || (code == 17
                    && path_reconstruction.as_ref().is_some_and(|(_, status)| {
                        *status == crate::wire::As4Status::LongerAs4PathIgnored
                    }));
            let supplied_discard = text(member(range, "disposition")?)? == "attribute_discard";
            // Empty base paths with no AGGREGATOR do not expose an ASN width
            // in their value bytes. Preserve the existing fail-closed context
            // gate, while deriving every distinguishable discard category here.
            if width != 0 && supplied_discard != discard {
                return Err(identity_attribute_mismatch(
                    "AS4 discard category source projection",
                ));
            }
        }
    }
    // NEW/NEW discards transition attributes, including when AS_PATH is empty.
    if width == 4 || (width == 0 && as4_path.into_iter().chain(as4_aggregator).all(|range|
        matches!(optional_member(range, "disposition"), Ok(Some(Json::String(value))) if value == "attribute_discard"))) {
        return Ok((base, aggregator));
    }
    if let (Some(base_asn), Some(as4_aggregator)) = (base_asn, as4_aggregator) {
        if base_asn != 23456 {
            return Ok((base, aggregator));
        }
        aggregator = member(as4_aggregator, "decoded")?.clone();
    }
    let mut effective = base_path;
    if let Some((reconstructed, _)) = path_reconstruction {
        effective = reconstructed;
    }
    Ok((
        canonical_as_path(
            &crate::render::route_evidence_v2::as_path(&effective),
            limits,
        )?,
        aggregator,
    ))
}

fn first_effective_occurrence(ranges: &[Json], code: u8) -> Result<Option<&Json>> {
    for range in ranges {
        if byte(member(range, "type")?)? == code {
            return if text(member(range, "disposition")?)? == "accept_evidence_only" {
                Ok(Some(range))
            } else {
                Ok(None)
            };
        }
    }
    Ok(None)
}

fn validate_captured_attribute_projection(
    route_attributes: &Json,
    ranges: &[Json],
    is_v3: bool,
    limits: &Limits,
) -> Result<()> {
    let empty = Json::Array(Vec::new());
    let null = Json::Null;
    let (source_path, source_aggregator) = effective_source_as4(ranges, limits)?;
    if source_path != canonical_as_path(member(route_attributes, "as_path")?, limits)? {
        return Err(identity_attribute_mismatch("source AS_PATH projection"));
    }

    for (field, code) in [
        ("origin", 1),
        ("med", 4),
        ("local_preference", 5),
        ("originator_id", 9),
    ] {
        let expected = first_effective_attribute(ranges, code)?.unwrap_or(&null);
        if canonical(expected) != canonical(member(route_attributes, field)?) {
            return Err(identity_attribute_mismatch(
                "first-effective scalar attribute",
            ));
        }
    }

    if canonical(&source_aggregator) != canonical(member(route_attributes, "aggregator")?) {
        return Err(identity_attribute_mismatch("AGGREGATOR source projection"));
    }

    let communities = first_effective_attribute(ranges, 8)?.unwrap_or(&empty);
    if canonical_communities(communities, limits)?
        != canonical_communities(member(route_attributes, "communities")?, limits)?
    {
        return Err(identity_attribute_mismatch("Communities source projection"));
    }
    let clusters = first_effective_attribute(ranges, 10)?.unwrap_or(&empty);
    if canonical(clusters) != canonical(member(route_attributes, "cluster_list")?) {
        return Err(identity_attribute_mismatch(
            "Cluster List source projection",
        ));
    }

    let mut has_ipv4_next_hop = false;
    let mut has_mp_reach = false;
    for range in ranges {
        match byte(member(range, "type")?)? {
            3 => has_ipv4_next_hop = true,
            14 => has_mp_reach = true,
            _ => {}
        }
    }
    let expected_next_hop = if has_ipv4_next_hop && has_mp_reach {
        &null
    } else if let Some(decoded) =
        first_effective_attribute(ranges, if has_mp_reach { 14 } else { 3 })?
    {
        if has_mp_reach {
            member(decoded, "next_hop")?
        } else {
            decoded
        }
    } else {
        &null
    };
    if canonical(expected_next_hop) != canonical(member(route_attributes, "next_hop")?) {
        return Err(identity_attribute_mismatch("NEXT_HOP source projection"));
    }

    if !is_v3 {
        let mp_reach = first_effective_attribute(ranges, 14)?
            .map(|decoded| member(decoded, "prefixes"))
            .transpose()?
            .unwrap_or(&empty);
        let mp_unreach = first_effective_attribute(ranges, 15)?.unwrap_or(&empty);
        if canonical(mp_reach) != canonical(member(route_attributes, "mp_reach")?)
            || canonical(mp_unreach) != canonical(member(route_attributes, "mp_unreach")?)
        {
            return Err(identity_attribute_mismatch(
                "multiprotocol prefix source projection",
            ));
        }
    }
    Ok(())
}

fn canonical_source_as_path_from_ranges(ranges: &[Json], limits: &Limits) -> Result<Json> {
    let empty = Json::Array(Vec::new());
    let source = first_effective_occurrence(ranges, 2)?;
    Ok(source
        .map(|range| canonical_source_as_path(range, limits))
        .transpose()?
        .flatten()
        .unwrap_or_else(|| canonical(&empty)))
}

fn canonical_source_as_path(range: &Json, limits: &Limits) -> Result<Option<Json>> {
    // This specific label means the producer intentionally withheld the
    // normalized AS_PATH. A wire-shape-only interpretation without negotiated
    // width can still be retained as a candidate, so it remains cross-checkable.
    if text(member(range, "interpretation")?)? == "unresolved_capability_context" {
        return Ok(None);
    }
    let value = member(range, "decoded")?;
    if matches!(value, Json::Array(_)) {
        return canonical_as_path(value, limits).map(Some);
    }
    let interpretations = array(member(value, "interpretations")?)?;
    let mut normalized = None;
    let mut ambiguous = false;
    for interpretation in interpretations {
        let path = canonical_as_path(member(interpretation, "as_path")?, limits)?;
        if normalized.as_ref().is_some_and(|current| current != &path) {
            ambiguous = true;
        }
        normalized = Some(path);
    }
    if ambiguous {
        Ok(None)
    } else {
        normalized
            .map(Some)
            .ok_or_else(|| identity_attribute_mismatch("AS_PATH occurrence interpretations"))
    }
}

pub(super) fn identity_attribute_mismatch(detail: &'static str) -> Error {
    bad("bgp_state_semantic_identity", 0, detail)
}

fn canonical_as_path(value: &Json, limits: &Limits) -> Result<Json> {
    let segments = array(value)?;
    if segments.len() > limits.elements {
        return Err(Error::limit("bgp_state_semantic_identity"));
    }
    let mut normalized = Vec::new();
    normalized
        .try_reserve_exact(segments.len())
        .map_err(|_| Error::limit("bgp_state_semantic_identity"))?;
    for segment in segments {
        let kind = number(member(segment, "kind")?)?;
        if !(1..=4).contains(&kind) {
            return Err(bad(
                "bgp_state_semantic_identity",
                0,
                "unknown AS path segment kind",
            ));
        }
        let values = array(member(segment, "values")?)?;
        if values.len() > limits.elements {
            return Err(Error::limit("bgp_state_semantic_identity"));
        }
        let mut normalized_values = Vec::new();
        normalized_values
            .try_reserve_exact(values.len())
            .map_err(|_| Error::limit("bgp_state_semantic_identity"))?;
        for value in values {
            normalized_values.push(
                u32::try_from(number(value)?)
                    .map_err(|_| bad("bgp_state_semantic_identity", 0, "ASN out of range"))?,
            );
        }
        let mut values = normalized_values;
        if matches!(kind, 1 | 4) {
            values.sort_unstable();
        }
        normalized.push(Json::object([
            ("kind", Json::from(kind as u8)),
            ("values", Json::array(values.into_iter().map(Json::from))),
        ]));
    }
    Ok(Json::Array(normalized))
}

fn canonical_communities(value: &Json, limits: &Limits) -> Result<Json> {
    let values = array(value)?;
    if values.len() > limits.elements {
        return Err(Error::limit("bgp_state_semantic_identity"));
    }
    let mut normalized = Vec::new();
    normalized
        .try_reserve_exact(values.len())
        .map_err(|_| Error::limit("bgp_state_semantic_identity"))?;
    for value in values {
        normalized.push(
            u32::try_from(number(value)?)
                .map_err(|_| bad("bgp_state_semantic_identity", 0, "community out of range"))?,
        );
    }
    let mut values = normalized;
    values.sort_unstable();
    values.dedup();
    Ok(Json::array(values.into_iter().map(Json::from)))
}

fn canonical_large_communities(value: &Json, limits: &Limits) -> Result<Json> {
    let values = array(value)?;
    if values.len() > limits.elements {
        return Err(Error::limit("bgp_state_semantic_identity"));
    }
    let mut normalized = Vec::new();
    normalized
        .try_reserve_exact(values.len())
        .map_err(|_| Error::limit("bgp_state_semantic_identity"))?;
    for value in values {
        let tuple = array(value)?;
        if tuple.len() != 3 {
            return Err(bad(
                "bgp_state_semantic_identity",
                0,
                "large community must contain three values",
            ));
        }
        let mut fields = [0u32; 3];
        for (index, field) in tuple.iter().enumerate() {
            fields[index] = u32::try_from(number(field)?).map_err(|_| {
                bad(
                    "bgp_state_semantic_identity",
                    0,
                    "large community value out of range",
                )
            })?;
        }
        normalized.push(fields);
    }
    normalized.sort_unstable();
    normalized.dedup();
    Ok(Json::array(normalized.into_iter().map(|tuple| {
        Json::array(tuple.into_iter().map(Json::from))
    })))
}

fn validate_hash(value: &str) -> Result<()> {
    require_sha256_hex(
        value,
        "bgp_state_semantic_identity",
        "invalid SHA-256 shape",
    )
}

fn captured_evidence(e: &Json, l: &Limits) -> Result<(usize, usize, String)> {
    let extent = position(member(e, "byte_length")?)?;
    if extent < 19 || extent > l.input_bytes {
        return Err(Error::limit("bgp_state_evidence_bytes"));
    }
    let hash = text(member(e, "reconstructed_sha256")?)?;
    require_sha256_hex(hash, "bgp_state_hash", "invalid message digest shape")?;
    let spans = array(member(e, "spans")?)?;
    let packets = array(member(e, "packets")?)?;
    let count = add(spans.len(), packets.len(), "bgp_state_spans")?;
    if count > l.spans {
        return Err(Error::limit("bgp_state_spans"));
    }
    let mut witnesses = BTreeSet::new();
    for p in packets {
        let frame = wide(member(p, "frame")?)?;
        if frame == 0 {
            return Err(bad("bgp_state_packet", 0, "packet ordinals are one based"));
        }
        witnesses.insert((frame, wide(member(p, "record_offset")?)?));
    }
    let mut cursor = 0;
    for span in spans {
        let start = position(member(span, "start")?)?;
        let end = position(member(span, "end")?)?;
        let packet_start = position(member(span, "packet_start")?)?;
        if start != cursor || end <= start || end > extent {
            return Err(bad(
                "bgp_state_provenance",
                start,
                "noncontiguous span coverage",
            ));
        }
        add(packet_start, end - start, "bgp_state_packet_offset")?;
        if !witnesses.contains(&(
            wide(member(span, "frame")?)?,
            wide(member(span, "record_offset")?)?,
        )) {
            return Err(bad(
                "bgp_state_provenance",
                start,
                "span packet witness absent",
            ));
        }
        cursor = end;
    }
    if cursor != extent {
        return Err(bad(
            "bgp_state_provenance",
            cursor,
            "incomplete span coverage",
        ));
    }
    let locator = canonical(&Json::object([
        ("packets", member(e, "packets")?.clone()),
        ("spans", member(e, "spans")?.clone()),
    ]))
    .encode_bounded(l.input_bytes)?;
    Ok((extent, count, locator))
}

fn position(v: &Json) -> Result<usize> {
    usize::try_from(wide(v)?).map_err(|_| Error::limit("bgp_state_offset"))
}
pub(super) fn identity_text(v: &Json) -> Result<String> {
    let s = text(v)?;
    identity_label(s)?;
    Ok(s.into())
}
/// The rule [`identity_text`] applies to a source, record or session label.
pub(super) fn identity_label(s: &str) -> Result<()> {
    if s.is_empty() || s.len() > 1024 || s.chars().any(char::is_control) {
        return Err(bad(
            "bgp_state_identity",
            0,
            "empty, control-containing or oversized identity",
        ));
    }
    Ok(())
}
fn optional_identity(v: &Json) -> Result<Option<String>> {
    if v == &Json::Null {
        Ok(None)
    } else {
        Ok(Some(identity_text(v)?))
    }
}
fn optional_time(v: &Json) -> Result<Option<i64>> {
    if v == &Json::Null {
        return Ok(None);
    }
    let s = text(v)?;
    let n = s
        .parse::<i64>()
        .map_err(|_| bad("bgp_state_time", 0, "expected signed decimal timestamp"))?;
    if n.to_string() != s {
        return Err(bad("bgp_state_time", 0, "noncanonical timestamp"));
    }
    Ok(Some(n))
}

pub(super) fn optional_member<'a>(v: &'a Json, name: &str) -> Result<Option<&'a Json>> {
    Ok(object(v)?
        .iter()
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One imported MP occurrence at offset 23 of a message, as the importer
    /// records it, with `decoded` replaced by the given projection.
    fn mp_range(code: u8, value: &[u8], decoded: Json, interpretation: &str) -> Json {
        let end = 23 + 4 + value.len();
        Json::object([
            ("type", Json::int(code)),
            ("flags", Json::int(0x90u8)),
            ("start", Json::int(23usize)),
            ("value_start", Json::int(27usize)),
            ("value_end", Json::int(end)),
            ("end", Json::int(end)),
            (
                "value_hex",
                Json::string(pcap_evidence_core::hex::encode(value)),
            ),
            ("sha256", Json::string(sha256::hex(&sha256::digest(value)))),
            (
                "validation",
                Json::object([("length_valid", Json::Bool(true))]),
            ),
            ("decoded", decoded),
            ("interpretation", Json::string(interpretation)),
        ])
    }

    fn check_with(
        interpretation: &str,
        code: u8,
        value: &[u8],
        decoded: Json,
        limits: &Limits,
    ) -> Result<()> {
        let range = mp_range(code, value, decoded, interpretation);
        validate_imported_occurrence_values(&[range], 23 + 4 + value.len(), limits)
    }

    fn check(code: u8, value: &[u8], decoded: Json) -> Result<()> {
        check_with("decoded_subset", code, value, decoded, &Limits::default())
    }

    #[test]
    fn compact_mp_values_are_checked_against_the_raw_attribute() {
        let limits = Limits::default();
        // MP_REACH: IPv6 unicast, one next hop, two /48 prefixes.
        let mut reach = vec![0, 2, 1, 16];
        reach.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        reach.push(0);
        for i in 0..2u8 {
            reach.extend_from_slice(&[48, 0x20, 0x01, 0x0d, 0xb8, 0, i]);
        }
        let full = crate::wire::source_mp_value(&reach, 14, false, &limits).unwrap();
        let compact = crate::render::route_evidence_v2::compact_mp_decoded(14, &full);
        check(14, &reach, full.clone()).unwrap();
        check(14, &reach, compact.clone()).unwrap();
        let Json::Object(mut fields) = compact else {
            panic!("compact MP_REACH is an object")
        };
        for (key, value) in &mut fields {
            if *key == "prefix_count" {
                *value = Json::int(3usize);
            }
        }
        assert!(check(14, &reach, Json::Object(fields)).is_err());

        // MP_UNREACH: the same two prefixes withdrawn.
        let mut unreach = vec![0, 2, 1];
        for i in 0..2u8 {
            unreach.extend_from_slice(&[48, 0x20, 0x01, 0x0d, 0xb8, 0, i]);
        }
        let full = crate::wire::source_mp_value(&unreach, 15, false, &limits).unwrap();
        check(15, &unreach, full.clone()).unwrap();
        check(
            15,
            &unreach,
            crate::render::route_evidence_v2::compact_mp_decoded(15, &full),
        )
        .unwrap();
        assert!(check(
            15,
            &unreach,
            Json::object([("prefix_count", Json::int(1usize))])
        )
        .is_err());

        // A value of neither form is not skipped.
        assert!(check(15, &unreach, Json::object(Vec::<(&str, Json)>::new())).is_err());
        assert!(check(14, &reach, Json::object(Vec::<(&str, Json)>::new())).is_err());

        // An opaque value is its family and digest, and nothing else.
        let opaque = "opaque_family_capability_or_add_path_layout";
        let digest = sha256::hex(&sha256::digest(&unreach));
        let family = |safi: u8| {
            Json::object([
                ("afi", Json::from(2u16)),
                ("safi", Json::from(safi)),
                ("sha256", Json::string(digest.clone())),
            ])
        };
        check_with(opaque, 15, &unreach, family(1), &limits).unwrap();
        assert!(check_with(opaque, 15, &unreach, family(2), &limits).is_err());
        assert!(check_with(opaque, 15, &unreach, full, &limits).is_err());
    }

    #[test]
    fn a_limit_in_one_add_path_reading_does_not_refuse_the_other() {
        // MP_UNREACH with ADD-PATH: two IPv6 /48 prefixes, path ids 1 and 2.
        // Read without ADD-PATH, each path id is a run of /0 prefixes.
        let mut unreach = vec![0, 2, 1];
        for id in 1..=2u8 {
            unreach.extend_from_slice(&[0, 0, 0, id, 48, 0x20, 0x01, 0x0d, 0xb8, 0, id]);
        }
        let elements = (1..=16)
            .find(|&elements| {
                let limits = Limits {
                    elements,
                    ..Limits::default()
                };
                crate::wire::source_mp_value(&unreach, 15, false, &limits)
                    .is_err_and(|e| e.code == pcap_evidence_core::ErrorCode::LimitExceeded)
                    && crate::wire::source_mp_value(&unreach, 15, true, &limits).is_ok()
            })
            .expect("a limit only the plain reading reaches");
        let limits = Limits {
            elements,
            ..Limits::default()
        };
        let decoded = crate::wire::source_mp_value(&unreach, 15, true, &limits).unwrap();
        check_with("decoded_subset", 15, &unreach, decoded, &limits).unwrap();
    }
}
