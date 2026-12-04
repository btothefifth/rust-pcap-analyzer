//! Source-neutral semantic route identity (`semantic-route-identity.v2`).
//! The fingerprint hashes a canonical JSON payload, so this projection's
//! bytes are pinned like the route evidence they are embedded in.
use crate::model::attrs::PathAttributes;
use crate::model::message::RouteRecord;
use crate::model::prefix::Prefix;
use crate::model::status::{AttributeDisposition, Interpretation, Repetition, RouteAction};
use crate::util::canonical_json;
use pcap_evidence_core::depth::Limits;
use pcap_evidence_core::{json::Json, sha256, Error, Result};
use std::collections::BTreeSet;

pub const SEMANTIC_IDENTITY_SCHEMA: &str = "pcap-evidence.bgp.semantic-route-identity.v2";

/// Produce a source-neutral, versioned identity for one route candidate.
/// Completeness is derived from the validated effective-attribute inventory
/// and explicit unresolved causes; it is never caller-supplied as a boolean.
/// This fingerprint is never route authority.
pub(crate) struct SemanticIdentityEvidence<'a> {
    pub attributes_present: &'a BTreeSet<u8>,
    pub atomic_aggregate: bool,
    pub large_communities: &'a [[u32; 3]],
    pub incompleteness_reasons: &'a BTreeSet<&'static str>,
    pub opaque_occurrences: &'a [Json],
}

pub(crate) fn semantic_route_identity(
    action: RouteAction,
    prefix: &Prefix,
    attributes: &PathAttributes,
    evidence: SemanticIdentityEvidence<'_>,
    limits: &Limits,
) -> Result<Json> {
    semantic_route_identity_parts(action, prefix, attributes, evidence, limits)
        .map(|identity| identity.json)
}

/// A rendered semantic identity and whether it is `complete`.
#[derive(Clone)]
pub(crate) struct RenderedIdentity {
    pub(crate) complete: bool,
    pub(crate) json: Json,
}

fn semantic_route_identity_parts(
    action: RouteAction,
    prefix: &Prefix,
    attributes: &PathAttributes,
    evidence: SemanticIdentityEvidence<'_>,
    limits: &Limits,
) -> Result<RenderedIdentity> {
    let mut reasons = evidence.incompleteness_reasons.clone();
    if action != RouteAction::Announce {
        reasons.insert("route_action_not_announcement");
    }
    if !matches!((prefix.afi, prefix.safi), (1, 1) | (2, 1)) {
        reasons.insert("unsupported_route_family");
    }
    if !evidence.attributes_present.contains(&1) || !evidence.attributes_present.contains(&2) {
        reasons.insert("mandatory_attribute_missing");
    }
    let has_next_hop =
        evidence.attributes_present.contains(&3) ^ evidence.attributes_present.contains(&14);
    if !has_next_hop || attributes.next_hop.is_none() {
        reasons.insert("next_hop_attribute_missing_or_ambiguous");
    }
    let complete = reasons.is_empty();
    let mut opaque = Vec::new();
    opaque
        .try_reserve_exact(evidence.opaque_occurrences.len())
        .map_err(|_| Error::limit("bgp_semantic_identity"))?;
    opaque.extend(evidence.opaque_occurrences.iter().cloned());

    let mut identity_fields = vec![
        ("schema", SEMANTIC_IDENTITY_SCHEMA.into()),
        (
            "completeness",
            if complete {
                "complete"
            } else if reasons.iter().any(|reason| {
                matches!(
                    *reason,
                    "peer_relationship_unresolved"
                        | "asn_width_unresolved"
                        | "add_path_context_unresolved"
                        | "unsupported_route_family"
                        | "next_hop_context_unresolved"
                )
            }) {
                "unresolved"
            } else {
                "incomplete"
            }
            .into(),
        ),
    ];

    if complete {
        let mut communities = attributes.communities.clone();
        communities.sort_unstable();
        communities.dedup();
        let mut large = evidence.large_communities.to_vec();
        large.sort_unstable();
        large.dedup();
        let payload = canonical_json(&Json::object([
            ("route_key", Json::object([("prefix", prefix.json())])),
            (
                "attributes",
                Json::object([
                    ("origin", attributes.origin.map_or(Json::Null, Json::from)),
                    ("atomic_aggregate", evidence.atomic_aggregate.into()),
                    (
                        "as_path",
                        Json::array(attributes.as_path.iter().map(|segment| {
                            let mut values = segment.values.clone();
                            if matches!(segment.kind, 1 | 4) {
                                values.sort_unstable();
                            }
                            Json::object([
                                ("kind", segment.kind.into()),
                                ("values", Json::array(values.into_iter().map(Json::from))),
                            ])
                        })),
                    ),
                    (
                        "next_hop",
                        attributes.next_hop.clone().map_or(Json::Null, Json::String),
                    ),
                    ("med", attributes.med.map_or(Json::Null, Json::from)),
                    (
                        "local_preference",
                        attributes.local_preference.map_or(Json::Null, Json::from),
                    ),
                    (
                        "aggregator",
                        attributes
                            .aggregator
                            .clone()
                            .map_or(Json::Null, Json::String),
                    ),
                    (
                        "communities",
                        Json::array(communities.into_iter().map(Json::from)),
                    ),
                    (
                        "large_communities",
                        Json::array(
                            large
                                .into_iter()
                                .map(|tuple| Json::array(tuple.into_iter().map(Json::from))),
                        ),
                    ),
                    (
                        "originator_id",
                        attributes
                            .originator_id
                            .clone()
                            .map_or(Json::Null, Json::String),
                    ),
                    (
                        "cluster_list",
                        Json::array(attributes.cluster_list.iter().cloned().map(Json::String)),
                    ),
                ]),
            ),
        ]));
        let encoded = payload.encode_bounded(limits.output_bytes)?;
        let payload_len =
            u64::try_from(encoded.len()).map_err(|_| Error::limit("bgp_semantic_identity"))?;
        let domain = b"pcap-evidence.bgp.semantic-route-identity.v2\0";
        let total = domain
            .len()
            .checked_add(8)
            .and_then(|size| size.checked_add(encoded.len()))
            .ok_or_else(|| Error::limit("bgp_semantic_identity"))?;
        let mut preimage = Vec::new();
        preimage
            .try_reserve_exact(total)
            .map_err(|_| Error::limit("bgp_semantic_identity"))?;
        preimage.extend_from_slice(domain);
        preimage.extend_from_slice(&payload_len.to_be_bytes());
        preimage.extend_from_slice(encoded.as_bytes());
        identity_fields.push((
            "fingerprint_sha256",
            sha256::hex(&sha256::digest(&preimage)).into(),
        ));
        identity_fields.push(("canonical_payload", payload));
    } else {
        identity_fields.push(("fingerprint_sha256", Json::Null));
        identity_fields.push(("canonical_payload", Json::Null));
    }

    identity_fields.push(("opaque_occurrence_fingerprints", Json::Array(opaque)));
    identity_fields.push((
        "incompleteness_reasons",
        Json::array(reasons.into_iter().map(Json::from)),
    ));
    Ok(RenderedIdentity {
        complete,
        json: Json::Object(identity_fields),
    })
}

pub(crate) fn capture_semantic_identity(record: &RouteRecord, limits: &Limits) -> Result<Json> {
    capture_semantic_identity_parts(record, limits).map(|identity| identity.json)
}

/// [`capture_semantic_identity`] with its completeness.
pub(crate) fn capture_semantic_identity_parts(
    record: &RouteRecord,
    limits: &Limits,
) -> Result<RenderedIdentity> {
    let mut reasons = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut large_communities = Vec::new();
    let mut opaque = Vec::new();
    let supported = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 14, 15, 17, 18, 32];

    for range in &record.attribute_ranges {
        let is_supported = supported.contains(&range.code);
        let is_later_occurrence = !seen.insert(range.code);
        let discarded_by_duplicate_rule = is_later_occurrence
            && range.disposition == AttributeDisposition::DiscardLaterOccurrence
            && !matches!(range.code, 14 | 15);
        let disposition_valid = if is_later_occurrence {
            discarded_by_duplicate_rule
        } else {
            range.disposition == AttributeDisposition::AcceptEvidenceOnly
                || (range.disposition == AttributeDisposition::AttributeDiscard
                    && (matches!(range.code, 17 | 18)
                        || (matches!(range.code, 5 | 9 | 10)
                            && range.interpretation
                                == Interpretation::DecodedButDiscardedForExternalPeer)))
        };
        let multiplicity_valid = range.validation.multiplicity_valid != is_later_occurrence;
        let valid = discarded_by_duplicate_rule
            || (disposition_valid
                && multiplicity_valid
                && (if is_later_occurrence {
                    range.repetition != Repetition::First
                } else {
                    range.repetition == Repetition::First
                })
                && !range.peer_relationship_unresolved
                && range.validation.flags_valid
                && range.validation.length_valid
                && !range.validation.partial_bit_unexpected
                && range.flags & 0x20 == 0
                && !range.interpretation.asn_width_unresolved()
                && !matches!(
                    range.interpretation,
                    Interpretation::UnresolvedNextHopContext
                        | Interpretation::OpaqueFamilyCapabilityOrAddPathLayout
                ));

        if !is_supported {
            reasons.insert("unsupported_path_attribute");
        }
        if is_later_occurrence && !discarded_by_duplicate_rule {
            reasons.insert("duplicate_attribute_unresolved");
        }
        if !valid {
            reasons.insert(if range.peer_relationship_unresolved {
                "peer_relationship_unresolved"
            } else if range.flags & 0x20 != 0 {
                "partial_attribute_value"
            } else if range.interpretation.asn_width_unresolved() {
                "asn_width_unresolved"
            } else if range.interpretation == Interpretation::UnresolvedNextHopContext {
                "next_hop_context_unresolved"
            } else {
                "attribute_not_validated_for_semantics"
            });
        }
        if !is_supported || !valid {
            opaque
                .try_reserve(1)
                .map_err(|_| Error::limit("bgp_semantic_identity"))?;
            opaque.push(Json::object([
                ("type", range.code.into()),
                ("flags", range.flags.into()),
                ("value_sha256", range.sha256.clone().into()),
            ]));
        }
        if range.code == 32 && !is_later_occurrence {
            if let Some(values) = &range.large_communities {
                large_communities
                    .try_reserve(values.len())
                    .map_err(|_| Error::limit("bgp_semantic_large_communities"))?;
                large_communities.extend_from_slice(values);
            } else {
                reasons.insert("large_community_projection_invalid");
            }
        }
    }

    if !seen.contains(&1) || !seen.contains(&2) {
        reasons.insert("mandatory_attribute_missing");
    }
    if seen.contains(&3) == seen.contains(&14) {
        reasons.insert("next_hop_attribute_missing_or_ambiguous");
    }
    semantic_route_identity_parts(
        record.action,
        &record.prefix,
        &record.attributes,
        SemanticIdentityEvidence {
            attributes_present: &seen,
            atomic_aggregate: seen.contains(&6),
            large_communities: &large_communities,
            incompleteness_reasons: &reasons,
            opaque_occurrences: &opaque,
        },
        limits,
    )
}
