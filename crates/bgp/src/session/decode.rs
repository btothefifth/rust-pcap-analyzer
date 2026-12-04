//! Transactional captured producer. All source identities are caller labels;
//! advertisements and bounded layout interpretations are never negotiated truth.
//! The session layout state supplies the `LayoutContext`; the wire layer only
//! parses against it.
use crate::session::layout::{
    layout_evidence, retained_charge, session_json, SessionScope, SessionState,
};
use crate::util::{canonical_json, value_at};
use crate::wire::producer::{
    add, cap, field, identity, mul, parse_open, validate_message_frame, Budget,
};
use crate::wire::{
    attribute_range_json, envelope, notification_detail, parse_update, pcap_evidence,
    route_refresh_detail, EnvelopeDetails, PcapMetadata, Source, SourceKind,
};
use pcap_evidence_core::depth::{bad, need, Limits};
use pcap_evidence_core::json::Json;
use pcap_evidence_core::provenance::EvidenceBytes;
use pcap_evidence_core::Result;

pub fn decode_pcap(
    bytes: &EvidenceBytes,
    metadata: PcapMetadata,
    state: &mut SessionState,
    limits: &Limits,
) -> Result<Json> {
    decode(bytes, metadata, state, limits)
}

fn decode(
    bytes: &EvidenceBytes,
    metadata: PcapMetadata,
    state: &mut SessionState,
    limits: &Limits,
) -> Result<Json> {
    limits.validate()?;
    let mut budget = Budget::new(limits);
    cap(bytes.len(), limits.input_bytes, "bgp_producer_input")?;
    cap(bytes.spans().len(), limits.spans, "bgp_producer_spans")?;
    let mut metadata_bytes = 0usize;
    for value in [&metadata.source_id, &metadata.record_id]
        .into_iter()
        .chain(metadata.peer.iter())
        .chain(metadata.local.iter())
    {
        identity(value, limits)?;
        metadata_bytes = add(metadata_bytes, value.len())?;
    }
    cap(metadata_bytes, limits.input_bytes, "bgp_producer_metadata")?;
    if metadata.direction.is_some_and(|d| d > 1) {
        return Err(bad(
            "bgp_producer_direction",
            0,
            "captured direction must be zero or one",
        ));
    }
    // Reserve validation and bounded scanner passes before accessing wire data.
    budget.charge(add(
        mul(bytes.len(), 32)?,
        add(metadata_bytes, mul(bytes.spans().len(), 256)?)?,
    )?)?;
    if !bytes.validate() || bytes.spans().iter().any(|s| s.packet.frame == 0) {
        return Err(bad("bgp_provenance", 0, "invalid source evidence"));
    }
    let b = bytes.data();
    let scoped = metadata.session.is_some() && metadata.direction.is_some();
    let (prior_layout, _) = layout_evidence(state, scoped);
    let extended_message = metadata
        .direction
        .is_some_and(|direction| prior_layout.extended_message_senders.contains(&direction));
    validate_message_frame(b, extended_message)?;
    let capture = bytes
        .spans()
        .first()
        .ok_or_else(|| bad("bgp_provenance", 0, "missing packet witness"))?
        .packet
        .capture;
    if bytes.spans().iter().any(|s| s.packet.capture != capture) {
        return Err(bad("bgp_producer_capture", 0, "mixed capture namespaces"));
    }
    cap(
        add(bytes.spans().len(), bytes.packets().len())?,
        limits.spans,
        "bgp_producer_spans",
    )?;
    let scope = metadata.session.map(|session| SessionScope {
        source_id: metadata.source_id.clone(),
        session,
        capture,
    });
    if let (Some(old), Some(current)) = (&state.scope, &scope) {
        if old != current {
            return Err(bad(
                "bgp_producer_session",
                0,
                "state belongs to another source/session/capture",
            ));
        }
    }
    retained_charge(&mut budget, state)?; // Recheck retained state under the caller's current limits.
    let mut next = state.clone();
    if (scoped || b[18] == 3 && metadata.session.is_some()) && next.scope.is_none() {
        next.scope = scope;
    }
    let mut issues = Vec::new();
    if metadata.direction.is_none() {
        issues.push(if b[18] == 3 && metadata.session.is_some() {
            "direction_missing_notification_closes_scoped_generation"
        } else {
            "direction_missing_state_not_updated"
        });
    }
    if metadata.session.is_none() {
        issues.push("session_missing_state_not_updated");
    }
    let mut records = Vec::new();
    let mut message_detail = None;
    let mut reset_after = false;
    match b[18] {
        1 => {
            let open = parse_open(bytes, &metadata, limits, &mut budget)?;
            issues.extend(open.capability_issues.iter().copied());
            message_detail = value_at(&open.witness.value, "open").cloned();
            if scoped {
                let direction = metadata
                    .direction
                    .ok_or_else(|| bad("bgp_producer_direction", 0, "direction missing"))?;
                let old = next.opens.get(&direction);
                let identical = old.is_some_and(|items| {
                    items.iter().any(|o| o.witness.value == open.witness.value)
                });
                if !identical {
                    if old.is_some_and(|items| {
                        items
                            .iter()
                            .any(|o| o.message_sha256 != open.message_sha256)
                    }) {
                        issues.push("repeated_open_requires_explicit_generation_boundary");
                    }
                    cap(
                        next.opens
                            .values()
                            .map(Vec::len)
                            .sum::<usize>()
                            .saturating_add(1),
                        limits.elements,
                        "bgp_producer_open_records",
                    )?;
                    if old.is_none() {
                        cap(next.opens.len() + 1, limits.active, "bgp_producer_active")?;
                    }
                    next.opens.entry(direction).or_default().push(open);
                }
            }
        }
        2 => {
            let (layout, basis) = layout_evidence(&next, scoped);
            let mut parsed = parse_update(b, &layout, metadata.direction, limits, &mut budget)?;
            if scoped
                && next.opens.values().flatten().any(|o| {
                    o.capability_issues.iter().any(|issue| {
                        matches!(
                            *issue,
                            "unsupported_capability_retained_by_hash"
                                | "unsupported_open_parameter_retained_by_hash"
                        )
                    })
                })
            {
                parsed
                    .issues
                    .push("unsupported_session_capabilities_not_interpreted");
            }
            if basis == "ambiguous_open_evidence" {
                parsed.issues.push("capability_context_unresolved");
                for range in &mut parsed.attribute_ranges {
                    if matches!(range.code, 2 | 7) {
                        range.interpretation = "unresolved_capability_context";
                    }
                }
                for record in &mut parsed.records {
                    record.attributes.as_path.clear();
                    record.attributes.aggregator = None;
                    for range in &mut record.attribute_ranges {
                        if matches!(range.code, 2 | 7) {
                            range.interpretation = "unresolved_capability_context";
                        }
                    }
                }
            }
            records = parsed.records;
            issues.extend(parsed.issues);
            let path_replacement_performed = matches!(
                value_at(&parsed.as4_reconstruction, "status"),
                Some(Json::String(status)) if status.starts_with("old_new_reconstructed")
            );
            message_detail = Some(Json::object([
                (
                    "attribute_ranges",
                    Json::array(parsed.attribute_ranges.iter().map(attribute_range_json)),
                ),
                ("update_disposition", parsed.disposition.into()),
                ("known_update_disposition", parsed.known_disposition.into()),
                (
                    "internal_local_pref_missing",
                    parsed.internal_local_pref_missing.into(),
                ),
                (
                    "malformed_attribute_envelope",
                    parsed
                        .malformed_attribute_envelope
                        .clone()
                        .unwrap_or(Json::Null),
                ),
                (
                    "peer_relationship",
                    parsed.peer_relationship.as_str().into(),
                ),
                (
                    "peer_relationship_basis",
                    parsed.peer_relationship_basis.into(),
                ),
                (
                    "peer_relationship_unresolved",
                    parsed.peer_relationship_unresolved.into(),
                ),
                (
                    "end_of_rib",
                    Json::array(parsed.end_of_rib.iter().map(|(afi, safi)| {
                        Json::object([("afi", (*afi).into()), ("safi", (*safi).into())])
                    })),
                ),
                ("as4_reconstruction", parsed.as4_reconstruction.clone()),
                ("opaque_nlri", Json::Array(parsed.opaque_nlri.clone())),
                (
                    "missing_mandatory",
                    Json::array(parsed.missing_mandatory.iter().map(|code| (*code).into())),
                ),
                (
                    "path_replacement_performed",
                    path_replacement_performed.into(),
                ),
            ]));
            if parsed.known_disposition == "session_reset" && metadata.session.is_some() {
                reset_after = true;
            }
        }
        3 => {
            need(b, 21, "bgp_notification")?;
            let mut detail = notification_detail(b);
            set(
                &mut detail,
                "field_ranges",
                Json::array([
                    field("code", 19, 20),
                    field("subcode", 20, 21),
                    field("data_sha256", 21, b.len()),
                ]),
            );
            message_detail = Some(detail);
            reset_after = metadata.session.is_some();
        }
        4 => {
            if b.len() != 19 {
                return Err(bad("bgp_keepalive", 16, "KEEPALIVE must be 19 bytes"));
            }
        }
        5 => {
            if b.len() != 23 {
                return Err(bad("bgp_route_refresh", 16, "invalid ROUTE-REFRESH length"));
            }
            let mut detail = route_refresh_detail(b)?;
            set(
                &mut detail,
                "field_ranges",
                Json::array([
                    field("afi", 19, 21),
                    field("reserved", 21, 22),
                    field("safi", 22, 23),
                ]),
            );
            let enhanced_layout = metadata.direction.is_some_and(|sender| {
                layout_evidence(&next, scoped)
                    .0
                    .enhanced_refresh_senders
                    .contains(&sender)
            });
            set(
                &mut detail,
                "enhanced_layout_context",
                enhanced_layout.into(),
            );
            if matches!(b[21], 1 | 2) && !enhanced_layout {
                issues.push("enhanced_route_refresh_unresolved_context");
            }
            if b[21] > 2 {
                issues.push("unknown_route_refresh_subtype_retained");
            }
            message_detail = Some(detail);
        }
        _ => return Err(bad("bgp_type", 18, "unsupported BGP message type")),
    }
    cap(records.len(), limits.elements, "bgp_producer_routes")?;
    cap(
        add(issues.len(), 2)?,
        limits.elements,
        "bgp_producer_issues",
    )?;
    retained_charge(&mut budget, &next)?;
    let producer_context = session_json(&next, scoped);
    let generation = next.generation;
    let source = Source {
        kind: SourceKind::Captured,
        source_id: metadata.source_id,
        record_id: metadata.record_id,
        observed_at_ns: metadata.observed_at_ns,
        session: metadata.session.map(|n| n.to_string()),
        direction: metadata.direction,
        peer: metadata.peer,
        local: metadata.local,
    };
    let generation_known = source.session.is_some();
    let mut output = envelope(
        source,
        generation,
        b[18],
        records,
        issues,
        EnvelopeDetails {
            message_detail,
            evidence: Some(pcap_evidence(bytes)),
            import_context: None,
        },
        limits,
    )?;
    if !generation_known {
        set(&mut output, "generation", Json::Null);
    }
    set(&mut output, "producer_context", producer_context);
    for name in [
        "rib_established",
        "best_path_selected",
        "reachability_established",
        "attack_established",
        "source_authority_established",
        "normative_conformance_certified",
        "negotiation_established",
    ] {
        set(&mut output, name, false.into());
    }
    // State transitions are staged until exact complete output sizing succeeds.
    if reset_after {
        next.reset()?;
    }
    let retained = retained_charge(&mut budget, &next)?;
    let (encoded, _) = budget.encode(&output, limits.input_bytes.min(limits.output_bytes))?;
    cap(
        add(retained, encoded.len())?,
        limits.retained_bytes,
        "bgp_producer_retained",
    )?;
    budget.charge(mul(encoded.len(), 2)?)?;
    let output = canonical_json(&output);
    *state = next;
    Ok(output)
}

fn set(value: &mut Json, key: &'static str, replacement: Json) {
    if let Json::Object(fields) = value {
        if let Some((_, old)) = fields.iter_mut().find(|(name, _)| *name == key) {
            *old = replacement;
        } else {
            fields.push((key, replacement));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_evidence_core::provenance::PacketId;
    use pcap_evidence_core::ErrorCode;

    #[test]
    fn generation_overflow_cannot_clear_evidence_or_publish_notification() {
        let mut state = SessionState {
            generation: u64::MAX,
            ..SessionState::default()
        };
        let mut data = vec![255; 16];
        data.extend_from_slice(&[0, 21, 3, 6, 0]);
        let bytes = EvidenceBytes::from_packet(
            &data,
            PacketId {
                capture: [7; 32],
                frame: 1,
                record_offset: 0,
            },
            0,
        );
        let meta = PcapMetadata {
            source_id: "source".into(),
            record_id: "r".into(),
            session: Some(1),
            direction: Some(0),
            observed_at_ns: None,
            peer: None,
            local: None,
        };
        let before = state.clone();
        assert_eq!(
            decode(&bytes, meta, &mut state, &Limits::default())
                .unwrap_err()
                .code,
            ErrorCode::LimitExceeded
        );
        assert_eq!(state, before);
        assert_eq!(state.reset().unwrap_err().code, ErrorCode::LimitExceeded);
        assert_eq!(state, before);
    }
}
