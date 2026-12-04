//! Transactional captured producer. All source identities are caller labels;
//! advertisements and bounded layout interpretations are never negotiated truth.
//! The session layout state supplies the `LayoutContext`; the wire layer only
//! parses against it.
use crate::model::status::{Interpretation, UpdateAction};
use crate::render::route_evidence_v1 as render;
use crate::session::layout::{
    layout_evidence, retained_charge, session_json, SessionScope, SessionState,
};
use crate::util::{canonical_json, value_at};
use crate::wire::producer::{
    add, cap, field, identity, mul, parse_open, validate_message_frame, Budget,
};
use crate::wire::{
    envelope, notification_detail, parse_update, route_refresh_detail, EnvelopeDetails, Message,
    MessageDetail, OpenDetail, PcapMetadata, Source, SourceKind,
};
use pcap_evidence_core::depth::{bad, need, Limits};
use pcap_evidence_core::json::Json;
use pcap_evidence_core::provenance::{Evidence, EvidenceBytes};
use pcap_evidence_core::Result;

/// Decode one captured message and render its `route-evidence.v1` JSON.
pub fn decode_pcap(
    bytes: &EvidenceBytes,
    metadata: PcapMetadata,
    state: &mut SessionState,
    limits: &Limits,
) -> Result<Json> {
    decode_message(bytes, metadata, state, limits).map(Message::into_route_evidence_v1)
}

/// Decode one captured message against its session's layout state. The
/// state advances only when the whole message, including its rendered
/// projection, fits the limits.
pub fn decode_message(
    bytes: &EvidenceBytes,
    metadata: PcapMetadata,
    state: &mut SessionState,
    limits: &Limits,
) -> Result<Message> {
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
    let mut message_detail = None;
    let mut reset_after = false;
    let detail = match b[18] {
        1 => {
            let open = parse_open(bytes, &metadata, limits, &mut budget)?;
            issues.extend(open.capability_issues.iter().copied());
            message_detail = value_at(&open.witness.value, "open").cloned();
            let detail = OpenDetail {
                ambiguous: open.ambiguous,
                capabilities: open.capability_occurrences.clone(),
            };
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
            MessageDetail::Open(detail)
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
                        range.interpretation = Interpretation::UnresolvedCapabilityContext;
                    }
                }
                for record in &mut parsed.records {
                    record.attributes.as_path.clear();
                    record.attributes.aggregator = None;
                    for range in &mut record.attribute_ranges {
                        if matches!(range.code, 2 | 7) {
                            range.interpretation = Interpretation::UnresolvedCapabilityContext;
                        }
                    }
                }
            }
            issues.extend(parsed.issues.iter().copied());
            message_detail = Some(render::captured_update_detail(&parsed));
            if parsed.known_disposition == UpdateAction::SessionReset && metadata.session.is_some()
            {
                reset_after = true;
            }
            MessageDetail::Update(Box::new(parsed))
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
            MessageDetail::Notification {
                code: b[19],
                subcode: b[20],
            }
        }
        4 => {
            if b.len() != 19 {
                return Err(bad("bgp_keepalive", 16, "KEEPALIVE must be 19 bytes"));
            }
            MessageDetail::Keepalive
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
            MessageDetail::RouteRefresh {
                afi: u16::from_be_bytes([b[19], b[20]]),
                subtype: b[21],
                safi: b[22],
            }
        }
        _ => return Err(bad("bgp_type", 18, "unsupported BGP message type")),
    };
    let records = match &detail {
        MessageDetail::Update(update) => update.records.as_slice(),
        _ => &[],
    };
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
    let message_source = source.clone();
    let message_issues = issues.clone();
    let evidence = Evidence::bytes(bytes);
    let mut output = envelope(
        source,
        generation,
        b[18],
        records,
        issues,
        EnvelopeDetails {
            message_detail,
            evidence: Some(evidence.json()),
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
    Ok(Message {
        source: message_source,
        generation: generation_known.then_some(generation),
        issues: message_issues,
        detail,
        evidence,
        limits: limits.clone(),
        route_evidence_v1: output,
    })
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
            decode_message(&bytes, meta, &mut state, &Limits::default())
                .unwrap_err()
                .code,
            ErrorCode::LimitExceeded
        );
        assert_eq!(state, before);
        assert_eq!(state.reset().unwrap_err().code, ErrorCode::LimitExceeded);
        assert_eq!(state, before);
    }

    fn evidence(data: &[u8]) -> EvidenceBytes {
        EvidenceBytes::from_packet(
            data,
            PacketId {
                capture: [9; 32],
                frame: 1,
                record_offset: 0,
            },
            0,
        )
    }

    fn metadata(record: &str) -> PcapMetadata {
        PcapMetadata {
            source_id: "source".into(),
            record_id: record.into(),
            session: Some(1),
            direction: Some(0),
            observed_at_ns: None,
            peer: None,
            local: None,
        }
    }

    fn member<'a>(value: &'a Json, path: &[&str]) -> &'a Json {
        path.iter().fold(value, |value, key| {
            value_at(value, key).unwrap_or_else(|| panic!("missing {key}"))
        })
    }

    #[test]
    fn typed_message_agrees_with_its_route_evidence_projection() {
        let mut state = SessionState::default();
        // UPDATE: one withdrawn /8, ORIGIN, AS_PATH, NEXT_HOP, one /24.
        let mut update = vec![0xff; 16];
        update.extend_from_slice(&[0, 0, 2]);
        update.extend_from_slice(&[
            0, 2, 8, 10, 0, 18, 0x40, 1, 1, 0, 0x40, 2, 4, 2, 1, 0, 100, 0x40, 3, 4, 192, 0, 2, 1,
            24, 203, 0, 113,
        ]);
        let length = u16::try_from(update.len()).unwrap();
        update[16..18].copy_from_slice(&length.to_be_bytes());
        let message = decode_message(
            &evidence(&update),
            metadata("u"),
            &mut state,
            &Limits::default(),
        )
        .unwrap();
        let json = message.route_evidence_v1();
        let MessageDetail::Update(decoded) = message.detail() else {
            panic!("expected UPDATE detail");
        };
        assert_eq!(message.message_type(), 2);
        assert_eq!(member(json, &["message_type"]), &Json::from(2u8));
        let Json::Array(routes) = member(json, &["routes"]) else {
            panic!("routes must be an array");
        };
        assert_eq!(routes.len(), message.routes().len());
        assert_eq!(routes.len(), 2);
        for (typed, rendered) in message.routes().iter().zip(routes) {
            assert_eq!(
                member(rendered, &["action"]),
                &Json::from(typed.action().as_str())
            );
        }
        assert_eq!(
            member(json, &["message_detail", "update_disposition"]),
            &Json::from(decoded.disposition().as_str())
        );
        assert_eq!(
            member(json, &["message_detail", "as4_reconstruction", "status"]),
            &Json::from(decoded.as4_reconstruction().status().as_str())
        );
        assert_eq!(
            member(json, &["message_detail", "opaque_nlri"]),
            &Json::Array(Vec::new())
        );
        assert!(decoded.opaque_nlri().is_empty());
        assert_eq!(member(json, &["generation"]), &Json::from(0u8));
        assert_eq!(message.generation(), Some(0));

        // ROUTE-REFRESH for IPv6 unicast with a reserved subtype.
        let mut refresh = vec![0xff; 16];
        refresh.extend_from_slice(&[0, 23, 5, 0, 2, 7, 1]);
        let message = decode_message(
            &evidence(&refresh),
            metadata("r"),
            &mut state,
            &Limits::default(),
        )
        .unwrap();
        let MessageDetail::RouteRefresh { afi, subtype, safi } = *message.detail() else {
            panic!("expected ROUTE-REFRESH detail");
        };
        let detail = member(message.route_evidence_v1(), &["message_detail"]);
        assert_eq!(member(detail, &["afi"]), &Json::from(afi));
        assert_eq!(member(detail, &["reserved"]), &Json::from(subtype));
        assert_eq!(member(detail, &["safi"]), &Json::from(safi));
        assert_eq!((afi, subtype, safi), (2, 7, 1));
    }
}
