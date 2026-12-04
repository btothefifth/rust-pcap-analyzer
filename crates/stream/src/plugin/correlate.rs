//! Window-close correlation: generic transaction candidates and the DNP3
//! confirmation projection.
use super::{Dnp3StreamingConfirmationRecord, MessageRecord, Role, TransactionCorrelator};
use crate::{
    events::{Event, EventKind, EventSink, Evidence, EvidenceStatus},
    Error, Result,
};
use pcap_evidence_core::json::Json;
use pcap_evidence_protocols::modbus;
use std::collections::BTreeMap;

/// Conservative grouping within ONE retained analysis window. Reused identifiers
/// are reported as ambiguous, not greedily paired using an invented time rule.
pub struct IdentifierCorrelator;
impl TransactionCorrelator for IdentifierCorrelator {
    fn correlate(
        &self,
        records: &[MessageRecord],
        sink: &mut dyn EventSink,
        max_checks: usize,
    ) -> Result<()> {
        if records.len() > max_checks {
            return Err(Error::limit("correlation_checks"));
        }
        let mut groups: BTreeMap<(u64, &'static str, String), Vec<&MessageRecord>> =
            BTreeMap::new();
        let mut incomplete: BTreeMap<u64, modbus::CompetingEvidence<u64>> = BTreeMap::new();
        let mut reference_budget = max_checks - records.len();
        for r in records {
            if r.protocol == "modbus"
                && (!r.complete || r.hint.role == Role::Unknown || r.ambiguous)
            {
                incomplete
                    .entry(r.session)
                    .or_default()
                    .record(r.hint.key.clone(), r.event);
            }
            if r.complete && !r.ambiguous && r.hint.role != Role::Unknown {
                groups
                    .entry((r.session, r.protocol, r.hint.key.clone()))
                    .or_default()
                    .push(r);
            }
        }
        for ((session, protocol, key), group) in groups {
            let req: Vec<_> = group
                .iter()
                .filter(|r| r.hint.role == Role::Request)
                .collect();
            let rsp: Vec<_> = group
                .iter()
                .filter(|r| r.hint.role == Role::Response)
                .collect();
            let unique = req.len() == 1 && rsp.len() == 1;
            let compatible = unique
                && if protocol == "modbus" {
                    pcap_evidence_protocols::modbus::fields::compatibility_matches(
                        &req[0].hint.compatibility,
                        &rsp[0].hint.compatibility,
                    )
                } else {
                    req[0].hint.compatibility.is_empty()
                        || rsp[0].hint.compatibility.is_empty()
                        || req[0].hint.compatibility == rsp[0].hint.compatibility
                };
            let witnesses = match incomplete.get(&session).filter(|_| protocol == "modbus") {
                Some(evidence) => evidence.witnesses(
                    &key,
                    rsp.iter().any(|r| r.hint.compatibility == "modbus-pdu-v2:"),
                    &mut reference_budget,
                )?,
                None => Vec::new(),
            };
            let (status, reason) = if !witnesses.is_empty() {
                (EvidenceStatus::Ambiguous, "competing_modbus_observation")
            } else if protocol == "modbus" && (req.len() > 1 || rsp.len() > 1) {
                (
                    EvidenceStatus::Ambiguous,
                    "identifier_reuse_or_direction_conflict",
                )
            } else if req.is_empty() {
                (EvidenceStatus::Incomplete, "orphan_response")
            } else if rsp.is_empty() {
                (EvidenceStatus::Incomplete, "unanswered_in_window")
            } else if !unique || req[0].direction == rsp[0].direction {
                (
                    EvidenceStatus::Ambiguous,
                    "identifier_reuse_or_direction_conflict",
                )
            } else if !compatible {
                (EvidenceStatus::Rejected, "inconsistent_response")
            } else if !req[0].boundary_verified || !rsp[0].boundary_verified {
                (EvidenceStatus::Candidate, "candidate_unverified_boundary")
            } else {
                (
                    EvidenceStatus::Candidate,
                    "matching_identifiers_not_causality",
                )
            };
            let mut e = Event::new(
                EventKind::Transaction,
                status,
                Json::object([
                    ("reason", reason.into()),
                    ("correlation_key", key.into()),
                    (
                        "requests",
                        Json::array(req.iter().map(|r| r.event.to_string().into())),
                    ),
                    (
                        "responses",
                        Json::array(rsp.iter().map(|r| r.event.to_string().into())),
                    ),
                    ("scope", "bounded_analysis_window".into()),
                ]),
            );
            if protocol == "modbus" && status == EvidenceStatus::Candidate {
                let boundary = if reason == "candidate_unverified_boundary" {
                    reason
                } else {
                    "candidate_pair"
                };
                if let Some(mapping) = modbus::pair_projection(
                    &req[0].hint.compatibility,
                    &rsp[0].hint.compatibility,
                    boundary,
                    req[0].event.to_string().into(),
                    rsp[0].event.to_string().into(),
                ) {
                    if let Json::Object(fields) = &mut e.data {
                        fields.push(("read_mapping", mapping));
                    }
                }
            }
            if protocol == "modbus" && reason == "inconsistent_response" {
                if let (Some(names), Json::Object(fields)) = (
                    modbus::mismatch_fields(&req[0].hint.compatibility, &rsp[0].hint.compatibility),
                    &mut e.data,
                ) {
                    fields.push(("disagreeing_fields", names));
                }
            }
            e.session = Some(session);
            e.protocol = Some(protocol.into());
            e.related_events = group.iter().map(|r| r.event).chain(witnesses).collect();
            sink.emit(&e)?;
        }
        Ok(())
    }
}

#[derive(Default)]
struct Dnp3ConfirmationGroup {
    confirms: Vec<Dnp3StreamingConfirmationRecord>,
    responses: Vec<Dnp3StreamingConfirmationRecord>,
}

type Dnp3ConfirmationKey = ([u8; 32], u64, u64, Option<usize>, u16, u16, u8, bool);

fn dnp3_confirmation_key(r: &Dnp3StreamingConfirmationRecord) -> Dnp3ConfirmationKey {
    let (source, destination) = if r.witness.header().function() == 0 {
        (r.source, r.destination)
    } else {
        (r.destination, r.source)
    };
    let capture = r
        .witness
        .packets()
        .first()
        .map_or([0; 32], |packet| packet.capture);
    (
        capture,
        r.session,
        r.window,
        r.generation,
        source,
        destination,
        r.witness.header().sequence(),
        r.witness.header().unsolicited(),
    )
}

fn dnp3_participant_json(r: &Dnp3StreamingConfirmationRecord) -> Json {
    Json::object([
        ("event", r.event.to_string().into()),
        ("session", r.session.to_string().into()),
        ("window", r.window.to_string().into()),
        (
            "generation",
            r.generation
                .map_or(Json::Null, |generation| generation.to_string().into()),
        ),
        ("direction", r.direction.into()),
        ("source", r.source.into()),
        ("destination", r.destination.into()),
        ("function", r.witness.header().function().into()),
        ("sequence", r.witness.header().sequence().into()),
        (
            "unsolicited_namespace",
            r.witness.header().unsolicited().into(),
        ),
        (
            "confirmation_requested",
            r.witness.header().confirm_requested().into(),
        ),
        ("link_direction", r.witness.link_direction().into()),
        ("ambiguous_context", r.ambiguous.into()),
        ("boundary_verified", r.boundary_verified.into()),
        ("evidence", Evidence::bytes(&r.raw).json()),
    ])
}

/// Emit a DNP3-specific projection without changing generic transaction
/// semantics. Pairing is limited to one active window, one session and one
/// TCP generation; no timestamp, port, order or endpoint-state heuristic is
/// used. The work estimate is charged before any candidate event is emitted,
/// so budget exhaustion cannot return a partial projection.
pub fn correlate_dnp3_confirmations(
    records: &[Dnp3StreamingConfirmationRecord],
    sink: &mut dyn EventSink,
    max_checks: usize,
) -> Result<()> {
    let mut required = records.len();
    let mut groups: BTreeMap<Dnp3ConfirmationKey, Dnp3ConfirmationGroup> = BTreeMap::new();
    for record in records {
        if !matches!(record.witness.header().function(), 0 | 0x81 | 0x82) {
            continue;
        }
        required = required
            .checked_add(1)
            .ok_or_else(|| Error::limit("dnp3_confirmation_checks"))?;
        let group = groups.entry(dnp3_confirmation_key(record)).or_default();
        if record.witness.header().function() == 0 {
            group.confirms.push(record.clone());
        } else {
            group.responses.push(record.clone());
        }
    }
    for group in groups.values() {
        required = required
            .checked_add(
                group
                    .confirms
                    .len()
                    .checked_mul(group.responses.len())
                    .ok_or_else(|| Error::limit("dnp3_confirmation_checks"))?,
            )
            .and_then(|n| n.checked_add(group.responses.len()))
            .ok_or_else(|| Error::limit("dnp3_confirmation_checks"))?;
    }
    if required > max_checks {
        return Err(Error::limit("dnp3_confirmation_checks"));
    }

    for (_, group) in groups {
        if group.confirms.is_empty() {
            continue;
        }
        let mut eligible = Vec::new();
        let mut excluded = Vec::new();
        for response in &group.responses {
            let reason = if !response.witness.header().confirm_requested() {
                "target_does_not_request_confirmation"
            } else if response.ambiguous {
                "ambiguous_stream_context"
            } else if !response.boundary_verified {
                "unverified_stream_boundary"
            } else if !group.confirms.iter().any(|confirm| {
                confirm.direction != response.direction
                    && confirm.witness.link_direction() != response.witness.link_direction()
            }) {
                "direction_evidence_not_jointly_compatible"
            } else {
                ""
            };
            if reason.is_empty() {
                eligible.push(response.clone());
            } else {
                excluded.push((response.clone(), reason));
            }
        }
        let ambiguous_context = group.confirms.iter().any(|r| r.ambiguous)
            || group.responses.iter().any(|r| r.ambiguous);
        let boundary_ok = group.confirms.iter().all(|r| r.boundary_verified)
            && eligible.iter().all(|r| r.boundary_verified);
        let (status, reason) = if ambiguous_context {
            (EvidenceStatus::Ambiguous, "ambiguous_stream_context")
        } else if group.confirms.len() > 1 {
            (
                EvidenceStatus::Ambiguous,
                "duplicate_or_reused_confirmation_identifier",
            )
        } else if eligible.is_empty() {
            (
                EvidenceStatus::Incomplete,
                "no_verified_response_fragment_matches_all_confirmation_fields",
            )
        } else if !boundary_ok {
            (EvidenceStatus::Ambiguous, "unverified_stream_boundary")
        } else if eligible.len() > 1 || !excluded.is_empty() {
            (
                EvidenceStatus::Ambiguous,
                "duplicate_or_reused_response_identifier",
            )
        } else {
            (
                EvidenceStatus::Candidate,
                "unique_verified_stream_fragment_identifiers_not_receipt_or_causality",
            )
        };
        let mut related = group.confirms.iter().map(|r| r.event).collect::<Vec<_>>();
        related.extend(group.responses.iter().map(|r| r.event));
        let mut packets = Vec::new();
        for r in group.confirms.iter().chain(group.responses.iter()) {
            packets.extend(r.witness.packets().iter().copied());
        }
        packets.sort();
        packets.dedup();
        let mut e = Event::new(
            EventKind::Dnp3Confirmation,
            status,
            Json::object([
                ("projection", "dnp3_confirmation_candidate".into()),
                ("reason", reason.into()),
                (
                    "scope",
                    "one_analysis_window_one_stream_session_one_tcp_generation".into(),
                ),
                (
                    "confirms",
                    Json::array(group.confirms.iter().map(dnp3_participant_json)),
                ),
                (
                    "targets",
                    Json::array(eligible.iter().map(dnp3_participant_json)),
                ),
                (
                    "excluded_targets",
                    Json::array(excluded.iter().map(|(r, reason)| {
                        Json::object([
                            ("reason", (*reason).into()),
                            ("participant", dnp3_participant_json(r)),
                        ])
                    })),
                ),
                ("generic_transaction_untouched", true.into()),
                ("source_binding", "capture_complete_required".into()),
            ]),
        );
        e.session = group.confirms.first().map(|r| r.session);
        e.protocol = Some("dnp3".into());
        e.related_events = related;
        e.evidence = Evidence::packets(packets);
        sink.emit(&e)?;
    }
    Ok(())
}
