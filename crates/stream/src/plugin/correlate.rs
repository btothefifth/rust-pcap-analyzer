//! Window-close correlation of generic transaction candidates. What a protocol's
//! identifiers mean comes from each record's [`Pairing`]; nothing here names a
//! protocol.
use super::{Competing, MessageRecord, Role, TransactionCorrelator};
use crate::{
    events::{Event, EventKind, EventSink, EvidenceStatus},
    Error, Result,
};
use pcap_evidence_core::json::Json;
use std::collections::{btree_map::Entry, BTreeMap};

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
        let mut competing: BTreeMap<(u64, &'static str), Box<dyn Competing>> = BTreeMap::new();
        let mut reference_budget = max_checks - records.len();
        for r in records {
            if !r.complete || r.hint.role == Role::Unknown || r.ambiguous {
                let store = match competing.entry((r.session, r.protocol)) {
                    Entry::Occupied(store) => Some(store.into_mut()),
                    Entry::Vacant(slot) => r
                        .pairing
                        .competing_evidence()
                        .map(|store| slot.insert(store)),
                };
                if let Some(store) = store {
                    store.record(r.hint.key.clone(), r.event);
                }
            }
            if r.complete && !r.ambiguous && r.hint.role != Role::Unknown {
                groups
                    .entry((r.session, r.protocol, r.hint.key.clone()))
                    .or_default()
                    .push(r);
            }
        }
        for ((session, protocol, key), group) in groups {
            let rules = group[0].pairing;
            let req: Vec<_> = group
                .iter()
                .filter(|r| r.hint.role == Role::Request)
                .collect();
            let rsp: Vec<_> = group
                .iter()
                .filter(|r| r.hint.role == Role::Response)
                .collect();
            let unique = req.len() == 1 && rsp.len() == 1;
            let compatible =
                unique && rules.compatible(&req[0].hint.compatibility, &rsp[0].hint.compatibility);
            let evidence = competing.get(&(session, protocol));
            let witnesses = match evidence {
                Some(store) => store.witnesses(&key, &rsp, &mut reference_budget)?,
                None => Vec::new(),
            };
            let (status, reason) = if let Some(store) = evidence.filter(|_| !witnesses.is_empty()) {
                (EvidenceStatus::Ambiguous, store.reason())
            } else if rules.reuse_is_ambiguous() && (req.len() > 1 || rsp.len() > 1) {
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
            let mut fields = vec![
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
            ];
            if unique {
                fields.extend(rules.verdict_fields(status, reason, req[0], rsp[0]));
            }
            let mut e = Event::new(EventKind::Transaction, status, Json::object(fields));
            e.session = Some(session);
            e.protocol = Some(protocol.into());
            e.related_events = group.iter().map(|r| r.event).chain(witnesses).collect();
            sink.emit(&e)?;
        }
        Ok(())
    }
}
