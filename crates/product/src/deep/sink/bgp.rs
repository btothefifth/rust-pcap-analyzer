//! The BGP family of the depth sink: captured BGP messages applied to the
//! session manager and the sealed journal, with the transport boundaries
//! that cut a session's continuity. Kept apart so that it can move to the
//! BGP crate's pipeline as a whole.
use super::{bad, Family, Observed, Shared};
use pcap_evidence_bgp::{
    pipeline::{
        captured::{ApplyReceipt, BoundaryReceipt},
        manager::{CapturedSessionManager, SessionSummary},
    },
    session, store, wire,
};
use pcap_evidence_core::{
    json::{Json, LegacyNumber},
    sha256, Error, ErrorCode, Result,
};
use pcap_evidence_stream::{events::Payload, Event, EventKind};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    path::Path,
};

fn outcome_json(result: Result<Json>) -> Json {
    match result {
        Ok(value) => value,
        Err(e) => super::claims::object(
            [
                ("schema", wire::SCHEMA.into()),
                (
                    "status",
                    if e.code == ErrorCode::LimitExceeded {
                        "limited"
                    } else if e.code == ErrorCode::Truncated {
                        "incomplete"
                    } else {
                        "rejected"
                    }
                    .into(),
                ),
                ("code", e.code.as_str().into()),
                ("field", e.field.into()),
                ("offset", e.offset.to_string().into()),
            ],
            super::claims::BGP_OUTCOME,
        ),
    }
}

pub(super) fn event_record_id(
    event: &Event,
    run_id: &str,
    limits: &super::Limits,
) -> Result<String> {
    let encoded = event.json(run_id, 0)?.encode_bounded(limits.output_bytes)?;
    Ok(format!(
        "event-sha256:{}",
        sha256::hex(&sha256::digest(encoded.as_bytes()))
    ))
}

/// The boundary's kind and the stream's reason for it.
fn event_boundary_reason(event: &Event) -> String {
    let kind = event.kind().as_str();
    match &event.data {
        Payload::StreamGap(gap) => format!("{kind}:{}", gap.reason),
        Payload::StreamConflict(conflict) => format!("{kind}:{}", conflict.policy.as_str()),
        Payload::ProtocolIssue(issue) => format!("{kind}:{}", issue.reason),
        // Plugin-built (open) data: its rendered `reason`, else `policy`.
        _ => {
            let data = event.data_json();
            let Json::Object(fields) = &data else {
                return format!("{kind}:unspecified");
            };
            let detail = ["reason", "policy"]
                .into_iter()
                .find_map(|key| {
                    fields.iter().find_map(|(name, value)| match value {
                        Json::String(value) if *name == key => Some(value.as_str()),
                        _ => None,
                    })
                })
                .unwrap_or("unspecified");
            format!("{kind}:{detail}")
        }
    }
}

// The stream producer names canonical endpoint a as source and b as
// destination in FlowStart.key. These labels do not establish BGP role truth.
fn flow_endpoints(data: &Payload) -> Option<(IpAddr, IpAddr)> {
    match data {
        Payload::FlowStart(start) if start.key.is_tcp() => {
            Some((start.key.a.address, start.key.b.address))
        }
        _ => None,
    }
}

fn apply_json(record_id: &str, receipt: &ApplyReceipt, summary: &SessionSummary) -> Json {
    super::claims::object(
        [
            ("schema", "pcap-evidence.bgp.pipeline-receipt.v1".into()),
            ("record_id", record_id.into()),
            (
                "observation_sha256",
                sha256::hex(&receipt.observation_sha256).into(),
            ),
            ("session_status", receipt.session_status.as_str().into()),
            (
                "rib_status",
                receipt
                    .rib_status
                    .map_or(Json::Null, |status| status.as_str().into()),
            ),
            ("protocol_reset", receipt.protocol_reset.into()),
            ("replayed", receipt.replayed.into()),
            ("state", summary.json()),
        ],
        super::claims::PIPELINE_RECEIPT,
    )
}

fn boundary_json(record_id: &str, result: Result<BoundaryReceipt>) -> Json {
    match result {
        Ok(receipt) => super::claims::object(
            [
                ("schema", "pcap-evidence.bgp.pipeline-boundary.v1".into()),
                ("record_id", record_id.into()),
                ("session_status", receipt.session_status.as_str().into()),
                (
                    "rib_status",
                    receipt
                        .rib_status
                        .map_or(Json::Null, |status| status.as_str().into()),
                ),
                ("previous_generation", receipt.previous_generation.number()),
                ("generation", receipt.generation.number()),
                ("replayed", receipt.replayed.into()),
            ],
            super::claims::PIPELINE_RECEIPT,
        ),
        Err(error) => super::claims::object(
            [
                ("schema", "pcap-evidence.bgp.pipeline-boundary.v1".into()),
                ("record_id", record_id.into()),
                ("status", "rejected".into()),
                ("code", error.code.as_str().into()),
                ("field", error.field.into()),
                ("offset", error.offset.to_string().into()),
            ],
            super::claims::PIPELINE_RECEIPT,
        ),
    }
}

pub(super) struct Bgp {
    pub(super) manager: CapturedSessionManager,
    pub(super) seen: BTreeSet<u64>,
    pub(super) flow_endpoints: BTreeMap<u64, (IpAddr, IpAddr)>,
    pub(super) pending_boundaries: BTreeMap<u64, Vec<(String, String)>>,
    pub(super) pending_count: usize,
    pub(super) pending_overflow: bool,
    pub(super) journal: Option<store::captured::JournalWriter>,
}
impl Bgp {
    pub(super) fn new(namespace: [u8; 32], run_id: String, limits: super::Limits) -> Result<Self> {
        Ok(Self {
            manager: CapturedSessionManager::new(namespace, run_id, limits)?,
            seen: BTreeSet::new(),
            flow_endpoints: BTreeMap::new(),
            pending_boundaries: BTreeMap::new(),
            pending_count: 0,
            pending_overflow: false,
            journal: None,
        })
    }

    pub(super) fn enable_journal(
        &mut self,
        path: &Path,
        disk_budget: u64,
        shared: &Shared,
    ) -> Result<()> {
        if self.journal.is_some() {
            return Err(bad(
                "bgp_journal_state",
                0,
                "BGP journal is already enabled",
            ));
        }
        self.journal = Some(store::captured::JournalWriter::create(
            path,
            shared.run_id.clone(),
            shared.map.namespace(),
            disk_budget,
            shared.limits.clone(),
        )?);
        Ok(())
    }

    pub(super) fn seal(&mut self) -> Result<Option<store::captured::JournalReceipt>> {
        self.journal
            .take()
            .map(store::captured::JournalWriter::seal)
            .transpose()
    }

    pub(super) fn retain_or_apply_boundary(
        &mut self,
        session: u64,
        record_id: String,
        reason: String,
        limits: &super::Limits,
    ) -> Option<Result<BoundaryReceipt>> {
        if self.seen.contains(&session) {
            return Some(self.manager.observe_gap(session, record_id, reason));
        }
        if self.pending_count >= limits.elements
            || (!self.pending_boundaries.contains_key(&session)
                && self.pending_boundaries.len() >= limits.elements)
        {
            self.pending_overflow = true;
            return None;
        }
        self.pending_boundaries
            .entry(session)
            .or_default()
            .push((record_id, reason));
        self.pending_count += 1;
        None
    }
    pub(super) fn prepare_session(&mut self, session: u64, record_id: &str) -> Result<()> {
        if self.pending_overflow {
            let boundary_id = format!("{record_id}:preclassification-boundary-overflow");
            let reason = "preclassification_boundary_retention_exceeded";
            self.manager
                .observe_gap(session, boundary_id, reason.into())?;
        }
        if let Some(boundaries) = self.pending_boundaries.remove(&session) {
            self.pending_count = self.pending_count.saturating_sub(boundaries.len());
            for (boundary_id, reason) in boundaries {
                self.manager.observe_gap(session, boundary_id, reason)?;
            }
        }
        Ok(())
    }
    fn journal_preparation(&mut self, session: u64, record_id: &str) -> Result<()> {
        let Some(journal) = self.journal.as_mut() else {
            return Ok(());
        };
        if self.pending_overflow {
            journal.gap(
                session,
                &format!("{record_id}:preclassification-boundary-overflow"),
                "preclassification_boundary_retention_exceeded",
            )?;
        }
        if let Some(boundaries) = self.pending_boundaries.get(&session) {
            for (boundary_id, reason) in boundaries {
                journal.gap(session, boundary_id, reason)?;
            }
        }
        Ok(())
    }
    fn remove_pending_session(&mut self, session: u64) {
        if let Some(boundaries) = self.pending_boundaries.remove(&session) {
            self.pending_count = self.pending_count.saturating_sub(boundaries.len());
        }
    }

    /// A scoped BGP framing issue means the stream decoder omitted source
    /// bytes. It carries the same continuity consequence as a transport
    /// gap, without manufacturing a withdrawal or successor generation.
    fn boundary(&mut self, e: &Event, id: u64, own: &mut Event, shared: &Shared) -> Result<()> {
        let record_id = event_record_id(e, &shared.run_id, &shared.limits)?;
        let reason = event_boundary_reason(e);
        if self.seen.contains(&id) {
            if let Some(journal) = self.journal.as_mut() {
                journal.gap(id, &record_id, &reason)?;
            }
        }
        let result = self.retain_or_apply_boundary(id, record_id.clone(), reason, &shared.limits);
        if let Some(result) = result {
            let receipt = result?;
            super::set(
                own,
                "depth_bgp_boundary",
                boundary_json(&record_id, Ok(receipt)),
            )?;
        }
        Ok(())
    }

    fn flow_end(&mut self, id: u64, own: &mut Event) -> Result<()> {
        self.flow_endpoints.remove(&id);
        self.remove_pending_session(id);
        let was_bgp = self.seen.remove(&id);
        if was_bgp {
            if let Some(journal) = self.journal.as_mut() {
                journal.end_session(id)?;
            }
        }
        if let Some(summary) = self.manager.end_session(id) {
            if was_bgp {
                super::set(own, "depth_bgp_session_summary", summary.json())?;
            }
        }
        Ok(())
    }

    fn window_closed(&mut self, own: &mut Event) -> Result<()> {
        self.flow_endpoints.clear();
        self.pending_boundaries.clear();
        self.pending_count = 0;
        self.pending_overflow = false;
        if self.manager.active_sessions() != 0 {
            if let Some(journal) = self.journal.as_mut() {
                journal.clear()?;
            }
        }
        let abandoned: Vec<_> = self
            .manager
            .clear()
            .into_iter()
            .filter(|summary| self.seen.contains(&summary.session))
            .map(|summary| summary.json())
            .collect();
        self.seen.clear();
        if !abandoned.is_empty() {
            super::set(own, "depth_bgp_unclosed_sessions", Json::Array(abandoned))?;
        }
        Ok(())
    }

    fn message(&mut self, e: &Event, own: &mut Event, shared: &mut Shared) -> Result<()> {
        let raw = shared.map.materialize(&e.evidence, &shared.limits)?;
        let record_id = event_record_id(e, &shared.run_id, &shared.limits)?;
        let endpoints = e.session.and_then(|id| self.flow_endpoints.get(&id));
        let (peer, local) = match (e.direction, endpoints) {
            (Some(0), Some((a, b))) => (Some(a.to_string()), Some(b.to_string())),
            (Some(1), Some((a, b))) => (Some(b.to_string()), Some(a.to_string())),
            _ => (None, None),
        };
        let observed_at_ns = shared.map.observed_at_ns(&raw)?;
        super::set(
            own,
            "depth_bgp_capture_metadata",
            Json::object([
                ("time_basis", "latest_contributing_capture_frame".into()),
                ("time_available", observed_at_ns.is_some().into()),
                ("clock_calibration", "unknown".into()),
                ("clock_uncertainty_ns", Json::Null),
                (
                    "endpoint_basis",
                    "flow_start_canonical_ip_pair_and_direction".into(),
                ),
                ("endpoints_available", peer.is_some().into()),
                (
                    "endpoint_unavailable_reason",
                    if peer.is_some() {
                        Json::Null
                    } else if !matches!(e.direction, Some(0 | 1)) {
                        "direction_missing_or_unknown".into()
                    } else {
                        "flow_start_missing_invalid_or_not_retained".into()
                    },
                ),
            ]),
        )?;
        let metadata = wire::PcapMetadata {
            source_id: shared.run_id.clone(),
            record_id: record_id.clone(),
            observed_at_ns,
            session: e.session,
            direction: e.direction,
            peer,
            local,
        };
        let Some(id) = e.session else {
            let mut state = session::layout::SessionState::default();
            let result = session::decode::decode_pcap(&raw, metadata, &mut state, &shared.limits);
            super::set(own, "depth_bgp", outcome_json(result))?;
            return super::set(
                own,
                "depth_bgp_pipeline",
                super::claims::object(
                    [
                        ("schema", "pcap-evidence.bgp.pipeline-receipt.v1".into()),
                        ("record_id", record_id.into()),
                        ("status", "unscoped".into()),
                        ("session", Json::Null),
                    ],
                    super::claims::PIPELINE_RECEIPT,
                ),
            );
        };
        let first_bgp_message = self.seen.insert(id);
        if first_bgp_message {
            self.journal_preparation(id, &record_id)?;
        }
        if let Some(journal) = self.journal.as_mut() {
            journal.message(id, &raw, &metadata)?;
        }
        // Preparation is boundary admission, not malformed wire
        // evidence. Any failure must stop publication.
        if first_bgp_message {
            self.prepare_session(id, &record_id)?;
        }
        match self.manager.apply_message(id, &raw, metadata) {
            Ok(receipt) => {
                let summary = self
                    .manager
                    .summary(id)
                    .ok_or_else(|| Error::limit("bgp_manager_summary_invariant"))?;
                super::set(own, "depth_bgp", receipt.normalized.clone())?;
                super::set(
                    own,
                    "depth_bgp_pipeline",
                    apply_json(&record_id, &receipt, &summary),
                )?;
            }
            Err(error) if error.code == ErrorCode::LimitExceeded => return Err(error),
            Err(error) => {
                // The raw MESSAGE is already the journal carrier.
                // Replay derives one gap from its rejection; adding
                // a GAP record here would count the omission twice.
                let boundary_id = format!("{record_id}:rejected-message");
                let receipt = self.manager.observe_gap(
                    id,
                    boundary_id.clone(),
                    "sealed_source_message_rejected".into(),
                )?;
                super::set(
                    own,
                    "depth_bgp_boundary",
                    boundary_json(&boundary_id, Ok(receipt)),
                )?;
                super::set(own, "depth_bgp", outcome_json(Err(error.clone())))?;
                super::set(
                    own,
                    "depth_bgp_pipeline",
                    super::claims::object(
                        [
                            ("schema", "pcap-evidence.bgp.pipeline-receipt.v1".into()),
                            ("record_id", record_id.into()),
                            ("status", "rejected".into()),
                            ("code", error.code.as_str().into()),
                            ("field", error.field.into()),
                            ("offset", error.offset.to_string().into()),
                        ],
                        super::claims::PIPELINE_RECEIPT,
                    ),
                )?;
            }
        }
        Ok(())
    }
}
impl Family for Bgp {
    fn observe(&mut self, seen: &Observed<'_>, own: &mut Event, shared: &mut Shared) -> Result<()> {
        let e = seen.event;
        if seen.kind() == EventKind::FlowStart {
            if let Some(id) = e.session {
                self.flow_endpoints.remove(&id);
                if self.flow_endpoints.len() < shared.limits.elements {
                    if let Some(endpoints) = flow_endpoints(&e.data) {
                        self.flow_endpoints.insert(id, endpoints);
                    }
                }
            }
        }
        let bgp_issue = seen.kind() == EventKind::ProtocolIssue && seen.protocol() == "bgp";
        let boundary = seen
            .transport_boundary()
            .or(bgp_issue.then_some(e.session).flatten());
        if let Some(id) = boundary {
            self.boundary(e, id, own, shared)?;
        }
        if let Some(id) = seen.flow_end() {
            self.flow_end(id, own)?;
        }
        if seen.window_closed() {
            self.window_closed(own)?;
        }
        if seen.spans_of("bgp") {
            self.message(e, own, shared)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_evidence_stream::{
        events::{IssueDetail, ProtocolIssue, StreamGap},
        EvidenceStatus,
    };

    /// A failed BGP decode renders its outcome with the table's claims, each
    /// `false` (no golden case reaches this renderer).
    #[test]
    fn a_failed_bgp_outcome_states_its_claims_from_the_table() {
        for (error, status) in [
            (pcap_evidence_core::Error::limit("bgp_message"), "limited"),
            (
                pcap_evidence_core::Error::new(ErrorCode::ProtocolFraming, 3, "bgp_marker", "x"),
                "rejected",
            ),
        ] {
            let text = outcome_json(Err(error)).encode();
            assert!(text.contains(&format!("\"status\":\"{status}\"")), "{text}");
            assert!(
                text.ends_with(
                    "\"endpoint_state_established\":false,\"causality_established\":false}"
                ),
                "{text}"
            );
        }
    }

    /// A boundary's journalled reason is the data's own, typed or open.
    #[test]
    fn boundary_reasons_come_from_typed_and_open_data() {
        let typed = Event::new(
            EvidenceStatus::Incomplete,
            ProtocolIssue {
                reason: "typed_reason".into(),
                detail: IssueDetail::Fields(Vec::new()),
            },
        );
        assert_eq!(event_boundary_reason(&typed), "protocol.issue:typed_reason");
        let gap = Event::new(EvidenceStatus::Incomplete, StreamGap { reason: "missing" });
        assert_eq!(event_boundary_reason(&gap), "stream.gap:missing");
        let open = Event::open(
            EventKind::ProtocolIssue,
            EvidenceStatus::Incomplete,
            Json::object([("reason", "custom_bgp_framing_reason".into())]),
        );
        assert_eq!(
            event_boundary_reason(&open),
            "protocol.issue:custom_bgp_framing_reason"
        );
        let policy = Event::open(
            EventKind::StreamConflict,
            EvidenceStatus::Incomplete,
            Json::object([("policy", "first".into())]),
        );
        assert_eq!(event_boundary_reason(&policy), "stream.conflict:first");
        let bare = Event::open(
            EventKind::ProtocolIssue,
            EvidenceStatus::Incomplete,
            Json::Null,
        );
        assert_eq!(event_boundary_reason(&bare), "protocol.issue:unspecified");
    }
}
