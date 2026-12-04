//! The captured session pipeline documents: a session's summary and its
//! snapshot.
use crate::pipeline::captured::{ApplyReceipt, BoundaryReceipt};
use crate::pipeline::manager::{SessionSnapshot, SessionSummary};
use crate::render::claims;
use pcap_evidence_core::json::{Integer, Json};
use pcap_evidence_core::{sha256, Error, ErrorCode, Result};

impl SessionSummary {
    pub fn json(&self) -> Json {
        claims::object!([
            ("schema", "pcap-evidence.bgp.session-summary.v2".into()),
            ("session", self.session.to_string().into()),
            ("generation", self.generation.json()),
            ("session_events", self.session_events.json()),
            ("rib_events", self.rib_events.json()),
            ("route_entries", self.route_entries.json()),
            ("active_routes", self.active_routes.json()),
            ("unresolved_routes", self.unresolved_routes.json()),
            ("withdrawn_routes", self.withdrawn_routes.json()),
            ("superseded_routes", self.superseded_routes.json()),
            ("stale_routes", self.stale_routes.json()),
            ("rejected_routes", self.rejected_routes.json()),
            ("eor_markers", self.eor_markers.json()),
            ("gaps", self.gaps.json()),
            ("tainted", self.tainted.into()),
            ..claims::SESSION_SUMMARY,
        ])
    }
}

impl SessionSnapshot {
    pub fn json(&self) -> Json {
        claims::object!([
            ("schema", "pcap-evidence.bgp.session-snapshot.v2".into()),
            ("summary", self.summary.json()),
            ("state", self.state.clone()),
            ..claims::SESSION_SNAPSHOT,
        ])
    }
}

/// The `pcap-evidence.bgp.pipeline-receipt.v2` of one record a depth run
/// applied, with the session's summary after it.
pub fn apply_receipt(record_id: &str, receipt: &ApplyReceipt, summary: &SessionSummary) -> Json {
    claims::object!([
        ("schema", "pcap-evidence.bgp.pipeline-receipt.v2".into()),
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
        ..claims::PIPELINE_RECEIPT,
    ])
}

/// The `pcap-evidence.bgp.pipeline-boundary.v2` of one transport boundary a
/// depth run applied, or of its rejection.
pub fn boundary_receipt(record_id: &str, result: Result<BoundaryReceipt>) -> Json {
    match result {
        Ok(receipt) => claims::object!([
            ("schema", "pcap-evidence.bgp.pipeline-boundary.v2".into()),
            ("record_id", record_id.into()),
            ("session_status", receipt.session_status.as_str().into()),
            (
                "rib_status",
                receipt
                    .rib_status
                    .map_or(Json::Null, |status| status.as_str().into()),
            ),
            ("previous_generation", receipt.previous_generation.json()),
            ("generation", receipt.generation.json()),
            ("replayed", receipt.replayed.into()),
            ..claims::PIPELINE_RECEIPT,
        ]),
        Err(error) => claims::object!([
            ("schema", "pcap-evidence.bgp.pipeline-boundary.v2".into()),
            ("record_id", record_id.into()),
            ("status", "rejected".into()),
            ("code", error.code.as_str().into()),
            ("field", error.field.into()),
            ("offset", error.offset.to_string().into()),
            ..claims::PIPELINE_RECEIPT,
        ]),
    }
}

/// The `pcap-evidence.bgp.pipeline-receipt.v2` of a record outside any
/// scoped session.
pub fn unscoped_receipt(record_id: &str) -> Json {
    claims::object!([
        ("schema", "pcap-evidence.bgp.pipeline-receipt.v2".into()),
        ("record_id", record_id.into()),
        ("status", "unscoped".into()),
        ("session", Json::Null),
        ..claims::PIPELINE_RECEIPT,
    ])
}

/// The `pcap-evidence.bgp.pipeline-receipt.v2` of a record the session
/// manager rejected.
pub fn rejected_receipt(record_id: &str, error: &Error) -> Json {
    claims::object!([
        ("schema", "pcap-evidence.bgp.pipeline-receipt.v2".into()),
        ("record_id", record_id.into()),
        ("status", "rejected".into()),
        ("code", error.code.as_str().into()),
        ("field", error.field.into()),
        ("offset", error.offset.to_string().into()),
        ..claims::PIPELINE_RECEIPT,
    ])
}

/// The `pcap-evidence.bgp.route-evidence.v2` outcome of a message that did not
/// decode: limited, incomplete (truncated) or rejected.
pub fn failed_decode(error: &Error) -> Json {
    let status = if error.code == ErrorCode::LimitExceeded {
        "limited"
    } else if error.code == ErrorCode::Truncated {
        "incomplete"
    } else {
        "rejected"
    };
    claims::object!([
        ("schema", crate::wire::SCHEMA.into()),
        ("status", status.into()),
        ("code", error.code.as_str().into()),
        ("field", error.field.into()),
        ("offset", error.offset.to_string().into()),
        ..claims::ROUTE_EVIDENCE,
    ])
}
