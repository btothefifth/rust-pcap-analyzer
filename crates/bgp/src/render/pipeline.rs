//! The captured session pipeline documents: a session's summary and its
//! snapshot.
use crate::pipeline::manager::{SessionSnapshot, SessionSummary};
use crate::render::claims;
use pcap_evidence_core::json::{Integer, Json};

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
