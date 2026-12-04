//! The captured-session journal documents: its receipt, the replay, and the
//! `captured-source-event` record of a journal boundary.
use crate::pipeline::manager::SessionSnapshot;
use crate::render::claims;
use crate::store::captured::{
    CapturedSourceEvent, JournalReceipt, ReplayArchive, REPLAY_SCHEMA, SCHEMA,
};
use pcap_evidence_core::json::Integer;
use pcap_evidence_core::{json::Json, provenance::span_json, sha256};

impl JournalReceipt {
    pub fn json(&self) -> Json {
        claims::object!([
            ("schema", SCHEMA.into()),
            ("source_id", self.source_id.clone().into()),
            (
                "capture_namespace_sha256",
                sha256::hex(&self.capture_namespace).into(),
            ),
            ("records", self.records.to_string().into()),
            ("terminal_sha256", sha256::hex(&self.terminal_sha256).into()),
            ("sealed", true.into()),
            ..claims::SOURCE_JOURNAL,
        ])
    }
}

impl CapturedSourceEvent {
    pub fn json(&self) -> Json {
        let mut value = claims::object!([
            (
                "schema",
                if self.continuity.is_some() {
                    "pcap-evidence.bgp.captured-source-event.v6"
                } else {
                    "pcap-evidence.bgp.captured-source-event.v5"
                }
                .into(),
            ),
            ("event_kind", self.kind.name().into()),
            ("source_record_index", self.source_record_index.json()),
            (
                "journal_record_sha256",
                sha256::hex(&self.journal_record_sha256).into(),
            ),
            ("source_start", self.source_start.json()),
            ("source_end", self.source_end.json()),
            (
                "scopes",
                Json::array(self.scopes.iter().map(|scope| {
                    Json::object([
                        ("session", scope.session.to_string().into()),
                        ("captured_lifecycle", scope.lifecycle.json()),
                        ("generation", scope.generation.map_or(Json::Null, Json::int)),
                    ])
                })),
            ),
            (
                "record_id",
                self.record_id.clone().map_or(Json::Null, Json::from),
            ),
            ("cause", self.cause.clone().map_or(Json::Null, Json::from)),
            (
                "metadata",
                self.metadata.as_ref().map_or(Json::Null, |m| {
                    Json::object([
                        ("source_id", m.source_id.clone().into()),
                        ("record_id", m.record_id.clone().into()),
                        ("direction", m.direction.map_or(Json::Null, Json::from)),
                        ("peer", m.peer.clone().map_or(Json::Null, Json::from)),
                        ("local", m.local.clone().map_or(Json::Null, Json::from)),
                        (
                            "observed_at_ns",
                            m.observed_at_ns
                                .map_or(Json::Null, |v| v.to_string().into()),
                        ),
                    ])
                }),
            ),
            (
                "spans",
                // The v2 span; every span's capture is the journal's
                // namespace (checked on write and on read), so it is not
                // repeated per span.
                Json::array(self.packet_spans.iter().map(span_json)),
            ),
            ..claims::CAPTURED_SOURCE_EVENT,
            ("route_action_created", false.into()),
        ]);
        if let (Json::Object(fields), Some(c)) = (&mut value, &self.continuity) {
            fields.push((
                "decoded_continuity",
                Json::object([
                    ("observation_index", c.observation_index.json()),
                    (
                        "observation_sha256",
                        sha256::hex(&c.observation_sha256).into(),
                    ),
                    ("decision", c.decision.json()),
                ]),
            ));
        }
        value
    }
}

impl ReplayArchive {
    pub fn json(&self) -> Json {
        claims::object!([
            ("schema", REPLAY_SCHEMA.into()),
            ("journal", self.receipt.json()),
            ("messages", self.messages.to_string().into()),
            ("boundaries", self.boundaries.to_string().into()),
            ("rejected_records", self.rejected_records.to_string().into()),
            (
                "sessions",
                Json::array(self.sessions.iter().map(SessionSnapshot::json)),
            ),
            ("fresh_process_reduction", true.into()),
            ..claims::JOURNAL_REPLAY,
        ])
    }
}
