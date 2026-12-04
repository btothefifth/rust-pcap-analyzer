//! The replay documents of a caller-adapted imported feed: the feed and its
//! declaration, the replay receipt, and the association receipt.
use crate::analysis::association::{Coverage, RouteBatch, RouteContext};
use crate::analysis::replay::{
    completion_name, coverage_name, digest, Completion, Cursor, FeedRecord, FeedReplay,
    RecordWitness, ReplayReceipt, ASSOCIATION_RECEIPT_SCHEMA, FEED_SCHEMA, RECEIPT_SCHEMA,
};
use crate::render::claims;
use pcap_evidence_core::json::Json;

impl Cursor {
    pub(crate) fn json(&self) -> Json {
        Json::object([
            ("feed_sha256", self.feed_sha256.clone().into()),
            ("next_ordinal", self.next_ordinal.to_string().into()),
            ("prefix_sha256", self.prefix_sha256.clone().into()),
        ])
    }
}

impl RecordWitness {
    pub(crate) fn json(&self) -> Json {
        Json::object([
            ("record", self.original.value.clone()),
            (
                "state_observation",
                self.state_observation.to_string().into(),
            ),
            ("conflict", (!self.alternatives.is_empty()).into()),
            (
                "alternatives",
                Json::array(self.alternatives.iter().map(|r| r.value.clone())),
            ),
        ])
    }
}

/// The `pcap-evidence.bgp.replay-feed.v2` document of one page of records.
pub(crate) fn replay_feed(
    context: Json,
    previous: &Cursor,
    completion: Completion,
    records: &[FeedRecord],
) -> Json {
    Json::object([
        ("schema", FEED_SCHEMA.into()),
        ("context", context),
        ("previous", previous.json()),
        ("completion", completion_name(completion).into()),
        (
            "records",
            Json::array(records.iter().map(|r| r.value.clone())),
        ),
    ])
}

/// The feed declaration a replay's first cursor commits to: the
/// `pcap-evidence.bgp.replay-feed.v2` document of its context alone.
pub(crate) fn replay_feed_declaration(context: Json) -> Json {
    Json::object([("schema", FEED_SCHEMA.into()), ("context", context)])
}

/// The `pcap-evidence.bgp.replay-receipt.v2` document of a replay's state.
pub(crate) fn replay_receipt(replay: &FeedReplay, context: Json) -> Json {
    claims::object!([
        ("schema", RECEIPT_SCHEMA.into()),
        ("feed_schema", FEED_SCHEMA.into()),
        ("context", context),
        ("next", replay.cursor().json()),
        ("completion", completion_name(replay.completion).into()),
        ("quarantined", replay.quarantined.into()),
        (
            "current_generation",
            if replay.quarantined {
                Json::Null
            } else {
                replay.generation.to_string().into()
            },
        ),
        (
            "effective_coverage",
            coverage_name(replay.effective_coverage()).into(),
        ),
        (
            "records",
            Json::array(replay.records.iter().map(RecordWitness::json)),
        ),
        (
            "candidate_state_sha256",
            if replay.quarantined {
                Json::Null
            } else {
                digest(replay.state.encode().as_bytes()).into()
            },
        ),
        ("candidate_state_available", (!replay.quarantined).into()),
        (
            "issues",
            Json::array(
                [
                    "replay_is_candidate_evidence_not_endpoint_state",
                    "input_order_is_evidence_order_not_clock_or_causal_order",
                    "source_adapter_and_source_verification_are_caller_responsibilities",
                    "final_means_declared_sequence_end_not_complete_route_coverage",
                    "prefix_commitment_is_integrity_not_authority_or_conflict_resolution",
                ]
                .into_iter()
                .map(Json::from),
            ),
        ),
        ..claims::REPLAY_RECEIPT,
    ])
}

/// The `pcap-evidence.bgp.replay-association.v2` document binding an
/// association snapshot to a replay receipt.
pub(crate) fn replay_association(
    receipt: &ReplayReceipt,
    routes: &RouteBatch,
    coverage: Coverage,
    context: &RouteContext,
) -> Json {
    claims::object!([
        ("schema", ASSOCIATION_RECEIPT_SCHEMA.into()),
        ("replay_receipt", receipt.value.clone()),
        (
            "replay_receipt_sha256",
            digest(receipt.encoded.as_bytes()).into(),
        ),
        (
            "candidate_state_sha256",
            routes.snapshot_sha256().map_or(Json::Null, Json::from),
        ),
        ("effective_coverage", coverage_name(coverage).into()),
        (
            "namespace",
            context.namespace.clone().map_or(Json::Null, Json::from),
        ),
        (
            "flow_id",
            context.flow_id.clone().map_or(Json::Null, Json::from),
        ),
        ..claims::REPLAY_ASSOCIATION,
    ])
}
