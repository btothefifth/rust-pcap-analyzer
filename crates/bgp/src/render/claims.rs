//! The fixed claims of every BGP output object: the members in which a
//! document states what this tool does not establish (endpoint state, source
//! authentication, causality, route installation and the like).
//!
//! Each table names the schemas that carry the object, the object within them
//! and its claim members in output order with their fixed values. Renderers
//! insert the members from the table at the position the table's object has
//! always had them; nothing else writes these keys. Readers of stored or
//! caller-supplied documents take the values they refuse to see contradicted
//! from the same tables.
//!
//! Every value is `false`. A table never grants a claim; changing one is a
//! change of evidence semantics (`docs/adr/0001-evidence-policy.md`)
//! and of output bytes.
use pcap_evidence_core::json::Json;

/// One object kind's claims, in output order.
#[derive(Debug)]
pub(crate) struct Claims {
    /// The schemas whose documents carry this object: its own schema when it
    /// has one, otherwise the schema of the document it is rendered in. One
    /// renderer may serve several schema versions. Read by the tests that
    /// hold the goldens to the table.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) schemas: &'static [&'static str],
    /// The object within those documents.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) object: &'static str,
    /// Claim keys and their fixed values, in output order.
    pub(crate) fields: &'static [(&'static str, bool)],
}

impl Claims {
    /// The claims as object members, in output order.
    pub(crate) fn members(&self) -> impl Iterator<Item = (&'static str, Json)> {
        let fields: &'static [(&'static str, bool)] = self.fields;
        fields.iter().map(|&(key, value)| (key, Json::Bool(value)))
    }

    /// The fixed value of `key`, or `None` when this object makes no such claim.
    pub(crate) fn value(&self, key: &str) -> Option<bool> {
        self.fields
            .iter()
            .find(|(name, _)| *name == key)
            .map(|&(_, value)| value)
    }
}

/// The fixed value of `key` in the first of `tables` that claims it.
pub(crate) fn value_in(tables: &[&Claims], key: &str) -> Option<bool> {
    tables.iter().find_map(|table| table.value(key))
}

/// An empty member list for [`members!`], which pushes each member in turn
/// because a `..TABLE` spread cannot sit inside `vec![]`.
#[doc(hidden)]
pub(crate) fn empty() -> Vec<(&'static str, Json)> {
    Vec::new()
}

/// An object's members in order, as `Json::object` takes them, in which
/// `..TABLE` stands for a claims table's members at that position:
///
/// ```ignore
/// claims::members!([("schema", SCHEMA.into()), ..claims::SOURCE_JOURNAL])
/// ```
macro_rules! members {
    ([$($members:tt)*]) => {{
        let mut fields = $crate::render::claims::empty();
        $crate::render::claims::members!(@member fields; $($members)*);
        fields
    }};
    (@member $fields:ident;) => {};
    (@member $fields:ident; ..$claims:path $(, $($rest:tt)*)?) => {
        $fields.extend($claims.members());
        $crate::render::claims::members!(@member $fields; $($($rest)*)?);
    };
    (@member $fields:ident; $member:expr $(, $($rest:tt)*)?) => {
        $fields.push($member);
        $crate::render::claims::members!(@member $fields; $($($rest)*)?);
    };
}
pub(crate) use members;

/// `Json::object([...])` with [`members!`]'s `..TABLE`.
macro_rules! object {
    ([$($members:tt)*]) => {
        ::pcap_evidence_core::json::Json::Object($crate::render::claims::members!([$($members)*]))
    };
}
pub(crate) use object;

macro_rules! claims {
    ($(#[$doc:meta])* $name:ident, [$($schema:expr),+ $(,)?], $object:literal, [$($key:literal),+ $(,)?]) => {
        $(#[$doc])*
        pub(crate) static $name: Claims = Claims {
            schemas: &[$($schema),+],
            object: $object,
            fields: &[$(($key, false)),+],
        };
    };
}

// pcap-evidence.bgp.route-evidence.v2 (`render::route_evidence_v2`).
claims!(
    /// Every route-evidence document: captured messages, imported updates and
    /// imported generation boundaries.
    ROUTE_EVIDENCE,
    [
        "pcap-evidence.bgp.route-evidence.v2",
        "pcap-evidence.bgp.route-evidence.v3",
    ],
    "document",
    ["endpoint_state_established", "causality_established"]
);
claims!(
    /// The further claims of a document decoded from a captured message
    /// (`session::decode`); the document is canonicalized afterwards.
    CAPTURED_ROUTE_EVIDENCE,
    ["pcap-evidence.bgp.route-evidence.v2"],
    "captured message document",
    [
        "rib_established",
        "best_path_selected",
        "reachability_established",
        "attack_established",
        "source_authority_established",
        "normative_conformance_certified",
        "negotiation_established",
    ]
);
claims!(
    /// An OPEN message's detail (`wire::producer`), also inside OPEN witnesses.
    OPEN_DETAIL,
    [
        "pcap-evidence.bgp.route-evidence.v2",
        "pcap-evidence.bgp.producer-context.v2",
    ],
    "message_detail of an OPEN",
    ["negotiation_established"]
);
claims!(
    /// An OPEN witness retained as layout context (`wire::producer`).
    OPEN_WITNESS,
    [
        "pcap-evidence.bgp.route-evidence.v2",
        "pcap-evidence.bgp.producer-context.v2",
    ],
    "OPEN witness",
    ["wire_source_authentication_established"]
);
claims!(
    /// The alternatives of an AS_PATH whose ASN width is unknown (`wire::producer`).
    AS_PATH_INTERPRETATIONS,
    [
        "pcap-evidence.bgp.route-evidence.v2",
        "pcap-evidence.bgp.route-evidence.v3",
    ],
    "AS_PATH interpretations",
    ["width_established"]
);

// pcap-evidence.bgp.producer-context.v2 (`render::session`).
claims!(
    PRODUCER_CONTEXT,
    ["pcap-evidence.bgp.producer-context.v2"],
    "document",
    [
        "negotiation_established",
        "endpoint_state_established",
        "source_authority_established",
        "causality_established",
    ]
);

// pcap-evidence.bgp.candidate-state.v2 (`render::candidate_state_v1`).
claims!(
    CANDIDATE_STATE,
    ["pcap-evidence.bgp.candidate-state.v2"],
    "document",
    [
        "endpoint_state_established",
        "rib_established",
        "best_path_selected",
        "causality_established",
        "source_authority_established",
        "reachability_established",
        "normative_conformance_certified",
    ]
);

// pcap-evidence.bgp.import-context.v1 (`model::source`).
claims!(
    IMPORT_CONTEXT,
    ["pcap-evidence.bgp.import-context.v1"],
    "document",
    ["wire_verified", "source_authenticated"]
);
claims!(
    IMPORT_CLOCK,
    ["pcap-evidence.bgp.import-context.v1"],
    "clock",
    ["ordering_established"]
);

// Captured session manager (`render::pipeline`, `pipeline::manager`).
claims!(
    SESSION_SUMMARY,
    ["pcap-evidence.bgp.session-summary.v2"],
    "document",
    ["endpoint_rib_claimed"]
);
claims!(
    /// The depth sink's per-record receipt and transport boundary
    /// (`render::pipeline`), in every variant.
    PIPELINE_RECEIPT,
    [
        "pcap-evidence.bgp.pipeline-receipt.v2",
        "pcap-evidence.bgp.pipeline-boundary.v2"
    ],
    "document",
    ["endpoint_state_claimed"]
);
claims!(
    SESSION_SNAPSHOT,
    ["pcap-evidence.bgp.session-snapshot.v2"],
    "document",
    ["endpoint_state_claimed"]
);
claims!(
    SESSION_STATE,
    ["pcap-evidence.bgp.session-snapshot.v2"],
    "state",
    ["endpoint_rib_claimed"]
);

// Captured source journal (`render::store::captured`, `render::store::open`).
claims!(
    SOURCE_JOURNAL,
    ["pcap-evidence.bgp.source-journal.v1"],
    "document",
    ["endpoint_state_claimed"]
);
claims!(
    CAPTURED_SOURCE_EVENT,
    [
        "pcap-evidence.bgp.captured-source-event.v5",
        "pcap-evidence.bgp.captured-source-event.v6",
    ],
    "document",
    ["source_authenticated"]
);
claims!(
    JOURNAL_REPLAY,
    ["pcap-evidence.bgp.journal-replay.v2"],
    "document",
    ["endpoint_state_claimed"]
);
claims!(
    SESSION_QUERY,
    ["pcap-evidence.bgp.session-query.v2"],
    "document",
    ["endpoint_state_claimed"]
);

// pcap-evidence.bgp.adj-rib-in-candidate.v1 (`render::store::rib`).
claims!(
    ADJ_RIB_IN,
    ["pcap-evidence.bgp.adj-rib-in-candidate.v1"],
    "document",
    [
        "source_authenticated",
        "endpoint_state_claimed",
        "installed_routes_established",
        "reachability_established",
    ]
);

// MRT (`render::store::mrt`, `render::store::mrt_stream`, `render::import`,
// `import::mrt`).
claims!(
    MRT_SOURCE_STORE,
    ["pcap-evidence.bgp.mrt-source-store.v1"],
    "document",
    ["source_authenticated", "endpoint_state_claimed"]
);
claims!(
    MRT_REPLAY,
    ["pcap-evidence.bgp.mrt-replay.v6"],
    "document",
    ["source_authenticated", "endpoint_state_claimed"]
);
claims!(
    COLLECTOR_CANDIDATE,
    ["pcap-evidence.bgp.collector-candidate.v2"],
    "document",
    ["adj_rib_in_established", "endpoint_state_claimed"]
);
claims!(
    BGP4MP_CANDIDATE,
    ["pcap-evidence.bgp.bgp4mp-candidate.v2"],
    "document",
    ["adj_rib_in_established", "endpoint_state_claimed"]
);
claims!(
    IMPORTED_SESSION_QUERY,
    ["pcap-evidence.bgp.imported-session-query.v5"],
    "document",
    ["endpoint_state_claimed"]
);
claims!(
    MRT_SESSION_EVENT,
    ["pcap-evidence.bgp.mrt-session-event.v2"],
    "document",
    ["source_authenticated", "endpoint_state_claimed"]
);
claims!(
    MRT_OPEN_DETAIL,
    ["pcap-evidence.bgp.mrt-session-event.v2"],
    "detail of an OPEN",
    ["negotiation_established"]
);
claims!(
    MRT_ROUTE_REFRESH_DETAIL,
    ["pcap-evidence.bgp.mrt-session-event.v2"],
    "detail of a ROUTE-REFRESH",
    ["negotiation_established", "endpoint_processing_claimed"]
);
claims!(
    /// The source evidence of a BGP4MP message, inside its OPEN witness.
    MRT_MESSAGE_EVIDENCE,
    ["pcap-evidence.bgp.mrt-session-event.v2"],
    "BGP4MP message evidence",
    ["source_authenticated", "endpoint_state_claimed"]
);
claims!(
    MRT_STREAM_RECEIPT,
    ["pcap-evidence.bgp.mrt-stream-receipt.v3"],
    "document",
    ["source_authenticated", "endpoint_state_claimed"]
);
claims!(
    MRT_STREAM_EVENT,
    ["pcap-evidence.bgp.mrt-stream-event.v2"],
    "document",
    ["source_authenticated", "endpoint_state_claimed"]
);
claims!(
    MRT_IMPORT_RECEIPT,
    ["pcap-evidence.bgp.mrt-import-receipt.v2"],
    "document",
    ["source_authenticated", "endpoint_state_claimed"]
);

// BMP (`render::store::bmp`, `render::import`, `import::bmp`).
claims!(
    BMP_SOURCE_STORE,
    ["pcap-evidence.bgp.bmp-source-store.v2"],
    "document",
    ["source_authenticated"]
);
claims!(
    BMP_REPLAY,
    ["pcap-evidence.bgp.bmp-replay.v2"],
    "document",
    ["source_authenticated", "endpoint_state_claimed"]
);
claims!(
    BMP_CANDIDATE_QUERY,
    ["pcap-evidence.bgp.bmp-candidate-query.v2"],
    "document",
    ["source_authenticated", "endpoint_state_claimed"]
);
claims!(
    BMP_EVENT,
    ["pcap-evidence.bgp.bmp-event.v2"],
    "document",
    ["endpoint_state_established"]
);
claims!(
    BMP_PEER_UP_DETAIL,
    ["pcap-evidence.bgp.bmp-event.v2"],
    "detail of a peer up",
    ["negotiation_established"]
);
claims!(
    BMP_PEER_DOWN_DETAIL,
    ["pcap-evidence.bgp.bmp-event.v2"],
    "detail of a peer down",
    ["endpoint_down_established"]
);
claims!(
    BMP_UPDATE_DETAIL,
    ["pcap-evidence.bgp.bmp-event.v2"],
    "detail of a route monitoring UPDATE",
    ["negotiation_established"]
);
claims!(
    BMP_IMPORT_RECEIPT,
    ["pcap-evidence.bgp.bmp-import-receipt.v2"],
    "document",
    ["source_authenticated", "endpoint_state_claimed"]
);

// Persisted stores (`persisted`, `render::persisted`).
claims!(
    /// A verified store's reference, embedded in every persisted result.
    STORE_REFERENCE,
    [
        "pcap-evidence.bgp.persisted-query.v3",
        "pcap-evidence.bgp.persisted-query.v4",
        "pcap-evidence.bgp.persisted-policy-result.v5",
        "pcap-evidence.bgp.persisted-policy-result.v6",
        "pcap-evidence.bgp.persisted-association.v3",
        "pcap-evidence.bgp.persisted-association.v4",
        "pcap-evidence.bgp.expectations.v3",
        "pcap-evidence.bgp.changes.v3",
        "pcap-evidence.bgp.association.v7",
        "pcap-evidence.association-input.v4",
        "pcap-evidence.association-input.v3",
    ],
    "store reference",
    ["source_authenticated"]
);
claims!(
    ROUTE_ROW,
    [
        "pcap-evidence.bgp.persisted-query.v3",
        "pcap-evidence.bgp.persisted-query.v4",
        "pcap-evidence.bgp.persisted-policy-result.v5",
        "pcap-evidence.bgp.persisted-policy-result.v6",
    ],
    "route row",
    ["source_authenticated", "endpoint_state_claimed"]
);
claims!(
    PERSISTED_QUERY,
    [
        "pcap-evidence.bgp.persisted-query.v3",
        "pcap-evidence.bgp.persisted-query.v4",
    ],
    "document",
    ["endpoint_state_claimed"]
);
claims!(
    OBSERVATION_MATCH,
    ["pcap-evidence.bgp.persisted-query.v4"],
    "observation match",
    ["native_version_claimed"]
);
// pcap-evidence.bgp.policy-result.v2 (`render::analysis::policy`): two tables, since
// the document's members are in key order and these claims are not adjacent.
claims!(
    POLICY_RESULT_ENDPOINT,
    ["pcap-evidence.bgp.policy-result.v2"],
    "document",
    ["endpoint_rib_established"]
);
claims!(
    POLICY_RESULT_PROPAGATION,
    ["pcap-evidence.bgp.policy-result.v2"],
    "document",
    ["propagated_route_established"]
);
claims!(
    PERSISTED_POLICY_RESULT,
    [
        "pcap-evidence.bgp.persisted-policy-result.v5",
        "pcap-evidence.bgp.persisted-policy-result.v6",
    ],
    "document",
    ["endpoint_state_claimed"]
);
claims!(
    PERSISTED_ASSOCIATION,
    [
        "pcap-evidence.bgp.persisted-association.v3",
        "pcap-evidence.bgp.persisted-association.v4",
    ],
    "document",
    ["endpoint_state_claimed"]
);
claims!(
    EVIDENCE_MANIFEST,
    [
        "pcap-evidence.bgp.evidence-manifest.v1",
        "pcap-evidence.bgp.evidence-manifest.v2",
    ],
    "document",
    ["source_authenticated", "endpoint_state_claimed"]
);
claims!(
    EVIDENCE_ROW,
    [
        "pcap-evidence.bgp.evidence-row.v3",
        "pcap-evidence.bgp.evidence-row.v4",
        "pcap-evidence.bgp.evidence-row.v5",
    ],
    "document",
    ["certain_occurrence_time_claimed"]
);
claims!(
    EVIDENCE_WINDOW,
    [
        "pcap-evidence.bgp.evidence-manifest.v1",
        "pcap-evidence.bgp.evidence-manifest.v2",
    ],
    "window",
    ["certain_occurrence_time_claimed"]
);
claims!(
    EXPECTATIONS,
    ["pcap-evidence.bgp.expectations.v3"],
    "document",
    [
        "source_authenticated",
        "endpoint_state_claimed",
        "route_installation_claimed",
    ]
);
claims!(
    CHANGES,
    ["pcap-evidence.bgp.changes.v3"],
    "document",
    [
        "source_authenticated",
        "endpoint_state_claimed",
        "route_installation_claimed",
    ]
);

// Offline analysis (`render::analysis`, `analysis::replay`, `analysis::association`).
claims!(
    REPLAY_RECEIPT,
    ["pcap-evidence.bgp.replay-receipt.v2"],
    "document",
    [
        "endpoint_state_established",
        "rib_established",
        "best_path_selected",
        "reachability_established",
        "attack_established",
        "causality_established",
        "source_authority_established",
        "source_verified",
        "normative_conformance_certified",
    ]
);
claims!(
    REPLAY_ASSOCIATION,
    ["pcap-evidence.bgp.replay-association.v2"],
    "document",
    [
        "namespace_equivalence_established",
        "causality_established",
        "source_authority_established",
    ]
);
claims!(
    ASSOCIATION_REPORT,
    [
        "pcap-evidence.bgp.association.v5",
        "pcap-evidence.bgp.association.v6",
        "pcap-evidence.bgp.association.v7",
    ],
    "document",
    [
        "endpoint_state_established",
        "rib_established",
        "best_path_selected",
        "reachability_established",
        "attack_established",
        "causality_established",
        "source_authority_established",
        "normative_conformance_certified",
    ]
);
claims!(
    /// The clock of an association input's time label.
    ASSOCIATION_CLOCK,
    [
        "pcap-evidence.association-input.v4",
        "pcap-evidence.association-input.v3",
    ],
    "time.clock",
    ["accuracy_verified"]
);

/// Every table, for the conformance tests.
#[cfg(test)]
pub(crate) static ALL: &[&Claims] = &[
    &ROUTE_EVIDENCE,
    &CAPTURED_ROUTE_EVIDENCE,
    &OPEN_DETAIL,
    &OPEN_WITNESS,
    &AS_PATH_INTERPRETATIONS,
    &PRODUCER_CONTEXT,
    &CANDIDATE_STATE,
    &IMPORT_CONTEXT,
    &IMPORT_CLOCK,
    &SESSION_SUMMARY,
    &PIPELINE_RECEIPT,
    &SESSION_SNAPSHOT,
    &SESSION_STATE,
    &SOURCE_JOURNAL,
    &CAPTURED_SOURCE_EVENT,
    &JOURNAL_REPLAY,
    &SESSION_QUERY,
    &ADJ_RIB_IN,
    &MRT_SOURCE_STORE,
    &MRT_REPLAY,
    &COLLECTOR_CANDIDATE,
    &BGP4MP_CANDIDATE,
    &IMPORTED_SESSION_QUERY,
    &MRT_SESSION_EVENT,
    &MRT_OPEN_DETAIL,
    &MRT_ROUTE_REFRESH_DETAIL,
    &MRT_MESSAGE_EVIDENCE,
    &MRT_STREAM_RECEIPT,
    &MRT_STREAM_EVENT,
    &MRT_IMPORT_RECEIPT,
    &BMP_SOURCE_STORE,
    &BMP_REPLAY,
    &BMP_CANDIDATE_QUERY,
    &BMP_EVENT,
    &BMP_PEER_UP_DETAIL,
    &BMP_PEER_DOWN_DETAIL,
    &BMP_UPDATE_DETAIL,
    &BMP_IMPORT_RECEIPT,
    &STORE_REFERENCE,
    &ROUTE_ROW,
    &PERSISTED_QUERY,
    &OBSERVATION_MATCH,
    &POLICY_RESULT_ENDPOINT,
    &POLICY_RESULT_PROPAGATION,
    &PERSISTED_POLICY_RESULT,
    &PERSISTED_ASSOCIATION,
    &EVIDENCE_MANIFEST,
    &EVIDENCE_ROW,
    &EVIDENCE_WINDOW,
    &EXPECTATIONS,
    &CHANGES,
    &REPLAY_RECEIPT,
    &REPLAY_ASSOCIATION,
    &ASSOCIATION_REPORT,
    &ASSOCIATION_CLOCK,
];

#[cfg(test)]
mod tests;
