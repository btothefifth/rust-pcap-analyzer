//! The documents the store verbs write around a replayed store: a captured
//! session query, export headers, and an MRT export's observation lines.
use crate::pipeline::manager::SessionSnapshot;
use crate::render::claims;
use crate::rib::legacy::candidate_state::Observation;
use crate::store::captured::JournalReceipt;
use crate::store::mrt_blob::MrtStoreReceipt;
use pcap_evidence_core::json::Json;

/// The `pcap-evidence.bgp.session-query.v2` document: every occurrence of one
/// captured session label.
pub(crate) fn session_query(id: u64, snapshots: Vec<&SessionSnapshot>) -> Json {
    claims::object!([
        ("schema", "pcap-evidence.bgp.session-query.v2".into()),
        ("session", id.to_string().into()),
        (
            "occurrences",
            Json::array(snapshots.into_iter().map(|snapshot| snapshot.json())),
        ),
        ..claims::SESSION_QUERY,
    ])
}

/// The first line of a captured journal export.
pub(crate) fn captured_export_header(journal: &JournalReceipt) -> Json {
    Json::object([
        ("schema", "pcap-evidence.bgp.export-header.v1".into()),
        ("source_kind", "captured".into()),
        ("journal", journal.json()),
    ])
}

/// The first line of an MRT source store export.
pub(crate) fn mrt_export_header(journal: &MrtStoreReceipt) -> Json {
    Json::object([
        ("schema", "pcap-evidence.bgp.export-header.v4".into()),
        ("source_kind", "imported".into()),
        ("journal", journal.json()),
    ])
}

/// One normalized observation line of an MRT source store export.
pub(crate) fn mrt_observation(index: usize, observation: &Observation) -> Json {
    Json::object([
        ("schema", "pcap-evidence.bgp.mrt-observation.v2".into()),
        ("observation_index", index.to_string().into()),
        ("normalized_observation", observation.normalized().clone()),
    ])
}
