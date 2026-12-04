//! The BMP source store documents: its receipt, the replay and session
//! query as trees and as borrowed streams with the same bytes, and the lines
//! of an export.
use crate::import::bmp::container::{self as bgp_bmp, BmpRecord};
use crate::render::claims;
use crate::render::store::rib::project_rib;
use crate::rib::legacy::candidate_state::Observation;
use crate::store::bmp_blob::{
    event_matches, BmpReplayArchive, BmpStoreReceipt, REPLAY_SCHEMA, SCHEMA,
};
use crate::store::mrt_blob::output::Projection;
use crate::wire::PeerRelationship;
use pcap_evidence_core::json::Integer;
use pcap_evidence_core::{json::Json, sha256, Result};

impl BmpStoreReceipt {
    pub fn json(&self) -> Json {
        claims::object!([
            ("schema", SCHEMA.into()),
            ("source_id", self.source_id.clone().into()),
            ("checkpoint_id", self.checkpoint_id.clone().into()),
            ("source_sha256", sha256::hex(&self.source_sha256).into()),
            ("source_bytes", self.source_bytes.json()),
            ("terminal_sha256", sha256::hex(&self.terminal_sha256).into()),
            ("records", self.records.json()),
            ..claims::BMP_SOURCE_STORE,
        ])
    }
}

impl BmpReplayArchive {
    /// Convenience tree construction; use borrowed bounded writers for publication.
    pub fn json(&self) -> Json {
        claims::object!([
            ("schema", REPLAY_SCHEMA.into()),
            ("receipt", self.receipt.json()),
            ("adapter_schema", bgp_bmp::SCHEMA.into()),
            ("fresh_process_reduction", true.into()),
            ..claims::BMP_REPLAY,
            (
                "bmp_peer_relationship",
                self.peer_relationship
                    .map_or("unknown", PeerRelationship::as_str)
                    .into(),
            ),
            (
                "bmp_peer_relationship_basis",
                if self.peer_relationship.is_some() {
                    "explicit_configuration"
                } else {
                    "default_unknown"
                }
                .into(),
            ),
            (
                "bmp_peer_relationship_scope",
                "all_sessions_in_this_replay".into(),
            ),
            ("candidate_state", self.state.json()),
            ("bmp_rib", self.bmp_rib_json(None)),
            (
                "bmp_events",
                Json::array(self.bmp_events.iter().map(|event| event.json().clone())),
            ),
        ])
    }
    /// Convenience tree construction; normal queries use the bounded writer.
    pub fn session_query_json(&self, session: &str) -> Result<Json> {
        let observations = self
            .state
            .observations()
            .iter()
            .enumerate()
            .filter(|(_, o)| o.source().session.as_deref() == Some(session))
            .map(|(index, o)| {
                Json::object([
                    ("observation_index", index.json()),
                    ("observation_sha256", sha256::hex(&o.sha256()).into()),
                    ("normalized_observation", o.normalized().clone()),
                ])
            });
        Ok(claims::object!([
            ("schema", "pcap-evidence.bgp.bmp-candidate-query.v2".into()),
            ("receipt", self.receipt.json()),
            ("session", session.into()),
            ("bmp_rib", self.bmp_rib_json(Some(session))),
            (
                "bmp_events",
                Json::array(
                    self.bmp_events
                        .iter()
                        .filter(|event| event_matches(event, session))
                        .map(|event| event.json().clone()),
                ),
            ),
            ("observations", Json::array(observations)),
            ..claims::BMP_CANDIDATE_QUERY,
        ]))
    }

    /// Stream the replay document.
    pub(crate) fn project(&self, out: &mut Projection<'_>) -> Result<()> {
        out.raw("{")?;
        out.field("schema", true)?;
        out.text(REPLAY_SCHEMA)?;
        out.field("receipt", false)?;
        out.value(self.receipt.json())?;
        out.field("adapter_schema", false)?;
        out.text(bgp_bmp::SCHEMA)?;
        out.field("fresh_process_reduction", false)?;
        out.raw("true")?;
        out.claims(&claims::BMP_REPLAY)?;
        out.field("bmp_peer_relationship", false)?;
        out.text(
            self.peer_relationship
                .map_or("unknown", PeerRelationship::as_str),
        )?;
        out.field("bmp_peer_relationship_basis", false)?;
        out.text(if self.peer_relationship.is_some() {
            "explicit_configuration"
        } else {
            "default_unknown"
        })?;
        out.field("bmp_peer_relationship_scope", false)?;
        out.text("all_sessions_in_this_replay")?;
        out.field("candidate_state", false)?;
        out.raw(self.state.encode())?;
        out.field("bmp_rib", false)?;
        project_rib(&self.bmp_rib, None, out)?;
        out.field("bmp_events", false)?;
        self.project_events(None, out)?;
        out.raw("}")
    }
    fn project_events(&self, session: Option<&str>, out: &mut Projection<'_>) -> Result<()> {
        out.raw("[")?;
        for (index, event) in self
            .bmp_events
            .iter()
            .filter(|event| session.is_none_or(|s| event_matches(event, s)))
            .enumerate()
        {
            if index != 0 {
                out.raw(",")?;
            }
            out.value_ref(event.json())?;
        }
        out.raw("]")
    }
    /// One observation: a candidate-query row, or with `export` the
    /// `pcap-evidence.bgp.bmp-observation.v2` export line.
    pub(crate) fn project_observation(
        &self,
        index: usize,
        observation: &Observation,
        export: bool,
        out: &mut Projection<'_>,
    ) -> Result<()> {
        out.raw("{")?;
        if export {
            out.field("schema", true)?;
            out.text("pcap-evidence.bgp.bmp-observation.v2")?;
        }
        out.field("observation_index", !export)?;
        out.value(index.json())?;
        out.field("observation_sha256", false)?;
        out.text(&sha256::hex(&observation.sha256()))?;
        out.field("normalized_observation", false)?;
        out.value_ref(observation.normalized())?;
        out.raw("}")
    }
    /// Stream the `pcap-evidence.bgp.bmp-candidate-query.v2` document.
    pub(crate) fn project_session(&self, session: &str, out: &mut Projection<'_>) -> Result<()> {
        out.raw("{")?;
        out.field("schema", true)?;
        out.text("pcap-evidence.bgp.bmp-candidate-query.v2")?;
        out.field("receipt", false)?;
        out.value(self.receipt.json())?;
        out.field("session", false)?;
        out.text(session)?;
        out.field("bmp_rib", false)?;
        project_rib(&self.bmp_rib, Some(session), out)?;
        out.field("bmp_events", false)?;
        self.project_events(Some(session), out)?;
        out.field("observations", false)?;
        out.raw("[")?;
        let mut first = true;
        for (index, observation) in self
            .state
            .observations()
            .iter()
            .enumerate()
            .filter(|(_, o)| o.source().session.as_deref() == Some(session))
        {
            if !first {
                out.raw(",")?;
            }
            first = false;
            self.project_observation(index, observation, false, out)?;
        }
        out.raw("]")?;
        out.claims(&claims::BMP_CANDIDATE_QUERY)?;
        out.raw("}")
    }

    /// The `pcap-evidence.bgp.bmp-export.v2` header line of an export.
    pub(crate) fn export_header(&self) -> Json {
        Json::object([
            ("schema", "pcap-evidence.bgp.bmp-export.v2".into()),
            ("receipt", self.receipt.json()),
        ])
    }

    /// One framed or opaque source record of an export, in the
    /// container's own document shape, with its original bytes as hex.
    pub(crate) fn project_export_record(
        &self,
        record: &BmpRecord,
        out: &mut Projection<'_>,
    ) -> Result<()> {
        let (status, reason) = match &record.body {
            bgp_bmp::BmpBody::Opaque { reason, .. } => ("opaque", *reason),
            _ => ("framed", ""),
        };
        out.raw("{")?;
        out.field("schema", true)?;
        out.text(bgp_bmp::SCHEMA)?;
        out.field("message_type", false)?;
        out.value(record.message_type.into())?;
        out.field("range", false)?;
        out.value(bgp_bmp::range_json(&self.batch.record_range(record)))?;
        out.field("peer", false)?;
        out.value(
            record
                .peer
                .as_ref()
                .map_or(Json::Null, bgp_bmp::BmpPeer::json),
        )?;
        out.field("status", false)?;
        out.text(status)?;
        out.field("reason", false)?;
        out.text(reason)?;
        out.field("original_hex", false)?;
        out.raw("\"")?;
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        for byte in &self.batch.bytes()
            [record.offset as usize..record.offset as usize + record.length as usize]
        {
            let encoded = [DIGITS[(byte >> 4) as usize], DIGITS[(byte & 15) as usize]];
            out.raw(std::str::from_utf8(&encoded).unwrap())?;
        }
        out.raw("\"}")
    }

    /// The `pcap-evidence.bgp.bmp-rib-export.v1` line of an export.
    pub(crate) fn project_rib_export(&self, out: &mut Projection<'_>) -> Result<()> {
        out.raw("{")?;
        out.field("schema", true)?;
        out.text("pcap-evidence.bgp.bmp-rib-export.v1")?;
        out.field("bmp_rib", false)?;
        project_rib(&self.bmp_rib, None, out)?;
        out.raw("}")
    }
}
