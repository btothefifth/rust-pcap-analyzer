//! The MRT source store documents: its receipt, the replay and its
//! candidates, record summaries, and the streamed replay and imported-session
//! query projections.
use crate::import::mrt::container::{Bgp4mpPayload, MrtBody, MrtRecord, Rib};
use crate::render::claims;
use crate::render::store::rib::project_rib;
use crate::rib::legacy::candidate_state::PathId;
use crate::store::mrt_blob::output::{event_affects_session, Projection};
use crate::store::mrt_blob::{
    Bgp4mpCandidate, CollectorCandidate, MrtReplayArchive, MrtStoreReceipt, REPLAY_SCHEMA, SCHEMA,
};
use crate::wire as bgp;
use pcap_evidence_core::json::Integer;
use pcap_evidence_core::{json::Json, sha256, Error, Result};
use std::collections::HashSet;
use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};

impl MrtStoreReceipt {
    pub fn json(&self) -> Json {
        claims::object!([
            ("schema", SCHEMA.into()),
            ("source_id", self.source_id.clone().into()),
            ("checkpoint_id", self.checkpoint_id.clone().into()),
            ("source_sha256", sha256::hex(&self.source_sha256).into()),
            ("source_bytes", self.source_bytes.to_string().into()),
            ("records", self.records.to_string().into()),
            ("terminal_sha256", sha256::hex(&self.terminal_sha256).into()),
            ("sealed", true.into()),
            ..claims::MRT_SOURCE_STORE,
        ])
    }
}

impl CollectorCandidate {
    pub fn json(&self) -> Json {
        let mut fields = claims::members!([
            ("schema", "pcap-evidence.bgp.collector-candidate.v2".into()),
            ("status", "collector_candidate".into()),
            ("source_kind", "imported".into()),
            ("source_id", self.source_id.clone().into()),
            ("checkpoint_id", self.checkpoint_id.clone().into()),
            ("record_id", self.record_id.clone().into()),
            ("session", self.session.clone().into()),
            ("peer", self.peer.clone().map_or(Json::Null, Json::String)),
            (
                "observed_at_ns",
                self.observed_at_ns
                    .map_or(Json::Null, |value| value.to_string().into()),
            ),
            ("record_index", self.record_index.to_string().into()),
            ("entry_index", self.entry_index.to_string().into()),
            (
                "observation_sha256",
                sha256::hex(&self.observation_sha256).into(),
            ),
            ("prefix", self.prefix.json()),
            ("action", self.action.as_str().into()),
            ("ambiguous_attributes", self.ambiguous_attributes.into()),
            (
                "observation_index",
                self.observation_index.to_string().into(),
            ),
            ("route_index", self.route_index.to_string().into()),
            ("direction", Json::Null),
            ..claims::COLLECTOR_CANDIDATE,
        ]);
        if let PathId::Present(path_id) = self.path_id {
            fields.push(("path_id", path_id.into()));
        }
        Json::Object(fields)
    }
}

impl Bgp4mpCandidate {
    pub fn json(&self) -> Json {
        let mut fields = claims::members!([
            ("schema", "pcap-evidence.bgp.bgp4mp-candidate.v2".into()),
            ("status", "imported_wire_route_candidate".into()),
            ("source_kind", "imported".into()),
            ("source_id", self.source_id.clone().into()),
            ("checkpoint_id", self.checkpoint_id.clone().into()),
            ("record_id", self.record_id.clone().into()),
            ("session", self.session.clone().into()),
            ("peer", self.peer.clone().map_or(Json::Null, Json::String)),
            (
                "observed_at_ns",
                self.observed_at_ns
                    .map_or(Json::Null, |value| value.to_string().into()),
            ),
            ("record_index", self.record_index.to_string().into()),
            ("direction", self.direction.into()),
            ("message_range_start", self.source_range_start.json()),
            ("message_range_end", self.source_range_end.json()),
            ("message_sha256", self.message_sha256.clone().into()),
            (
                "observation_sha256",
                sha256::hex(&self.observation_sha256).into(),
            ),
            ("prefix", self.prefix.json()),
            ("action", self.action.as_str().into()),
            (
                "observation_index",
                self.observation_index.to_string().into(),
            ),
            ("route_index", self.route_index.to_string().into()),
            ..claims::BGP4MP_CANDIDATE,
        ]);
        if let PathId::Present(path_id) = self.path_id {
            fields.push(("path_id", path_id.into()));
        }
        Json::Object(fields)
    }
}

impl MrtReplayArchive {
    pub fn json(&self) -> Json {
        claims::object!([
            ("schema", REPLAY_SCHEMA.into()),
            ("receipt", self.receipt.json()),
            ("adapter_schema", self.batch.schema.into()),
            ("fresh_process_reduction", true.into()),
            ..claims::MRT_REPLAY,
            (
                "bgp4mp_peer_relationship",
                self.peer_relationship
                    .map_or("unknown", crate::wire::PeerRelationship::as_str)
                    .into(),
            ),
            (
                "bgp4mp_peer_relationship_basis",
                if self.peer_relationship.is_some() {
                    "explicit_configuration"
                } else {
                    "default_unknown"
                }
                .into(),
            ),
            (
                "bgp4mp_peer_relationship_scope",
                "all_sessions_in_this_replay".into(),
            ),
            (
                "collector_candidates",
                Json::array(self.candidates.iter().map(CollectorCandidate::json)),
            ),
            (
                "bgp4mp_candidates",
                Json::array(self.bgp4mp_candidates.iter().map(Bgp4mpCandidate::json)),
            ),
            (
                "bgp4mp_events",
                Json::array(self.bgp4mp_events.iter().map(|event| event.json().clone())),
            ),
            ("candidate_state", self.state.json()),
            ("bgp4mp_adj_rib_in", self.bgp4mp_rib_json(None)),
            (
                "record_summaries",
                Json::array(self.batch.records.iter().map(record_json)),
            ),
            ("opaque_records", self.opaque_records.to_string().into()),
            (
                "unsupported_rib_entries",
                self.unsupported_rib_entries.to_string().into(),
            ),
            (
                "unsupported_rib_entry_evidence",
                Json::array(self.unsupported_rib_entry_evidence.iter().cloned()),
            ),
            ("bgp4mp_messages", self.bgp4mp_messages.to_string().into()),
            (
                "bgp4mp_state_changes",
                self.bgp4mp_state_changes.to_string().into(),
            ),
        ])
    }
}

/// One `unsupported_rib_entry_evidence[]` row: a RIB entry whose path
/// attributes the replay retains only as an opaque block.
pub(crate) fn unsupported_rib_evidence_json(
    record_index: usize,
    entry_index: usize,
    record: &MrtRecord,
    rib: &Rib,
    attribute_bytes: usize,
    attribute_sha256: &str,
) -> Json {
    let address = match (rib.prefix.afi, rib.prefix.address.as_slice()) {
        (1, [a, b, c, d]) => Ipv4Addr::new(*a, *b, *c, *d).to_string(),
        (2, octets) if octets.len() == 16 => {
            let mut bytes = [0; 16];
            bytes.copy_from_slice(octets);
            Ipv6Addr::from(bytes).to_string()
        }
        _ => {
            let mut address = String::new();
            for byte in &rib.prefix.address {
                let _ = write!(&mut address, "{byte:02x}");
            }
            address
        }
    };
    Json::object([
        (
            "semantic_identity_status",
            Json::object([
                ("schema", bgp::SEMANTIC_IDENTITY_SCHEMA.into()),
                ("completeness", "opaque_only".into()),
                ("fingerprint_sha256", Json::Null),
                ("reason", "path_attribute_semantics_not_normalized".into()),
                ("candidate_admitted", false.into()),
            ]),
        ),
        (
            "route_key",
            Json::object([
                ("afi", rib.afi.into()),
                ("safi", rib.safi.into()),
                ("length", rib.prefix.length.into()),
                ("address", address.into()),
            ]),
        ),
        (
            "source_record",
            Json::object([
                ("record_index", record_index.json()),
                ("record_offset", record.offset.to_string().into()),
                ("record_sha256", record.sha256.clone().into()),
                ("entry_index", entry_index.json()),
            ]),
        ),
        (
            "attribute_block",
            Json::object([
                ("byte_length", attribute_bytes.json()),
                ("block_sha256", attribute_sha256.into()),
            ]),
        ),
    ])
}

/// One `pcap-evidence.bgp.mrt-record-summary.v1` document.
pub(crate) fn record_json(record: &MrtRecord) -> Json {
    let body = match &record.body {
        MrtBody::PeerIndex(table) => Json::object([
            ("kind", "peer_index".into()),
            ("peers", table.peers.len().to_string().into()),
        ]),
        MrtBody::Rib(rib) => Json::object([
            ("kind", "rib".into()),
            ("sequence", rib.sequence.into()),
            ("prefix", rib.prefix.json()),
            ("entries", rib.entries.len().to_string().into()),
            (
                "peer_table_offset",
                rib.peer_table_offset.to_string().into(),
            ),
        ]),
        MrtBody::Bgp4mp(message) => {
            let (payload, old, new) = match message.payload {
                Bgp4mpPayload::Message(_) => ("message", Json::Null, Json::Null),
                Bgp4mpPayload::State { old, new } => ("state_change", old.into(), new.into()),
            };
            Json::object([
                ("kind", "bgp4mp".into()),
                ("peer_asn", message.peer_asn.into()),
                ("local_asn", message.local_asn.into()),
                ("peer_address", message.peer_address.to_string().into()),
                ("local_address", message.local_address.to_string().into()),
                ("locally_generated", message.locally_generated.into()),
                ("add_path", message.add_path.into()),
                ("payload", payload.into()),
                ("old_state", old),
                ("new_state", new),
            ])
        }
        MrtBody::Opaque { reason, bytes } => Json::object([
            ("kind", "opaque".into()),
            ("reason", (*reason).into()),
            ("retained_bytes", bytes.len().to_string().into()),
        ]),
    };
    Json::object([
        ("schema", "pcap-evidence.bgp.mrt-record-summary.v1".into()),
        ("offset", record.offset.to_string().into()),
        ("length", record.length.into()),
        ("record_type", record.record_type.into()),
        ("subtype", record.subtype.into()),
        ("seconds", record.time.seconds.into()),
        (
            "microseconds",
            record.time.microseconds.map_or(Json::Null, Json::from),
        ),
        ("sha256", record.sha256.clone().into()),
        ("body", body),
    ])
}

impl MrtReplayArchive {
    /// Stream the replay document; the same bytes as [`Self::json`].
    pub(crate) fn project(&self, out: &mut Projection<'_>) -> Result<()> {
        out.raw("{")?;
        out.field("schema", true)?;
        out.value(REPLAY_SCHEMA.into())?;
        out.field("receipt", false)?;
        out.value(self.receipt.json())?;
        out.field("adapter_schema", false)?;
        out.value(self.batch.schema.into())?;
        out.field("fresh_process_reduction", false)?;
        out.value(true.into())?;
        out.claims(&claims::MRT_REPLAY)?;
        out.field("bgp4mp_peer_relationship", false)?;
        out.value(
            self.peer_relationship
                .map_or("unknown", crate::wire::PeerRelationship::as_str)
                .into(),
        )?;
        out.field("bgp4mp_peer_relationship_basis", false)?;
        out.value(
            if self.peer_relationship.is_some() {
                "explicit_configuration"
            } else {
                "default_unknown"
            }
            .into(),
        )?;
        out.field("bgp4mp_peer_relationship_scope", false)?;
        out.value("all_sessions_in_this_replay".into())?;
        out.field("collector_candidates", false)?;
        out.raw("[")?;
        for (index, candidate) in self.candidates.iter().enumerate() {
            if index != 0 {
                out.raw(",")?;
            }
            self.candidate_observation(candidate)?;
            out.value(candidate.json())?;
        }
        out.raw("]")?;
        out.field("bgp4mp_candidates", false)?;
        out.raw("[")?;
        for (index, candidate) in self.bgp4mp_candidates.iter().enumerate() {
            if index != 0 {
                out.raw(",")?;
            }
            self.bgp4mp_candidate_observation(candidate)?;
            out.value(candidate.json())?;
        }
        out.raw("]")?;
        out.field("bgp4mp_events", false)?;
        out.raw("[")?;
        for (index, event) in self.bgp4mp_events.iter().enumerate() {
            if index != 0 {
                out.raw(",")?;
            }
            out.value_ref(event.json())?;
        }
        out.raw("]")?;
        out.field("candidate_state", false)?;
        out.raw(self.state.encode())?;
        out.field("bgp4mp_adj_rib_in", false)?;
        project_rib(&self.bgp4mp_rib, None, out)?;
        out.field("record_summaries", false)?;
        out.raw("[")?;
        for (index, record) in self.batch.records.iter().enumerate() {
            if index != 0 {
                out.raw(",")?;
            }
            out.value(record_json(record))?;
        }
        out.raw("]")?;
        out.field("opaque_records", false)?;
        out.value(self.opaque_records.to_string().into())?;
        out.field("unsupported_rib_entries", false)?;
        out.value(self.unsupported_rib_entries.to_string().into())?;
        out.field("unsupported_rib_entry_evidence", false)?;
        out.raw("[")?;
        for (index, evidence) in self.unsupported_rib_entry_evidence.iter().enumerate() {
            if index != 0 {
                out.raw(",")?;
            }
            out.value_ref(evidence)?;
        }
        out.raw("]")?;
        out.field("bgp4mp_messages", false)?;
        out.value(self.bgp4mp_messages.to_string().into())?;
        out.field("bgp4mp_state_changes", false)?;
        out.value(self.bgp4mp_state_changes.to_string().into())?;
        out.raw("}")
    }

    /// Stream the `pcap-evidence.bgp.imported-session-query.v5` document of a
    /// session the caller has found in the store.
    pub(crate) fn project_imported_session_query(
        &self,
        session: &str,
        out: &mut Projection<'_>,
    ) -> Result<()> {
        out.raw("{")?;
        out.field("schema", true)?;
        out.value("pcap-evidence.bgp.imported-session-query.v5".into())?;
        out.field("session", false)?;
        out.value(session.into())?;
        out.field("observations", false)?;
        out.raw("[")?;
        let mut seen = HashSet::new();
        let mut first_observation = true;
        for candidate in self
            .candidates
            .iter()
            .filter(|item| item.session == session)
        {
            // Validate before deduplication, including repeated indices.
            let observation = self.candidate_observation(candidate)?;
            seen.try_reserve(1)
                .map_err(|_| Error::limit("bgp_mrt_observations"))?;
            if seen.insert(candidate.observation_index) {
                if !first_observation {
                    out.raw(",")?;
                }
                first_observation = false;
                out.value(Json::object([
                    (
                        "observation_index",
                        candidate.observation_index.to_string().into(),
                    ),
                    ("normalized_observation", observation.normalized().clone()),
                ]))?;
            }
        }
        for candidate in self
            .bgp4mp_candidates
            .iter()
            .filter(|item| item.session == session)
        {
            // Validate before deduplication, including repeated indices.
            let observation = self.bgp4mp_candidate_observation(candidate)?;
            seen.try_reserve(1)
                .map_err(|_| Error::limit("bgp_mrt_observations"))?;
            if seen.insert(candidate.observation_index) {
                if !first_observation {
                    out.raw(",")?;
                }
                first_observation = false;
                out.value(Json::object([
                    (
                        "observation_index",
                        candidate.observation_index.to_string().into(),
                    ),
                    ("normalized_observation", observation.normalized().clone()),
                ]))?;
            }
        }
        // Route-free imported boundaries and EOR records are source evidence
        // for native RIB history even though no candidate can reference them.
        for (index, observation) in self.state.observations().iter().enumerate() {
            if observation.source().session.as_deref() != Some(session)
                || !observation.routes().is_empty()
                || observation.import_context().is_none()
            {
                continue;
            }
            seen.try_reserve(1)
                .map_err(|_| Error::limit("bgp_mrt_observations"))?;
            if seen.insert(index) {
                if !first_observation {
                    out.raw(",")?;
                }
                first_observation = false;
                out.value(Json::object([
                    ("observation_index", index.to_string().into()),
                    ("normalized_observation", observation.normalized().clone()),
                ]))?;
            }
        }
        out.raw("]")?;
        out.field("candidates", false)?;
        out.raw("[")?;
        let mut first = true;
        for candidate in self
            .candidates
            .iter()
            .filter(|item| item.session == session)
        {
            if !first {
                out.raw(",")?;
            }
            first = false;
            self.candidate_observation(candidate)?;
            out.value(candidate.json())?;
        }
        out.raw("]")?;
        out.field("bgp4mp_candidates", false)?;
        out.raw("[")?;
        let mut first = true;
        for candidate in self
            .bgp4mp_candidates
            .iter()
            .filter(|item| item.session == session)
        {
            if !first {
                out.raw(",")?;
            }
            first = false;
            self.bgp4mp_candidate_observation(candidate)?;
            out.value(candidate.json())?;
        }
        out.raw("]")?;
        out.field("bgp4mp_events", false)?;
        out.raw("[")?;
        let mut first = true;
        for event in self
            .bgp4mp_events
            .iter()
            .filter(|event| event_affects_session(event, session))
        {
            if !first {
                out.raw(",")?;
            }
            first = false;
            out.value_ref(event.json())?;
        }
        out.raw("]")?;
        out.claims(&claims::IMPORTED_SESSION_QUERY)?;
        out.field("bgp4mp_adj_rib_in", false)?;
        project_rib(&self.bgp4mp_rib, Some(session), out)?;
        out.raw("}")
    }
}
