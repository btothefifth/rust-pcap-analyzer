//! The read-only projection of a legacy `CandidateState` snapshot into the
//! `AdjRibIn` reducer. The reducer itself never names `CandidateState`; it
//! only holds the adapter this module builds.
use crate::rib::adj_rib_in::{
    AdjRibIn, PathId, RibScope, RouteEntry, RouteKey, RouteStatus, RouteVersion, VersionDisposition,
};
use crate::rib::legacy::candidate_state::CandidateState;
use crate::session::observer::{Family, PartitionKind, SourcePartition};
use crate::wire::SourceKind;
use pcap_evidence_core::depth::{bad, Limits};
use pcap_evidence_core::{sha256, Result};

#[derive(Clone)]
pub struct LegacyAdapter {
    snapshot: CandidateState,
}
impl LegacyAdapter {
    /// Exact original journal, outcomes, partitions and alternatives are retained
    /// so projection cannot silently erase ambiguity or old witnesses.
    pub fn snapshot(&self) -> &CandidateState {
        &self.snapshot
    }
}

impl AdjRibIn {
    /// Explicit compatibility bridge. The exact legacy snapshot is retained and
    /// cannot accept new v1 events; migration requires replaying source records.
    pub fn from_candidate_state(state: &CandidateState, limits: Limits) -> Result<Self> {
        let input_bytes = limits.input_bytes;
        let mut rib = Self::new(limits)?;
        let mut entries = Vec::new();
        let legacy_partition = format!(
            "legacy_snapshot:{}",
            sha256::hex(&sha256::digest(state.encode().as_bytes()))
        );
        for old in state.routes() {
            let source = SourcePartition {
                kind: match old.source_kind {
                    SourceKind::Captured => PartitionKind::Captured,
                    SourceKind::Imported => PartitionKind::Imported,
                },
                source_id: old.source_id.clone(),
                partition_id: old
                    .import_partition
                    .as_ref()
                    .map(|p| {
                        p.json().encode_bounded(input_bytes).map(|bytes| {
                            format!(
                                "import-context-v1:{}",
                                sha256::hex(&sha256::digest(bytes.as_bytes()))
                            )
                        })
                    })
                    .transpose()?
                    .unwrap_or_else(|| legacy_partition.clone()),
            };
            let peer = old
                .alternatives
                .iter()
                .flat_map(|a| &a.witnesses)
                .find_map(|w| {
                    state
                        .observations()
                        .get(w.observation)
                        .and_then(|o| o.source().peer.clone())
                });
            let scope = RibScope {
                source,
                session: old.session.clone(),
                generation: old.generation,
                direction: Some(old.direction),
                peer,
            };
            let key = RouteKey {
                scope,
                family: Family {
                    afi: old.prefix.afi,
                    safi: old.prefix.safi,
                },
                path_id: PathId::from(old.path_id),
                prefix: old.prefix.clone(),
            };
            let mut versions = Vec::new();
            for a in &old.alternatives {
                let mut witnesses = Vec::new();
                for w in &a.witnesses {
                    let observation = state
                        .observations()
                        .get(w.observation)
                        .ok_or_else(|| bad("bgp_rib_legacy", 0, "dangling legacy witness"))?;
                    witnesses.push(format!("{}:{}", observation.source().record_id, w.route));
                }
                versions.push(RouteVersion {
                    attributes: a.attributes.clone(),
                    attribute_identity: a.attribute_identity.encode_bounded(input_bytes)?,
                    witnesses,
                    occurrences: Vec::new(),
                    disposition: VersionDisposition::Current,
                });
            }
            entries.push(RouteEntry {
                key,
                versions,
                status: RouteStatus::Unresolved,
                last_witness: "legacy_projection".into(),
            });
        }
        rib.install_legacy_projection(
            entries,
            LegacyAdapter {
                snapshot: state.clone(),
            },
            state.retained_bytes(),
        )?;
        Ok(rib)
    }
    pub fn legacy_snapshot_sha256(&self) -> Option<[u8; 32]> {
        self.legacy()
            .map(|l| sha256::digest(l.snapshot.encode().as_bytes()))
    }
}
