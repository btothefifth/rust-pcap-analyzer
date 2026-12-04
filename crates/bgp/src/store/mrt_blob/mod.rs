//! Restartable storage for external MRT evidence.
//!
//! The container stores the exact MRT bytes and caller-provided source labels,
//! not a trusted serialized projection. Fresh replay verifies the terminal
//! digest, reparses the MRT grammar, renormalizes every safe TABLE_DUMP_V2 RIB
//! entry, and runs those observations through the shared candidate-state model.
//! A collector RIB has no captured packet direction, so its entries remain
//! explicit collector candidates and `missing_scope` in Adj-RIB-In state.
mod archive;
mod io_support;
pub(crate) mod output;
pub use io_support::read_source;

use crate::import::context::{ImportedSourceEvent, SourceEventIdentity};
use crate::import::event::Bgp4mpEvent;
use crate::import::mrt::container::{
    Bgp4mpPayload, MrtBatch, MrtBody, MrtLimits, MrtRecord, MrtSource, Rib,
};
use crate::model::source::{
    self as bgp_import, GenerationBoundary, ImportContext, ImportContinuityCut, ImportPartition,
    ImportedSourceEventKind, SourceRange,
};
use crate::render::claims;
use crate::rib::adj_rib_in::AdjRibIn;
use crate::rib::legacy::candidate_state::{
    CandidateState, ImportedBoundary, Observation, PrefixIdentity, RoutePathId,
};
use crate::store::rib_support::{self, bgp4mp_reset_generation};
use crate::util::require_sha256_hex;
use crate::wire::{self as bgp, RouteAction, SourceKind};
use pcap_evidence_core::depth::{bad, Limits};
use pcap_evidence_core::json::LegacyNumber;
use pcap_evidence_core::sealed::{self, Fault, Label, LabelPolicy, Part};
use pcap_evidence_core::{json::Json, sha256, Error, ErrorCode, Result};
use std::{
    collections::{BTreeMap, HashSet},
    fmt::Write as _,
    fs::File,
    net::{Ipv4Addr, Ipv6Addr},
    path::Path,
};

pub const SCHEMA: &str = "pcap-evidence.bgp.mrt-source-store.v1";
pub const REPLAY_SCHEMA: &str = "pcap-evidence.bgp.mrt-replay.v4";
pub const MAGIC: &[u8; 8] = b"PCBMRT01";
const VERSION: u16 = 1;
const SEAL_DOMAIN: &[u8] = b"pcap-evidence/bgp-mrt-source-store/v1\0";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MrtStoreReceipt {
    pub source_id: String,
    pub checkpoint_id: String,
    pub source_sha256: [u8; 32],
    pub source_bytes: u64,
    pub terminal_sha256: [u8; 32],
    pub records: u64,
}

/// Optional RFC 7606 relationship context for imported BGP4MP replay.
///
/// A configured relationship applies uniformly to every BGP4MP peer session
/// in the replay. Use `None` for mixed or unverified source relationships;
/// the replay never infers one from addresses or ASNs. Supply the same options
/// again when replaying a source store because its sealed bytes remain the
/// original evidence and do not embed analysis policy.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MrtReplayOptions {
    pub peer_relationship: Option<bgp::PeerRelationship>,
}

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

#[derive(Clone, Debug)]
pub struct CollectorCandidate {
    pub record_index: usize,
    pub entry_index: usize,
    pub observation_sha256: [u8; 32],
    pub source_id: String,
    pub checkpoint_id: String,
    pub record_id: String,
    pub session: String,
    pub peer: Option<String>,
    pub observed_at_ns: Option<i64>,
    pub prefix: PrefixIdentity,
    pub path_id: RoutePathId,
    pub action: RouteAction,
    pub ambiguous_attributes: bool,
    /// Index into `MrtReplayArchive::state.observations()`.
    pub observation_index: usize,
    /// Index into the referenced observation's `routes` array.
    pub route_index: usize,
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
        if let RoutePathId::Present(path_id) = self.path_id {
            fields.push(("path_id", path_id.into()));
        }
        Json::Object(fields)
    }
}

#[derive(Clone, Debug)]
pub struct Bgp4mpCandidate {
    pub record_index: usize,
    pub observation_sha256: [u8; 32],
    pub source_id: String,
    pub checkpoint_id: String,
    pub record_id: String,
    pub session: String,
    pub peer: Option<String>,
    pub observed_at_ns: Option<i64>,
    pub direction: u8,
    pub source_range_start: u64,
    pub source_range_end: u64,
    pub message_sha256: String,
    pub prefix: PrefixIdentity,
    pub path_id: RoutePathId,
    pub action: RouteAction,
    pub observation_index: usize,
    pub route_index: usize,
}

impl Bgp4mpCandidate {
    pub fn json(&self) -> Json {
        let mut fields = claims::members!([
            ("schema", "pcap-evidence.bgp.bgp4mp-candidate.v1".into()),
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
            ("message_range_start", self.source_range_start.number()),
            ("message_range_end", self.source_range_end.number()),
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
        if let RoutePathId::Present(path_id) = self.path_id {
            fields.push(("path_id", path_id.into()));
        }
        Json::Object(fields)
    }
}

pub struct MrtReplayArchive {
    pub receipt: MrtStoreReceipt,
    batch: MrtBatch,
    pub state: CandidateState,
    /// Source-ordered BGP4MP session candidates, reduced by the canonical RIB
    /// owner. Directionless TABLE_DUMP_V2 snapshots never enter this reducer.
    pub bgp4mp_rib: AdjRibIn,
    /// Explicit context for all BGP4MP peer sessions in this replay.
    pub peer_relationship: Option<bgp::PeerRelationship>,
    pub candidates: Vec<CollectorCandidate>,
    pub bgp4mp_candidates: Vec<Bgp4mpCandidate>,
    /// BGP4MP session events in source order; each renders its
    /// `mrt-session-event.v1` document through `json()`.
    pub bgp4mp_events: Vec<Bgp4mpEvent>,
    /// Producer-owned source occurrences, including route-free and rejected rows.
    pub source_events: Vec<ImportedSourceEvent>,
    pub opaque_records: u64,
    pub unsupported_rib_entries: u64,
    unsupported_rib_entry_evidence: Vec<Json>,
    pub bgp4mp_messages: u64,
    pub bgp4mp_state_changes: u64,
}

impl MrtReplayArchive {
    /// Parsed source material is immutable after replay construction so cached
    /// source-bound evidence cannot become stale through caller mutation.
    pub fn batch(&self) -> &MrtBatch {
        &self.batch
    }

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

    pub fn session_candidates(&self, session: &str) -> Vec<&CollectorCandidate> {
        self.candidates
            .iter()
            .filter(|candidate| candidate.session == session)
            .collect()
    }

    pub fn session_bgp4mp_candidates(&self, session: &str) -> Vec<&Bgp4mpCandidate> {
        self.bgp4mp_candidates
            .iter()
            .filter(|candidate| candidate.session == session)
            .collect()
    }

    /// Resolve a compact reference only after its identity, route, and original
    /// MRT record/entry bindings agree. These public values are not authenticated
    /// by an in-range numeric index, nor by a hash supplied by a different archive.
    pub fn candidate_observation(&self, candidate: &CollectorCandidate) -> Result<&Observation> {
        let observation = self
            .state
            .observations()
            .get(candidate.observation_index)
            .ok_or_else(|| {
                bad(
                    "bgp_mrt_observation_ref",
                    candidate.observation_index,
                    "candidate observation reference is outside the journal",
                )
            })?;
        let route = observation
            .routes()
            .get(candidate.route_index)
            .ok_or_else(|| {
                bad(
                    "bgp_mrt_route_ref",
                    candidate.route_index,
                    "candidate route reference is outside the observation",
                )
            })?;
        let record = self
            .batch
            .records
            .get(candidate.record_index)
            .ok_or_else(|| {
                bad(
                    "bgp_mrt_record_ref",
                    candidate.record_index,
                    "candidate record reference is outside the source",
                )
            })?;
        let MrtBody::Rib(rib) = &record.body else {
            return Err(bad(
                "bgp_mrt_record_ref",
                candidate.record_index,
                "candidate record is not RIB",
            ));
        };
        if candidate.entry_index >= rib.entries.len() {
            return Err(bad(
                "bgp_mrt_entry_ref",
                candidate.entry_index,
                "candidate entry is absent",
            ));
        }
        let source = observation.source();
        let context = observation
            .import_context()
            .ok_or_else(|| bad("bgp_mrt_observation_ref", 0, "collector context is absent"))?;
        let end = record
            .offset
            .checked_add(12)
            .and_then(|offset| offset.checked_add(u64::from(record.length)))
            .filter(|offset| *offset <= self.batch.byte_length)
            .ok_or_else(|| Error::limit("bgp_mrt_record_ref"))?;
        let expected_record = format!(
            "mrt:{}:{}:{}",
            record.offset, rib.sequence, candidate.entry_index
        );
        if source.kind != SourceKind::Imported
            || candidate.observation_sha256 != observation.sha256()
            || candidate.source_id != source.source_id
            || candidate.source_id != self.batch.source.source_id
            || candidate.source_id != self.receipt.source_id
            || candidate.checkpoint_id != self.batch.source.checkpoint_id
            || candidate.checkpoint_id != self.receipt.checkpoint_id
            || candidate.record_id != source.record_id
            || candidate.record_id != expected_record
            || source.session.as_deref() != Some(candidate.session.as_str())
            || candidate.peer != source.peer
            || candidate.observed_at_ns != source.observed_at_ns
            || source.direction.is_some()
            || source.generation != Some(0)
            || observation.import_boundary().is_some()
            || &candidate.prefix != route.prefix()
            || candidate.path_id != route.path_id()
            || candidate.action != route.action()
            || candidate.ambiguous_attributes != route.ambiguous_attributes()
            || context.batch.sha256.as_deref() != Some(self.batch.sha256.as_str())
            || context.batch.byte_length != Some(self.batch.byte_length)
            || self.receipt.source_bytes != self.batch.byte_length
            || sha256::hex(&self.receipt.source_sha256) != self.batch.sha256
            || context.provenance.len() != 1
            || context.provenance[0].start != record.offset
            || context.provenance[0].end != end
            || context.provenance[0].sha256.as_deref() != Some(record.sha256.as_str())
        {
            return Err(bad(
                "bgp_mrt_candidate_binding",
                candidate.observation_index,
                "compact candidate identity, route, or source binding disagrees",
            ));
        }
        Ok(observation)
    }

    /// Resolve an imported wire-route reference only after checking its
    /// observation, route, session direction, and exact embedded source range.
    pub fn bgp4mp_candidate_observation(
        &self,
        candidate: &Bgp4mpCandidate,
    ) -> Result<&Observation> {
        let observation = self
            .state
            .observations()
            .get(candidate.observation_index)
            .ok_or_else(|| {
                bad(
                    "bgp_mrt_observation_ref",
                    candidate.observation_index,
                    "BGP4MP observation reference is outside the journal",
                )
            })?;
        let route = observation
            .routes()
            .get(candidate.route_index)
            .ok_or_else(|| {
                bad(
                    "bgp_mrt_route_ref",
                    candidate.route_index,
                    "BGP4MP route reference is outside the observation",
                )
            })?;
        let record = self
            .batch
            .records
            .get(candidate.record_index)
            .ok_or_else(|| {
                bad(
                    "bgp_mrt_record_ref",
                    candidate.record_index,
                    "BGP4MP candidate record is outside the source",
                )
            })?;
        let MrtBody::Bgp4mp(message) = &record.body else {
            return Err(bad(
                "bgp_mrt_record_ref",
                candidate.record_index,
                "candidate record is not BGP4MP",
            ));
        };
        if !matches!(&message.payload, Bgp4mpPayload::Message(_)) {
            return Err(bad(
                "bgp_mrt_record_ref",
                candidate.record_index,
                "candidate record has no BGP message",
            ));
        }
        let range = self
            .batch
            .bgp4mp_message_source_range(candidate.record_index)?
            .ok_or_else(|| {
                bad(
                    "bgp_mrt_record_ref",
                    candidate.record_index,
                    "message range absent",
                )
            })?;
        let expected_record_id = format!(
            "mrt-bgp4mp:{}:{}:{}:{}",
            record.offset,
            record.subtype,
            candidate.record_index,
            range.sha256.as_deref().unwrap_or(&record.sha256),
        );
        let source = observation.source();
        let context = observation.import_context().ok_or_else(|| {
            bad(
                "bgp_mrt_observation_ref",
                0,
                "BGP4MP import context is absent",
            )
        })?;
        let message_hash = range.sha256.as_deref().unwrap_or_default();
        if source.kind != SourceKind::Imported
            || candidate.observation_sha256 != observation.sha256()
            || candidate.source_id != source.source_id
            || candidate.source_id != self.batch.source.source_id
            || candidate.source_id != self.receipt.source_id
            || candidate.checkpoint_id != self.batch.source.checkpoint_id
            || candidate.checkpoint_id != self.receipt.checkpoint_id
            || candidate.record_id != source.record_id
            || candidate.record_id != expected_record_id
            || source.session.as_deref() != Some(candidate.session.as_str())
            || context.session != candidate.session
            || candidate.peer != source.peer
            || candidate.observed_at_ns != source.observed_at_ns
            || candidate.direction != u8::from(message.locally_generated)
            || source.direction != Some(candidate.direction)
            || context.direction != Some(candidate.direction)
            || context.generation != source.generation.unwrap_or(u64::MAX)
            || candidate.source_range_start != range.start
            || candidate.source_range_end != range.end
            || candidate.message_sha256 != message_hash
            || &candidate.prefix != route.prefix()
            || candidate.path_id != route.path_id()
            || candidate.action != route.action()
            || observation.import_boundary().is_some()
            || context.batch.sha256.as_deref() != Some(self.batch.sha256.as_str())
            || context.batch.byte_length != Some(self.batch.byte_length)
            || self.receipt.source_bytes != self.batch.byte_length
            || sha256::hex(&self.receipt.source_sha256) != self.batch.sha256
            || context.provenance.len() != 1
            || context.provenance[0].start != range.start
            || context.provenance[0].end != range.end
            || context.provenance[0].sha256.as_deref() != Some(message_hash)
        {
            return Err(bad(
                "bgp_mrt_candidate_binding",
                candidate.observation_index,
                "BGP4MP candidate identity, route, or source-range binding disagrees",
            ));
        }
        Ok(observation)
    }

    /// Return each distinct normalized envelope referenced by a candidate query
    /// once, preserving first-candidate order for deterministic output.
    pub fn observations_for_candidates(&self, candidates: &[&CollectorCandidate]) -> Result<Json> {
        let mut seen = HashSet::new();
        seen.try_reserve(candidates.len())
            .map_err(|_| Error::limit("bgp_mrt_observations"))?;
        let mut observations = Vec::new();
        observations
            .try_reserve(candidates.len())
            .map_err(|_| Error::limit("bgp_mrt_observations"))?;
        for candidate in candidates {
            // Validate even a duplicate index: deduplication must not hide a
            // conflicting digest/source/route supplied by a later candidate.
            let observation = self.candidate_observation(candidate)?;
            if seen.insert(candidate.observation_index) {
                observations.push(Json::object([
                    (
                        "observation_index",
                        candidate.observation_index.to_string().into(),
                    ),
                    ("normalized_observation", observation.normalized().clone()),
                ]));
            }
        }
        Ok(Json::array(observations))
    }

    pub fn record_summaries(&self) -> impl Iterator<Item = Json> + '_ {
        self.batch.records.iter().map(record_json)
    }
}

/// Write one immutable, sealed MRT source store. The MRT is fully parsed and
/// normalized before the destination is created, so semantic rejection leaves
/// no artifact. I/O failure may leave the caller-owned partial path in place.
pub fn create(
    path: &Path,
    input: &[u8],
    source: MrtSource,
    maximum: u64,
    mrt_limits: MrtLimits,
    limits: Limits,
) -> Result<MrtReplayArchive> {
    create_with_options(
        path,
        input,
        source,
        maximum,
        mrt_limits,
        limits,
        MrtReplayOptions::default(),
    )
}

/// Import and replay with an explicit optional peer relationship context.
pub fn create_with_options(
    path: &Path,
    input: &[u8],
    source: MrtSource,
    maximum: u64,
    mrt_limits: MrtLimits,
    limits: Limits,
    options: MrtReplayOptions,
) -> Result<MrtReplayArchive> {
    prepare(input, source, maximum, mrt_limits, limits, options)?.write_new(path)
}

/// An accepted MRT source: parsed, replayed and sealed, not yet written.
pub struct PreparedMrtStore<'a> {
    archive: MrtReplayArchive,
    sealed: sealed::Sealed<'a>,
}

impl PreparedMrtStore<'_> {
    pub fn archive(&self) -> &MrtReplayArchive {
        &self.archive
    }
    /// Create `path`, which must not exist, and write the sealed store.
    pub fn write_new(self, path: &Path) -> Result<MrtReplayArchive> {
        self.sealed.write_new(path)?;
        Ok(self.archive)
    }
}

/// Every check [`create_with_options`] makes, without touching the
/// filesystem, so a caller can create its destination only after acceptance.
pub fn prepare(
    input: &[u8],
    source: MrtSource,
    maximum: u64,
    mrt_limits: MrtLimits,
    limits: Limits,
    options: MrtReplayOptions,
) -> Result<PreparedMrtStore<'_>> {
    limits.validate()?;
    mrt_limits.validate()?;
    let bounds = bounds(&mrt_limits, &limits);
    check_label(&source.source_id, &bounds, Label::Source)?;
    check_label(&source.checkpoint_id, &bounds, Label::Checkpoint)?;
    let total_size = STORE.encoded_size(
        input.len(),
        source.source_id.len(),
        source.checkpoint_id.len(),
    )?;
    if as_u64(total_size, "bgp_mrt_store_bytes")? > maximum {
        return Err(Error::limit("bgp_mrt_store_disk"));
    }
    let batch = MrtBatch::parse(input, source.clone(), &mrt_limits)?;
    // Retain only the small header here. The caller already owns the source;
    // hashing and writing its borrowed bytes preserves the exact v1 seal.
    let sealed = STORE.seal(&source.source_id, &source.checkpoint_id, input)?;
    let archive = archive::build_archive(batch, sealed.terminal(), input, limits, options)?;
    Ok(PreparedMrtStore { archive, sealed })
}

/// Verify and replay a sealed MRT source store without trusting saved state.
pub fn replay(
    path: &Path,
    maximum: u64,
    mrt_limits: MrtLimits,
    limits: Limits,
) -> Result<MrtReplayArchive> {
    replay_with_options(
        path,
        maximum,
        mrt_limits,
        limits,
        MrtReplayOptions::default(),
    )
}

/// Verify and replay a sealed source store with an explicit optional peer
/// relationship context. The analysis option is not written into the evidence
/// container and must be supplied again to reproduce the same BGP4MP result.
pub fn replay_with_options(
    path: &Path,
    maximum: u64,
    mrt_limits: MrtLimits,
    limits: Limits,
    options: MrtReplayOptions,
) -> Result<MrtReplayArchive> {
    limits.validate()?;
    mrt_limits.validate()?;
    let bounds = bounds(&mrt_limits, &limits);
    let mut file = File::open(path)?;
    let metadata = file.metadata()?;
    // The source cap is much tighter than a caller's generic journal/disk cap.
    // Reject an impossible envelope BEFORE reserving or reading its large body.
    let maximum_envelope = STORE.envelope(&bounds)?;
    if !metadata.is_file()
        || metadata.len() > maximum
        || metadata.len() > as_u64(maximum_envelope, "bgp_mrt_store_disk")?
    {
        return Err(Error::limit("bgp_mrt_store_disk"));
    }
    if metadata.len() < as_u64(sealed::MINIMUM_BYTES, "bgp_mrt_store_bytes")? {
        return Err(store_error(Fault::Short));
    }
    let size = usize::try_from(metadata.len()).map_err(|_| Error::limit("bgp_mrt_store_disk"))?;
    let bytes = io_support::read_snapshot(&mut file, size)?;
    let opened = STORE.open(&bytes, &bounds)?;
    let batch = MrtBatch::parse(
        opened.source,
        MrtSource {
            source_id: opened.source_id,
            checkpoint_id: opened.checkpoint_id,
        },
        &mrt_limits,
    )?;
    archive::build_archive(batch, opened.terminal, opened.source, limits, options)
}

#[derive(Debug)]
struct UnsupportedRibEvidencePlan {
    count: usize,
    rib_entry_count: usize,
    output_growth: usize,
    retained_bytes: usize,
    work_units: usize,
}

fn unsupported_rib_evidence_json(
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
                ("record_index", record_index.number()),
                ("record_offset", record.offset.to_string().into()),
                ("record_sha256", record.sha256.clone().into()),
                ("entry_index", entry_index.number()),
            ]),
        ),
        (
            "attribute_block",
            Json::object([
                ("byte_length", attribute_bytes.number()),
                ("block_sha256", attribute_sha256.into()),
            ]),
        ),
    ])
}

fn preflight_unsupported_rib_evidence(
    batch: &MrtBatch,
    candidates: &[CollectorCandidate],
    expected_count: usize,
    output_remaining: usize,
    retained_remaining: usize,
    work_remaining: usize,
) -> Result<UnsupportedRibEvidencePlan> {
    const ZERO_SHA256: &str = "0000000000000000000000000000000000000000000000000000000000000000";
    let mut count = 0usize;
    let mut output_growth = 0usize;
    let mut row_work = 0usize;
    let rib_entry_count = visit_unsupported_rib_entries(
        batch,
        candidates,
        |record_index, entry_index, record, rib, entry| {
            count = count
                .checked_add(1)
                .ok_or_else(|| Error::limit("bgp_mrt_unsupported_rib_entries"))?;
            if count > expected_count {
                return Err(bad(
                    "bgp_mrt_unsupported_rib_entry",
                    entry_index,
                    "unsupported RIB count changed after replay construction",
                ));
            }
            let projection = unsupported_rib_evidence_json(
                record_index,
                entry_index,
                record,
                rib,
                entry.attributes.len(),
                ZERO_SHA256,
            );
            let available = output_remaining
                .checked_sub(output_growth)
                .ok_or_else(|| Error::limit("report_bytes"))?;
            let encoded_bytes = projection.encoded_len_bounded(available)?;
            output_growth = output_growth
                .checked_add(encoded_bytes)
                .and_then(|size| size.checked_add(usize::from(count > 1)))
                .ok_or_else(|| Error::limit("bgp_mrt_output"))?;
            let retained_bytes = output_growth
                .checked_add(2)
                .ok_or_else(|| Error::limit("bgp_mrt_retained"))?;
            let row_units = encoded_bytes
                .checked_mul(2)
                .and_then(|size| size.checked_add(entry.attributes.len()))
                .ok_or_else(|| Error::limit("bgp_state_work"))?;
            row_work = row_work
                .checked_add(row_units)
                .ok_or_else(|| Error::limit("bgp_state_work"))?;
            if output_growth > output_remaining {
                return Err(Error::limit("report_bytes"));
            }
            if retained_bytes > retained_remaining {
                return Err(Error::limit("bgp_mrt_retained"));
            }
            Ok(())
        },
    )?;
    if count != expected_count {
        return Err(bad(
            "bgp_mrt_unsupported_rib_entry",
            count,
            "unsupported RIB count changed after replay construction",
        ));
    }
    let retained_bytes = if count == 0 {
        0
    } else {
        output_growth
            .checked_add(2)
            .ok_or_else(|| Error::limit("bgp_mrt_retained"))?
    };
    let work_units = rib_entry_count
        .checked_mul(2)
        .and_then(|size| size.checked_add(row_work))
        .ok_or_else(|| Error::limit("bgp_state_work"))?;
    if work_units > work_remaining {
        return Err(Error::limit("bgp_state_work"));
    }
    if retained_bytes > retained_remaining {
        return Err(Error::limit("bgp_mrt_retained"));
    }
    Ok(UnsupportedRibEvidencePlan {
        count,
        rib_entry_count,
        output_growth,
        retained_bytes,
        work_units,
    })
}

fn materialize_unsupported_rib_evidence(
    batch: &MrtBatch,
    candidates: &[CollectorCandidate],
    expected_count: usize,
    expected_rib_entry_count: usize,
) -> Result<Vec<Json>> {
    let mut evidence = Vec::new();
    evidence
        .try_reserve_exact(expected_count)
        .map_err(|_| Error::limit("bgp_mrt_unsupported_rib_entries"))?;
    let rib_entry_count = visit_unsupported_rib_entries(
        batch,
        candidates,
        |record_index, entry_index, record, rib, entry| {
            if evidence.len() >= expected_count {
                return Err(bad(
                    "bgp_mrt_unsupported_rib_entry",
                    entry_index,
                    "unsupported RIB count grew after successful preflight",
                ));
            }
            let digest = sha256::hex(&sha256::digest(&entry.attributes));
            let evidence_row = unsupported_rib_evidence_json(
                record_index,
                entry_index,
                record,
                rib,
                entry.attributes.len(),
                &digest,
            );
            evidence.push(evidence_row);
            Ok(())
        },
    )?;
    if evidence.len() != expected_count || rib_entry_count != expected_rib_entry_count {
        return Err(bad(
            "bgp_mrt_unsupported_rib_entry",
            evidence.len(),
            "source traversal changed after successful preflight",
        ));
    }
    Ok(evidence)
}

/// Visit unsupported RIB entries without retaining an input-sized coordinate
/// list. Normalized candidates are emitted in source order; this zipper also
/// rejects candidate/source inconsistencies instead of silently misclassifying.
fn visit_unsupported_rib_entries<F>(
    batch: &MrtBatch,
    candidates: &[CollectorCandidate],
    mut visit: F,
) -> Result<usize>
where
    F: FnMut(
        usize,
        usize,
        &MrtRecord,
        &Rib,
        &crate::import::mrt::container::RibEntry,
    ) -> Result<()>,
{
    let mut candidate_index = 0usize;
    let mut rib_entry_count = 0usize;
    for (record_index, record) in batch.records.iter().enumerate() {
        let MrtBody::Rib(rib) = &record.body else {
            continue;
        };
        for (entry_index, entry) in rib.entries.iter().enumerate() {
            rib_entry_count = rib_entry_count
                .checked_add(1)
                .ok_or_else(|| Error::limit("bgp_mrt_rib_entries"))?;
            let coordinate = (record_index, entry_index);
            let mut supported = false;
            while let Some(candidate) = candidates.get(candidate_index) {
                let candidate_coordinate = (candidate.record_index, candidate.entry_index);
                if candidate_coordinate < coordinate {
                    return Err(bad(
                        "bgp_mrt_collector_candidate",
                        candidate_index,
                        "candidate source order is inconsistent with MRT RIB entries",
                    ));
                }
                if candidate_coordinate != coordinate {
                    break;
                }
                supported = true;
                candidate_index = candidate_index
                    .checked_add(1)
                    .ok_or_else(|| Error::limit("bgp_mrt_collector_candidate"))?;
            }
            if !supported {
                visit(record_index, entry_index, record, rib, entry)?;
            }
        }
    }
    if candidate_index != candidates.len() {
        return Err(bad(
            "bgp_mrt_collector_candidate",
            candidate_index,
            "candidate points outside the parsed RIB entries",
        ));
    }
    Ok(rib_entry_count)
}

/// Turn producer-reported BGP4MP decoder-generation advances into explicit
/// imported-session boundaries before any successor UPDATE observation is
/// reduced. Boundaries are emitted only for partitions already represented by
/// route candidates; they never synthesize route withdrawals. Each boundary
/// goes to `admit` before its partition's tracked context advances.
pub(crate) struct Bgp4mpGenerationBoundaryInput<'a> {
    pub(crate) contexts: &'a mut BTreeMap<(String, ImportPartition), ImportContext>,
    pub(crate) batch: &'a MrtBatch,
    pub(crate) record_index: usize,
    pub(crate) record: &'a crate::import::mrt::container::MrtRecord,
    pub(crate) event: &'a Bgp4mpEvent,
    pub(crate) limits: &'a Limits,
}

pub(crate) fn append_bgp4mp_generation_boundaries(
    input: Bgp4mpGenerationBoundaryInput<'_>,
    admit: &mut dyn FnMut(&ImportedBoundary) -> Result<()>,
) -> Result<()> {
    let Bgp4mpGenerationBoundaryInput {
        contexts,
        batch,
        record_index,
        record,
        event,
        limits,
    } = input;
    let Some((generation, reason)) = bgp4mp_reset_generation(event, record_index)? else {
        return Ok(());
    };
    // The replay built `event` from this batch's record, so its source and
    // checkpoint labels are this batch's.
    let session = event.session.as_deref().ok_or_else(|| {
        bad(
            "bgp_mrt_generation_boundary",
            record_index,
            "reset event has no session identity",
        )
    })?;
    let mut keys = Vec::new();
    keys.try_reserve(contexts.len())
        .map_err(|_| Error::limit("bgp_mrt_generation_contexts"))?;
    keys.extend(
        contexts
            .keys()
            .filter(|(known_session, partition)| {
                known_session == session && partition.checkpoint_id == batch.source.checkpoint_id
            })
            .cloned(),
    );

    for key in keys {
        let previous = contexts.get(&key).cloned().ok_or_else(|| {
            bad(
                "bgp_mrt_generation_boundary",
                record_index,
                "tracked import partition disappeared",
            )
        })?;
        if generation == previous.generation {
            continue;
        }
        if previous.generation.checked_add(1) != Some(generation) {
            return Err(bad(
                "bgp_mrt_generation_boundary",
                record_index,
                "source reset does not advance the tracked generation exactly once",
            ));
        }

        let end = record
            .offset
            .checked_add(12)
            .and_then(|offset| offset.checked_add(u64::from(record.length)))
            .filter(|end| *end <= batch.byte_length)
            .ok_or_else(|| Error::limit("bgp_mrt_generation_boundary_range"))?;
        let mut context = previous;
        let previous_generation = context.generation;
        context.generation = generation;
        context.direction = None;
        context.provenance = vec![SourceRange {
            start: record.offset,
            end,
            sha256: Some(record.sha256.clone()),
        }];
        let boundary = GenerationBoundary {
            previous_generation,
            reason: reason.to_owned(),
        };
        let record_id = format!(
            "mrt-bgp4mp-reset:{}:{}:{}:{}",
            record.offset, record.subtype, record_index, record.sha256
        );
        let imported = crate::import::context::imported_boundary(
            context.clone(),
            boundary,
            record_id,
            record_time_ns(record),
            limits,
        )?;
        admit(&imported)?;
        contexts.insert(key, context);
    }
    Ok(())
}

/// Admit a generation boundary's observation to an archive's observations,
/// charging its batch work.
fn admit_boundary(
    observations: &mut Vec<Observation>,
    observations_work: &mut usize,
    boundary: &ImportedBoundary,
    limits: &Limits,
) -> Result<()> {
    let observation = Observation::from_imported_boundary(boundary)?;
    *observations_work = observations_work
        .checked_add(observation.batch_work()?)
        .ok_or_else(|| Error::limit("bgp_state_work"))?;
    if *observations_work > limits.work {
        return Err(Error::limit("bgp_state_work"));
    }
    if observations.len() >= limits.elements {
        return Err(Error::limit("bgp_mrt_observations"));
    }
    observations
        .try_reserve(1)
        .map_err(|_| Error::limit("bgp_mrt_observations"))?;
    observations.push(observation);
    Ok(())
}

fn record_time_ns(record: &crate::import::mrt::container::MrtRecord) -> Option<i64> {
    let seconds = i64::from(record.time.seconds).checked_mul(1_000_000_000)?;
    let microseconds = i64::from(record.time.microseconds.unwrap_or(0)).checked_mul(1_000)?;
    seconds.checked_add(microseconds)
}

fn record_json(record: &crate::import::mrt::container::MrtRecord) -> Json {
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

const STORE: sealed::Format = sealed::Format {
    magic: MAGIC,
    version: VERSION,
    domain: SEAL_DOMAIN,
    error: store_error,
};

fn bounds(mrt_limits: &MrtLimits, limits: &Limits) -> sealed::Bounds {
    sealed::Bounds {
        label: LabelPolicy {
            max_bytes: limits.input_bytes.min(4096),
            printable: true,
        },
        source_bytes: mrt_limits.input_bytes,
    }
}

fn label_field(label: Label) -> &'static str {
    match label {
        Label::Source => "bgp_mrt_source",
        Label::Checkpoint => "bgp_mrt_checkpoint",
    }
}

fn check_label(value: &str, bounds: &sealed::Bounds, label: Label) -> Result<()> {
    if bounds.label.admits(value) {
        Ok(())
    } else {
        Err(store_error(Fault::LabelRejected(label)))
    }
}

/// The v1 error vocabulary of the sealed MRT source store.
fn store_error(fault: Fault) -> Error {
    const TRUNCATED: &str = "MRT source store is truncated";
    match fault {
        Fault::Short => Error::new(ErrorCode::Truncated, 0, "bgp_mrt_store", TRUNCATED),
        Fault::Size | Fault::Reserve => Error::limit("bgp_mrt_store_bytes"),
        Fault::Seal { at } => Error::new(
            ErrorCode::SourceMismatch,
            at as u64,
            "bgp_mrt_store_seal",
            "terminal digest does not match source store",
        ),
        Fault::Truncated { part, at } => {
            let field = match part {
                Part::Magic => "bgp_mrt_store_magic",
                Part::Version | Part::LabelLength(_) | Part::SourceLength => "bgp_mrt_integer",
                Part::Label(label) => label_field(label),
                Part::SourceDigest => "bgp_mrt_source_sha256",
                Part::Source => "bgp_mrt_source_bytes",
            };
            bad(field, at, TRUNCATED)
        }
        Fault::Magic => Error::new(
            ErrorCode::BadMagic,
            0,
            "bgp_mrt_store_magic",
            "not a BGP MRT source store",
        ),
        Fault::Version => Error::new(
            ErrorCode::UnsupportedVersion,
            8,
            "bgp_mrt_store_version",
            "unsupported BGP MRT source-store version",
        ),
        Fault::LabelLength(label) => Error::limit(label_field(label)),
        Fault::LabelUtf8(label, at) => bad(label_field(label), at, "MRT source label is not UTF-8"),
        Fault::LabelRejected(label) => bad(
            label_field(label),
            0,
            "nonempty bounded source label required",
        ),
        Fault::SourceLength => Error::limit("bgp_mrt_source_bytes"),
        Fault::Trailing { at } => bad("bgp_mrt_store", at, "trailing bytes before terminal digest"),
        Fault::SourceDigest => Error::new(
            ErrorCode::SourceMismatch,
            0,
            "bgp_mrt_source_sha256",
            "stored MRT source hash does not match bytes",
        ),
    }
}

fn increment(value: u64, field: &'static str) -> Result<u64> {
    value.checked_add(1).ok_or_else(|| Error::limit(field))
}

fn admit_source_event_bytes(current: usize, additional: usize, limits: &Limits) -> Result<()> {
    current
        .checked_add(additional)
        .filter(|n| *n <= limits.retained_bytes)
        .ok_or_else(|| Error::limit("bgp_mrt_source_events"))?;
    Ok(())
}

// Continuity parsing can grow pending decoder state. Read the actual owner
// frontier after those mutations, and include the returned cut collector while
// it remains held across native preparation and the later source-event clone.
fn held_cut_charge(cuts: &[ImportContinuityCut]) -> Result<usize> {
    cuts.iter().try_fold(0usize, |n, cut| {
        n.checked_add(cut.context.retained_charge()?)
            .and_then(|n| n.checked_add(cut.record_id.len()))
            .and_then(|n| n.checked_add(cut.reason.len()))
            .ok_or_else(|| Error::limit("bgp_mrt_source_events"))
    })
}
fn source_event_held_base(base: usize, cuts: &[ImportContinuityCut]) -> Result<usize> {
    base.checked_add(held_cut_charge(cuts)?)
        .ok_or_else(|| Error::limit("bgp_mrt_source_events"))
}
fn append_opaque_source_cut(
    cuts: &mut Vec<ImportContinuityCut>,
    gap: &ImportContinuityCut,
    base: usize,
    source_event_bytes: usize,
    limits: &Limits,
) -> Result<()> {
    let bytes = held_cut_charge(std::slice::from_ref(gap))?;
    admit_source_event_bytes(
        source_event_held_base(base, cuts)?
            .checked_add(source_event_bytes)
            .ok_or_else(|| Error::limit("bgp_mrt_source_events"))?,
        bytes,
        limits,
    )?;
    cuts.try_reserve(1)
        .map_err(|_| Error::limit("bgp_mrt_source_events"))?;
    cuts.push(gap.clone());
    Ok(())
}
fn native_external_retained(
    base: usize,
    sessions: &crate::import::mrt::bgp4mp_replay::ReplayState,
    cuts: &[ImportContinuityCut],
    limits: &Limits,
) -> Result<usize> {
    base.checked_add(sessions.retained_bytes(limits)?)
        .and_then(|n| n.checked_add(held_cut_charge(cuts).ok()?))
        .ok_or_else(|| Error::limit("bgp_mrt_source_events"))
}

/// One source event's borrowed parts. Nothing is copied until the event's
/// retained bytes and work are admitted.
struct SourceEventDraft<'a> {
    source_id: &'a str,
    checkpoint_id: &'a str,
    source_record_index: usize,
    observation_index: Option<usize>,
    kind: ImportedSourceEventKind,
    context: Option<&'a ImportContext>,
    cuts: &'a [ImportContinuityCut],
    native_continuity: &'a [crate::import::context::ImportedNativeContinuity],
    reference: &'a Json,
}

/// Retained bytes and work already held outside the source-event inventory.
#[derive(Clone, Copy)]
struct HeldBase {
    retained: usize,
    work: usize,
}

fn retain_source_event(
    events: &mut Vec<ImportedSourceEvent>,
    retained: &mut usize,
    work: &mut usize,
    base: HeldBase,
    draft: SourceEventDraft<'_>,
    limits: &Limits,
) -> Result<()> {
    let HeldBase {
        retained: base_retained,
        work: base_work,
    } = base;
    let SourceEventDraft {
        source_id,
        checkpoint_id,
        source_record_index,
        observation_index,
        kind,
        context,
        cuts,
        native_continuity,
        reference,
    } = draft;
    if events.len() >= limits.elements {
        return Err(Error::limit("bgp_mrt_source_events"));
    }
    let mut bytes = std::mem::size_of::<ImportedSourceEvent>()
        .checked_add(crate::budget::json_memory(reference))
        .and_then(|n| n.checked_add(source_id.len()))
        .and_then(|n| n.checked_add(checkpoint_id.len()))
        .ok_or_else(|| Error::limit("bgp_mrt_source_events"))?;
    if let Some(context) = context {
        bytes = bytes
            .checked_add(context.retained_charge()?)
            .ok_or_else(|| Error::limit("bgp_mrt_source_events"))?;
    }
    for cut in cuts {
        bytes = bytes
            .checked_add(cut.context.retained_charge()?)
            .and_then(|n| n.checked_add(cut.record_id.len()))
            .and_then(|n| n.checked_add(cut.reason.len()))
            .ok_or_else(|| Error::limit("bgp_mrt_source_events"))?;
    }
    let native_bytes = crate::import::context::native_continuity_charge(
        native_continuity,
        "bgp_mrt_source_events",
    )?;
    bytes = bytes
        .checked_add(native_bytes)
        .ok_or_else(|| Error::limit("bgp_mrt_source_events"))?;
    if native_continuity.len() > limits.elements {
        return Err(Error::limit("bgp_mrt_source_events"));
    }
    admit_source_event_bytes(
        base_retained
            .checked_add(*retained)
            .ok_or_else(|| Error::limit("bgp_mrt_source_events"))?,
        bytes,
        limits,
    )?;
    let next_work = work
        .checked_add(
            bytes
                .checked_mul(8)
                .ok_or_else(|| Error::limit("bgp_mrt_source_event_work"))?,
        )
        .filter(|n| n.checked_add(base_work).is_some_and(|n| n <= limits.work))
        .ok_or_else(|| Error::limit("bgp_mrt_source_event_work"))?;
    events
        .try_reserve(1)
        .map_err(|_| Error::limit("bgp_mrt_source_events"))?;
    events.push(ImportedSourceEvent::new(
        SourceEventIdentity {
            source_id: source_id.into(),
            checkpoint_id: checkpoint_id.into(),
            source_record_index,
            observation_index,
        },
        kind,
        context.cloned(),
        cuts.to_vec(),
        native_continuity.to_vec(),
        reference.clone(),
    )?);
    *retained += bytes;
    *work = next_work;
    Ok(())
}

fn retain_bgp4mp_event(
    events: &mut Vec<Bgp4mpEvent>,
    total_bytes: &mut usize,
    event: Bgp4mpEvent,
    limits: &Limits,
) -> Result<()> {
    if events.len() >= limits.elements {
        return Err(Error::limit("bgp_mrt_events"));
    }
    let remaining = limits
        .retained_bytes
        .checked_sub(*total_bytes)
        .ok_or_else(|| Error::limit("bgp_mrt_retained"))?;
    let size = event
        .json()
        .encoded_len_bounded(remaining.min(limits.output_bytes))?;
    *total_bytes = total_bytes
        .checked_add(size)
        .filter(|bytes| *bytes <= limits.retained_bytes)
        .ok_or_else(|| Error::limit("bgp_mrt_retained"))?;
    events
        .try_reserve(1)
        .map_err(|_| Error::limit("bgp_mrt_events"))?;
    events.push(event);
    Ok(())
}

fn as_u64(value: usize, field: &'static str) -> Result<u64> {
    u64::try_from(value).map_err(|_| Error::limit(field))
}

fn decode_hex_32(value: &str) -> Result<[u8; 32]> {
    require_sha256_hex(
        value,
        "bgp_mrt_source_sha256",
        "expected 64 lowercase hexadecimal digits",
    )?;
    let mut output = [0u8; 32];
    for (index, byte) in output.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
            .map_err(|_| bad("bgp_mrt_source_sha256", index * 2, "invalid digest"))?;
    }
    Ok(output)
}

impl MrtReplayArchive {
    /// Offline session candidates rebuilt from exact source records. Context,
    /// source clock, trust labels and full witnesses remain in candidate_state.
    pub fn bgp4mp_rib_json(&self, session: Option<&str>) -> Json {
        rib_support::rib_json(&self.bgp4mp_rib, session)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn digest_parser_rejects_signed_and_non_ascii_hex_pairs() {
        assert_eq!(decode_hex_32(&"0a".repeat(32)).unwrap(), [10; 32]);
        for invalid_pair in ["+a", "-a", "AA", "é"] {
            let invalid = format!("{invalid_pair}{}", "0a".repeat(31));
            assert_eq!(invalid.len(), 64);
            assert!(decode_hex_32(&invalid).is_err(), "pair {invalid_pair}");
        }
    }

    fn path(label: &str) -> std::path::PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let serial = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "pcap-bgp-mrt-store-{label}-{}-{nonce}-{serial}",
            std::process::id()
        ))
    }

    fn record(seconds: u32, kind: u16, subtype: u16, body: &[u8]) -> Vec<u8> {
        let mut value = Vec::new();
        value.extend_from_slice(&seconds.to_be_bytes());
        value.extend_from_slice(&kind.to_be_bytes());
        value.extend_from_slice(&subtype.to_be_bytes());
        value.extend_from_slice(&(body.len() as u32).to_be_bytes());
        value.extend_from_slice(body);
        value
    }

    fn source() -> MrtSource {
        MrtSource {
            source_id: "collector-a".into(),
            checkpoint_id: "dump-7".into(),
        }
    }

    #[test]
    fn unsupported_rib_evidence_preflight_enforces_exact_growth_and_work_caps() {
        let mut batch = MrtBatch::parse(&mrt(), source(), &MrtLimits::default()).unwrap();
        let (expected_count, attribute_len) = {
            let MrtBody::Rib(rib) = &mut batch.records[1].body else {
                panic!("fixture record 1 is a RIB")
            };
            let entry = rib.entries[0].clone();
            rib.entries.extend(std::iter::repeat_n(entry, 63));
            (rib.entries.len(), rib.entries[0].attributes.len())
        };
        let measured = preflight_unsupported_rib_evidence(
            &batch,
            &[],
            expected_count,
            usize::MAX,
            usize::MAX,
            usize::MAX,
        )
        .unwrap();
        assert_eq!(measured.count, expected_count);
        assert_eq!(measured.rib_entry_count, expected_count);
        assert!(
            measured.work_units > measured.output_growth + expected_count * attribute_len,
            "work accounting includes repeated sizing/materialization and source traversal"
        );
        assert!(
            preflight_unsupported_rib_evidence(
                &batch,
                &[],
                expected_count,
                measured.output_growth,
                measured.retained_bytes,
                measured.work_units,
            )
            .is_ok(),
            "each independently measured budget must accept an exact fit"
        );
        assert!(preflight_unsupported_rib_evidence(
            &batch,
            &[],
            expected_count,
            measured.output_growth - 1,
            measured.retained_bytes,
            measured.work_units,
        )
        .is_err());
        assert!(preflight_unsupported_rib_evidence(
            &batch,
            &[],
            expected_count,
            measured.output_growth,
            measured.retained_bytes - 1,
            measured.work_units,
        )
        .is_err());
        assert!(preflight_unsupported_rib_evidence(
            &batch,
            &[],
            expected_count,
            measured.output_growth,
            measured.retained_bytes,
            measured.work_units - 1,
        )
        .is_err());
    }

    fn mrt() -> Vec<u8> {
        let mut table = vec![
            192, 0, 2, 1, 0, 1, b'v', 0, 1, 2, 192, 0, 2, 2, 203, 0, 113, 9,
        ];
        table.extend_from_slice(&65551u32.to_be_bytes());
        let table = record(11, 13, 1, &table);
        let mut attributes = vec![0x40, 1, 1, 0, 0x40, 2, 6, 2, 1];
        attributes.extend_from_slice(&65551u32.to_be_bytes());
        attributes.extend_from_slice(&[0x40, 3, 4, 192, 0, 2, 9]);
        let mut rib = vec![0, 0, 0, 7, 24, 203, 0, 113, 0, 1, 0, 0];
        rib.extend_from_slice(&10u32.to_be_bytes());
        rib.extend_from_slice(&(attributes.len() as u16).to_be_bytes());
        rib.extend_from_slice(&attributes);
        let mut bgp4mp = Vec::new();
        bgp4mp.extend_from_slice(&65551u32.to_be_bytes());
        bgp4mp.extend_from_slice(&65552u32.to_be_bytes());
        bgp4mp.extend_from_slice(&2u16.to_be_bytes());
        bgp4mp.extend_from_slice(&1u16.to_be_bytes());
        bgp4mp.extend_from_slice(&[203, 0, 113, 9, 192, 0, 2, 1]);
        bgp4mp.extend_from_slice(&[0xff; 16]);
        bgp4mp.extend_from_slice(&19u16.to_be_bytes());
        bgp4mp.push(4);
        [table, record(12, 13, 2, &rib), record(21, 16, 4, &bgp4mp)].concat()
    }

    /// Independently assemble one peer-index table followed by many ordinary
    /// TABLE_DUMP_V2 IPv4-unicast RIB records. Every record has a distinct /32
    /// and source occurrence, so the scale test exercises admission rather than
    /// collapsing repeated observations.
    fn many_ribs(entries: usize) -> Vec<u8> {
        let mut table = vec![
            192, 0, 2, 1, 0, 1, b'v', 0, 1, 2, 192, 0, 2, 2, 203, 0, 113, 9,
        ];
        table.extend_from_slice(&65551u32.to_be_bytes());
        let mut bytes = record(11, 13, 1, &table);
        let mut attributes = vec![0x40, 1, 1, 0, 0x40, 2, 6, 2, 1];
        attributes.extend_from_slice(&65551u32.to_be_bytes());
        attributes.extend_from_slice(&[0x40, 3, 4, 192, 0, 2, 9]);
        for index in 0..entries {
            let sequence = u32::try_from(index).expect("test sequence fits MRT field");
            let address = 0x0a00_0000u32
                .checked_add(sequence)
                .expect("test prefix fits IPv4");
            let mut rib = Vec::new();
            rib.extend_from_slice(&sequence.to_be_bytes());
            rib.push(32);
            rib.extend_from_slice(&address.to_be_bytes());
            rib.extend_from_slice(&1u16.to_be_bytes());
            rib.extend_from_slice(&0u16.to_be_bytes());
            rib.extend_from_slice(&10u32.to_be_bytes());
            rib.extend_from_slice(
                &u16::try_from(attributes.len())
                    .expect("test attributes fit MRT field")
                    .to_be_bytes(),
            );
            rib.extend_from_slice(&attributes);
            bytes.extend_from_slice(&record(12, 13, 2, &rib));
        }
        bytes
    }

    /// Independently assemble many peer-index/RIB series so normalization must
    /// resolve peer tables throughout a large source-ordered record vector.
    fn many_peer_tables(entries: usize) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut attributes = vec![0x40, 1, 1, 0, 0x40, 2, 6, 2, 1];
        attributes.extend_from_slice(&65551u32.to_be_bytes());
        attributes.extend_from_slice(&[0x40, 3, 4, 192, 0, 2, 9]);
        for index in 0..entries {
            let sequence = u32::try_from(index).expect("test sequence fits MRT field");
            let mut table = vec![192, 0, 2, 1, 0, 1, b'v', 0, 1, 2, 192, 0, 2, 2];
            let peer_address = 0xcb00_7109u32
                .checked_add(sequence)
                .expect("test peer address fits IPv4");
            table.extend_from_slice(&peer_address.to_be_bytes());
            table.extend_from_slice(
                &65551u32
                    .checked_add(sequence)
                    .expect("test ASN fits MRT field")
                    .to_be_bytes(),
            );
            bytes.extend_from_slice(&record(sequence + 11, 13, 1, &table));

            let mut rib = Vec::new();
            rib.extend_from_slice(&sequence.to_be_bytes());
            rib.push(32);
            rib.extend_from_slice(
                &0x0a00_0000u32
                    .checked_add(sequence)
                    .expect("test prefix fits IPv4")
                    .to_be_bytes(),
            );
            rib.extend_from_slice(&1u16.to_be_bytes());
            rib.extend_from_slice(&0u16.to_be_bytes());
            rib.extend_from_slice(&10u32.to_be_bytes());
            rib.extend_from_slice(
                &u16::try_from(attributes.len())
                    .expect("test attributes fit MRT field")
                    .to_be_bytes(),
            );
            rib.extend_from_slice(&attributes);
            bytes.extend_from_slice(&record(sequence + 12, 13, 2, &rib));
        }
        bytes
    }

    #[test]
    fn sealed_source_replays_through_shared_state_without_inventing_direction() {
        let path = path("replay");
        let bytes = mrt();
        let archive = create(
            &path,
            &bytes,
            source(),
            1024 * 1024,
            MrtLimits::default(),
            Limits::default(),
        )
        .unwrap();
        assert_eq!(archive.candidates.len(), 1);
        assert_eq!(archive.bgp4mp_messages, 1);
        assert_eq!(archive.candidates[0].prefix.address, "203.0.113.0");
        assert_eq!(archive.candidates[0].checkpoint_id, "dump-7");
        assert_eq!(archive.candidates[0].observation_index, 0);
        assert_eq!(archive.candidates[0].route_index, 0);
        assert_eq!(
            archive
                .candidate_observation(&archive.candidates[0])
                .unwrap()
                .routes()[0]
                .prefix()
                .address,
            "203.0.113.0"
        );
        assert!(archive.state.routes().is_empty());
        assert_eq!(archive.state.observations().len(), 1);
        let replayed = replay(&path, 1024 * 1024, MrtLimits::default(), Limits::default()).unwrap();
        assert_eq!(replayed.receipt.source_sha256, sha256::digest(&bytes));
        assert_eq!(replayed.candidates[0].session, "mrt:0:0");
        assert!(replayed
            .state
            .encode()
            .contains("\"status\":\"missing_scope\""));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn multi_record_rib_reduction_and_retained_output_growth_are_bounded() {
        let small_path = path("scale-small");
        let large_path = path("scale-large");
        let limits = Limits {
            fields: 65_536,
            elements: 1024,
            depth: 64,
            active: 128,
            retained_bytes: 16 * 1024 * 1024,
            work: 32 * 1024 * 1024,
            output_bytes: 16 * 1024 * 1024,
            ..Limits::default()
        };
        let small = create(
            &small_path,
            &many_ribs(128),
            source(),
            4 * 1024 * 1024,
            MrtLimits::default(),
            limits.clone(),
        )
        .unwrap();
        let large = create(
            &large_path,
            &many_ribs(256),
            source(),
            4 * 1024 * 1024,
            MrtLimits::default(),
            limits.clone(),
        )
        .unwrap();

        assert_eq!(small.candidates.len(), 128);
        assert_eq!(large.candidates.len(), 256);
        assert_eq!(small.state.observations().len(), 128);
        assert_eq!(large.state.observations().len(), 256);
        assert!(large.state.last_work() <= limits.work);
        assert!(large.state.retained_bytes() <= small.state.retained_bytes() * 3);
        let small_output = small.json().encode_bounded(limits.output_bytes).unwrap();
        let large_output = large.json().encode_bounded(limits.output_bytes).unwrap();
        assert!(large_output.len() <= small_output.len() * 3);
        let candidate_line = large.candidates[0]
            .json()
            .encode_bounded(limits.output_bytes)
            .unwrap();
        assert!(candidate_line.contains("\"observation_index\""));
        assert!(!candidate_line.contains("\"normalized_observation\""));
        for candidate in &large.candidates {
            let observation = large.candidate_observation(candidate).unwrap();
            assert!(candidate.route_index < observation.routes().len());
        }

        std::fs::remove_file(small_path).unwrap();
        std::fs::remove_file(large_path).unwrap();
    }

    #[test]
    fn peer_table_resolution_stays_logarithmic_across_many_rib_series() {
        let source_path = path("peer-table-index");
        let limits = Limits {
            fields: 65_536,
            elements: 1024,
            depth: 64,
            active: 128,
            retained_bytes: 16 * 1024 * 1024,
            work: 32 * 1024 * 1024,
            output_bytes: 16 * 1024 * 1024,
            ..Limits::default()
        };
        let archive = create(
            &source_path,
            &many_peer_tables(256),
            source(),
            4 * 1024 * 1024,
            MrtLimits::default(),
            limits,
        )
        .unwrap();
        let records = &archive.batch.records;
        assert_eq!(records.len(), 512);
        let maximum_probes = (usize::BITS - records.len().leading_zeros()) as usize + 1;
        let mut rib_count = 0usize;
        for record in records {
            let MrtBody::Rib(rib) = &record.body else {
                continue;
            };
            let (table_index, probes) = archive
                .batch
                .record_index_by_offset(rib.peer_table_offset)
                .unwrap();
            assert!(probes <= maximum_probes);
            let table_record = &records[table_index];
            assert_eq!(table_record.sha256.as_str(), rib.peer_table_sha256.as_str());
            assert!(matches!(&table_record.body, MrtBody::PeerIndex(_)));
            rib_count += 1;
        }
        assert_eq!(rib_count, 256);
        assert_eq!(archive.candidates.len(), 256);

        std::fs::remove_file(source_path).unwrap();
    }

    #[test]
    fn semantic_or_output_rejection_precedes_destination_creation() {
        let path = path("atomic");
        let limits = Limits {
            output_bytes: 1,
            ..Limits::default()
        };
        assert!(create(
            &path,
            &mrt(),
            source(),
            1024 * 1024,
            MrtLimits::default(),
            limits,
        )
        .is_err());
        assert!(!path.exists());
    }

    #[test]
    fn every_truncation_tamper_and_trailing_byte_is_rejected() {
        let complete = path("complete");
        let probe = path("probe");
        create(
            &complete,
            &mrt(),
            source(),
            1024 * 1024,
            MrtLimits::default(),
            Limits::default(),
        )
        .unwrap();
        let bytes = std::fs::read(&complete).unwrap();
        for cut in 0..bytes.len() {
            std::fs::write(&probe, &bytes[..cut]).unwrap();
            assert!(
                replay(&probe, 1024 * 1024, MrtLimits::default(), Limits::default()).is_err(),
                "truncation at {cut} was accepted"
            );
        }
        let mut tampered = bytes.clone();
        tampered[20] ^= 1;
        std::fs::write(&probe, tampered).unwrap();
        assert!(replay(&probe, 1024 * 1024, MrtLimits::default(), Limits::default()).is_err());
        let mut trailing = bytes.clone();
        trailing.push(0);
        std::fs::write(&probe, trailing).unwrap();
        assert!(replay(&probe, 1024 * 1024, MrtLimits::default(), Limits::default()).is_err());
        std::fs::remove_file(complete).unwrap();
        std::fs::remove_file(probe).unwrap();
    }
}

#[cfg(test)]
mod source_event_budget_tests {
    use super::*;

    #[test]
    fn pending_continuity_growth_is_refreshed_before_native_carrier_copy() {
        use crate::rib::adj_rib_in::{AdjRibIn, RibEvent, RibEventKind, RibScope};
        use crate::session::observer::SourcePartition;
        let high = Limits::default();
        let mut body = vec![0; 8];
        body.extend(7u16.to_be_bytes());
        body.extend(1u16.to_be_bytes());
        body.extend([198, 51, 100, 1, 198, 51, 100, 2]);
        body.extend([0xff; 16]);
        body.extend(20u16.to_be_bytes());
        body.extend([4, 0]);
        let mut raw = 1u32.to_be_bytes().to_vec();
        raw.extend(16u16.to_be_bytes());
        raw.extend(4u16.to_be_bytes());
        raw.extend((body.len() as u32).to_be_bytes());
        raw.extend(body);
        let batch = MrtBatch::parse(
            &raw,
            MrtSource {
                source_id: "budget-source".into(),
                checkpoint_id: "budget-checkpoint".into(),
            },
            &MrtLimits::default(),
        )
        .unwrap();
        let mut sessions = crate::import::mrt::bgp4mp_replay::ReplayState::default();
        let replay = crate::import::mrt::bgp4mp_replay::replay_message_record(
            &batch,
            0,
            &batch.records[0],
            batch.bgp4mp_message_source_range(0).unwrap().unwrap(),
            &high,
            &mut sessions,
        )
        .unwrap();
        let stale = sessions.retained_bytes(&high).unwrap();
        let (cuts, cut_work) = sessions
            .continuity_cuts(&batch, 0, &batch.records[0], &replay.event, None, &high)
            .unwrap();
        let current = sessions.retained_bytes(&high).unwrap();
        assert!(current > stale);
        assert_eq!(cuts.len(), 1);
        // Independent context/string census for the original held cut.
        let c = &cuts[0].context;
        let context_bytes = 1024
            + c.source_id.len()
            + c.source_schema.len()
            + c.source_version.as_ref().map_or(0, String::len)
            + c.clock.clock_id.as_ref().map_or(0, String::len)
            + c.batch.batch_id.as_ref().map_or(0, String::len)
            + c.batch.sha256.as_ref().map_or(0, String::len)
            + c.checkpoint_id.len()
            + c.session.len()
            + c.peer.as_ref().map_or(0, String::len)
            + c.local.as_ref().map_or(0, String::len)
            + c.provenance
                .iter()
                .map(|r| 128 + r.sha256.as_ref().map_or(0, String::len))
                .sum::<usize>();
        let held = context_bytes + cuts[0].record_id.len() + cuts[0].reason.len();
        let event = RibEvent {
            scope: RibScope {
                source: SourcePartition::from_import_context(c, &high).unwrap(),
                session: c.session.clone(),
                generation: c.generation,
                direction: c.direction,
                peer: c.peer.clone(),
            },
            record_id: cuts[0].record_id.clone(),
            kind: RibEventKind::Gap {
                reason: cuts[0].reason.clone(),
            },
        };
        let mut direct = AdjRibIn::for_embedded_projection(high.clone()).unwrap();
        direct.apply(event.clone()).unwrap();
        let carrier = std::mem::size_of::<crate::import::context::ImportedNativeContinuity>()
            + event.scope.source.source_id.len()
            + event.scope.source.partition_id.len()
            + event.scope.session.len()
            + event.scope.peer.as_ref().map_or(0, String::len)
            + event.record_id.len()
            + cuts[0].reason.len();
        let exact = 17 + current + held + direct.retained_bytes() + carrier;
        for cap in [exact, exact - 1] {
            let limits = Limits {
                retained_bytes: cap,
                ..high.clone()
            };
            let external = native_external_retained(17, &sessions, &cuts, &limits).unwrap();
            assert_eq!(external, 17 + current + held);
            let mut rib = AdjRibIn::for_embedded_projection(high.clone()).unwrap();
            let mut effects = Vec::new();
            let result = crate::import::context::apply_native_event(
                &mut rib,
                event.clone(),
                None,
                &mut effects,
                (external, cut_work, 1, 8),
                &limits,
            );
            assert_eq!(result.is_ok(), cap == exact);
            if cap < exact {
                assert!(rib.events().is_empty());
                assert!(effects.is_empty());
                assert_eq!((rib.retained_bytes(), rib.accounted_work()), (0, 0));
            }
        }
        // A limit admitting the stale decoder view must fail the fresh seam.
        let cap = exact - (current - stale);
        let limits = Limits {
            retained_bytes: cap,
            ..high
        };
        let external = native_external_retained(17, &sessions, &cuts, &limits).unwrap();
        let mut rib = AdjRibIn::for_embedded_projection(Limits::default()).unwrap();
        let mut effects = Vec::new();
        assert!(crate::import::context::apply_native_event(
            &mut rib,
            event,
            None,
            &mut effects,
            (external, cut_work, 1, 8),
            &limits
        )
        .is_err());
        assert!(rib.events().is_empty());
        assert!(effects.is_empty());
    }

    #[test]
    fn opaque_update_appended_cut_is_held_before_source_event_clone() {
        fn message(kind: u8, body: &[u8]) -> Vec<u8> {
            let mut b = vec![255; 16];
            b.extend(((19 + body.len()) as u16).to_be_bytes());
            b.push(kind);
            b.extend(body);
            b
        }
        fn record(subtype: u16, payload: &[u8]) -> Vec<u8> {
            let mut body = vec![0xfd, 0xe9, 0xfd, 0xe8, 0, 7, 0, 1];
            body.extend([198, 51, 100, 1, 198, 51, 100, 2]);
            body.extend(payload);
            let mut raw = 100u32.to_be_bytes().to_vec();
            raw.extend(16u16.to_be_bytes());
            raw.extend(subtype.to_be_bytes());
            raw.extend((body.len() as u32).to_be_bytes());
            raw.extend(body);
            raw
        }
        let mut attrs = vec![
            0x40, 1, 1, 0, 0x40, 2, 4, 2, 1, 0xfd, 0xe9, 0x40, 3, 4, 198, 51, 100, 1, 0x40, 5, 4,
            0, 0, 0, 100,
        ];
        attrs.extend([
            0x80, 14, 13, 0, 25, 1, 4, 198, 51, 100, 1, 0, 24, 203, 0, 113,
        ]);
        let mut update = vec![0, 0];
        update.extend((attrs.len() as u16).to_be_bytes());
        update.extend(attrs);
        let raw = [
            record(0, &[0, 3, 0, 4]),
            record(1, &message(1, &[4, 0xfd, 0xe9, 0, 90, 198, 51, 100, 1, 0])),
            record(6, &message(1, &[4, 0xfd, 0xe8, 0, 90, 198, 51, 100, 2, 0])),
            record(0, &[0, 4, 0, 5]),
            record(0, &[0, 5, 0, 6]),
            record(1, &message(2, &update)),
        ]
        .concat();
        let high = Limits::default();
        let batch = MrtBatch::parse(
            &raw,
            MrtSource {
                source_id: "opaque-source".into(),
                checkpoint_id: "opaque-checkpoint".into(),
            },
            &MrtLimits::default(),
        )
        .unwrap();
        let mut sessions = crate::import::mrt::bgp4mp_replay::ReplayState::with_peer_relationship(
            Some(bgp::PeerRelationship::Internal),
        );
        let mut final_replay = None;
        for (i, r) in batch.records.iter().enumerate() {
            let MrtBody::Bgp4mp(outer) = &r.body else {
                panic!("BGP4MP fixture")
            };
            if matches!(outer.payload, Bgp4mpPayload::State { .. }) {
                crate::import::mrt::bgp4mp_replay::replay_state_record(
                    &batch,
                    i,
                    r,
                    &high,
                    &mut sessions,
                )
                .unwrap();
            } else {
                final_replay = Some(
                    crate::import::mrt::bgp4mp_replay::replay_message_record(
                        &batch,
                        i,
                        r,
                        batch.bgp4mp_message_source_range(i).unwrap().unwrap(),
                        &high,
                        &mut sessions,
                    )
                    .unwrap(),
                );
            }
        }
        let replay = final_replay.unwrap();
        let gap = replay
            .continuity_gap
            .as_ref()
            .expect("real opaque UPDATE gap");
        assert!(replay.observation.is_some());
        let c = &gap.context;
        let context_bytes = 1024
            + c.source_id.len()
            + c.source_schema.len()
            + c.source_version.as_ref().map_or(0, String::len)
            + c.clock.clock_id.as_ref().map_or(0, String::len)
            + c.batch.batch_id.as_ref().map_or(0, String::len)
            + c.batch.sha256.as_ref().map_or(0, String::len)
            + c.checkpoint_id.len()
            + c.session.len()
            + c.peer.as_ref().map_or(0, String::len)
            + c.local.as_ref().map_or(0, String::len)
            + c.provenance
                .iter()
                .map(|r| 128 + r.sha256.as_ref().map_or(0, String::len))
                .sum::<usize>();
        let cut_bytes = context_bytes + gap.record_id.len() + gap.reason.len();
        fn heap(v: &Json) -> usize {
            match v {
                Json::String(s) => s.capacity(),
                Json::Array(a) => {
                    a.capacity() * std::mem::size_of::<Json>() + a.iter().map(heap).sum::<usize>()
                }
                Json::Object(o) => {
                    o.capacity() * std::mem::size_of::<(&str, Json)>()
                        + o.iter().map(|(_, v)| heap(v)).sum::<usize>()
                }
                _ => 0,
            }
        }
        let event_bytes = std::mem::size_of::<ImportedSourceEvent>()
            + std::mem::size_of::<Json>()
            + heap(replay.event.json())
            + c.source_id.len()
            + c.checkpoint_id.len()
            + cut_bytes;
        // Use the same append and current-held-base seams as production. The
        // initial copy must be admitted before cloning the original gap.
        let base = 17;
        for cap in [base + cut_bytes, base + cut_bytes - 1] {
            let mut cuts = Vec::new();
            let result = append_opaque_source_cut(
                &mut cuts,
                gap,
                base,
                0,
                &Limits {
                    retained_bytes: cap,
                    ..high.clone()
                },
            );
            assert_eq!(result.is_ok(), cap == base + cut_bytes);
            if result.is_err() {
                assert!(cuts.is_empty());
            }
        }
        for cap in [
            base + cut_bytes + event_bytes,
            base + cut_bytes + event_bytes - 1,
        ] {
            let mut cuts = Vec::new();
            append_opaque_source_cut(&mut cuts, gap, base, 0, &high).unwrap();
            let held = source_event_held_base(base, &cuts).unwrap();
            assert_eq!(held, base + cut_bytes);
            let mut events = Vec::new();
            let mut bytes = 0;
            let mut work = 0;
            let result = retain_source_event(
                &mut events,
                &mut bytes,
                &mut work,
                HeldBase {
                    retained: held,
                    work: 0,
                },
                SourceEventDraft {
                    source_id: &c.source_id,
                    checkpoint_id: &c.checkpoint_id,
                    source_record_index: 0,
                    observation_index: None,
                    kind: ImportedSourceEventKind::ContinuityGap,
                    context: None,
                    cuts: &cuts,
                    native_continuity: &[],
                    reference: replay.event.json(),
                },
                &Limits {
                    retained_bytes: cap,
                    ..high.clone()
                },
            );
            assert_eq!(result.is_ok(), cap == base + cut_bytes + event_bytes);
            if result.is_err() {
                assert!(events.is_empty());
                assert_eq!((bytes, work), (0, 0));
                assert_eq!(cuts.len(), 1);
            } else {
                assert_eq!(bytes, event_bytes);
                assert_eq!(events[0].continuity_cuts, cuts);
            }
        }
    }

    #[test]
    fn source_event_precopy_exact_retained_and_work_peak_reject_one_below() {
        let context = ImportContext {
            source_id: "finite-source".into(),
            source_schema: "finite-schema".into(),
            source_version: None,
            clock: bgp_import::ObservationClock::default(),
            batch: bgp_import::SourceBatch {
                batch_id: Some("finite-batch".into()),
                sha256: None,
                byte_length: Some(10),
            },
            checkpoint_id: "finite-checkpoint".into(),
            session: "finite-session".into(),
            generation: 0,
            direction: Some(0),
            peer: None,
            local: None,
            provenance: vec![SourceRange {
                start: 0,
                end: 10,
                sha256: None,
            }],
        };
        let cuts = vec![ImportContinuityCut {
            context: context.clone(),
            record_id: "original-gap".into(),
            reason: "original-reason".into(),
        }];
        let reference = Json::object([("original", "source-event".into())]);
        let mut events = Vec::new();
        let mut retained = 0;
        let mut work = 0;
        let draft = || SourceEventDraft {
            source_id: "finite-source",
            checkpoint_id: "finite-checkpoint",
            source_record_index: 0,
            observation_index: None,
            kind: ImportedSourceEventKind::ContinuityGap,
            context: Some(&context),
            cuts: &cuts,
            native_continuity: &[],
            reference: &reference,
        };
        let base = HeldBase {
            retained: 0,
            work: 0,
        };
        retain_source_event(
            &mut events,
            &mut retained,
            &mut work,
            base,
            draft(),
            &Limits::default(),
        )
        .unwrap();
        for below in [false, true] {
            for work_cap in [false, true] {
                let limits = if work_cap {
                    Limits {
                        work: work - usize::from(below),
                        ..Limits::default()
                    }
                } else {
                    Limits {
                        retained_bytes: retained - usize::from(below),
                        ..Limits::default()
                    }
                };
                let mut events = Vec::new();
                let mut bytes = 0;
                let mut units = 0;
                let result = retain_source_event(
                    &mut events,
                    &mut bytes,
                    &mut units,
                    base,
                    draft(),
                    &limits,
                );
                assert_eq!(result.is_ok(), !below);
                if below {
                    assert!(events.is_empty());
                    assert_eq!((bytes, units), (0, 0));
                } else {
                    assert_eq!((bytes, units), (retained, work));
                }
            }
        }
    }
}
