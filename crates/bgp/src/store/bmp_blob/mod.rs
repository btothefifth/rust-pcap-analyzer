//! Sealed raw BMP file evidence. Fresh replay always verifies and reparses bytes.
use crate::import::bmp::container::{self as bgp_bmp, BmpBatch, BmpLimits, BmpSource};
use crate::import::event::BmpEvent;
use crate::model::source::ImportContext;
use crate::render::claims;
use crate::rib::adj_rib_in::{AdjRibIn, RibEvent, RibEventKind, RibScope};
use crate::rib::legacy::candidate_state::CandidateState;
use crate::session::observer::SourcePartition;
use crate::wire::PeerRelationship;
use pcap_evidence_core::depth::{bad, Limits};
use pcap_evidence_core::json::Integer;
use pcap_evidence_core::sealed::{self, Fault, LabelPolicy};
use pcap_evidence_core::{json::Json, sha256, Error, ErrorCode, Result};
use std::fs::File;
use std::io::Read;
use std::path::Path;
mod output;

pub const SCHEMA: &str = "pcap-evidence.bgp.bmp-source-store.v2";
pub const REPLAY_SCHEMA: &str = "pcap-evidence.bgp.bmp-replay.v1";
pub const MAGIC: &[u8; 8] = b"PCBBMP01";
const VERSION: u16 = 1;
/// The seal domain of the `PCBBMP01` format. It names the receipt id the format was
/// introduced with and stays with the binary format, not with the receipt's JSON id.
const SEAL_DOMAIN: &[u8] = b"pcap-evidence.bgp.bmp-source-store.v1\0";
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BmpReplayOptions {
    pub peer_relationship: Option<PeerRelationship>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BmpStoreReceipt {
    pub source_id: String,
    pub checkpoint_id: String,
    pub source_sha256: [u8; 32],
    pub source_bytes: u64,
    pub terminal_sha256: [u8; 32],
    pub records: u64,
}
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
pub struct BmpReplayArchive {
    pub receipt: BmpStoreReceipt,
    pub state: CandidateState,
    pub bmp_rib: AdjRibIn,
    /// BMP replay events in source order; each renders its `bmp-event.v1`
    /// document through `json()`.
    pub bmp_events: Vec<BmpEvent>,
    pub source_events: Vec<crate::import::context::ImportedSourceEvent>,
    pub peer_relationship: Option<PeerRelationship>,
    batch: BmpBatch,
}
impl BmpReplayArchive {
    pub fn batch(&self) -> &BmpBatch {
        &self.batch
    }
    /// Deterministic logical charge for the complete final archive, not allocator RSS.
    pub fn retained_charge(&self) -> Result<usize> {
        let typed_bytes = self.source_events.iter().try_fold(0usize, |used, event| {
            used.checked_add(imported_event_charge(event)?)
                .ok_or_else(|| Error::limit("bmp_source_event_retained"))
        })?;
        let event_bytes = self.bmp_events.iter().try_fold(0usize, |used, event| {
            used.checked_add(event.json().encoded_len_bounded(usize::MAX)?)
                .ok_or_else(|| Error::limit("bmp_replay_retained"))
        })?;
        self.state
            .retained_bytes()
            .checked_add(self.bmp_rib.retained_bytes())
            .and_then(|n| n.checked_add(self.batch.retained_charge))
            .and_then(|n| n.checked_add(event_bytes))
            .and_then(|n| n.checked_add(typed_bytes))
            .and_then(|n| n.checked_add(self.receipt.json().encoded_len_bounded(usize::MAX).ok()?))
            .ok_or_else(|| Error::limit("bmp_replay_retained"))
    }
    /// Convenience tree construction, outside the bounded output method contract.
    pub fn bmp_rib_json(&self, session: Option<&str>) -> Json {
        crate::store::rib_support::rib_json(&self.bmp_rib, session)
    }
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
}
fn event_matches(event: &BmpEvent, session: &str) -> bool {
    if let Some(scopes) = &event.affected_scopes {
        // An explicit inventory owns membership, including an empty inventory.
        // A base label must not admit a policy stream first seen after this cut.
        return scopes.iter().any(|scope| {
            scope.session == session
                || scope
                    .session
                    .strip_prefix(session)
                    .is_some_and(|suffix| matches!(suffix, ":pre" | ":post"))
        });
    }
    if let Some(label) = &event.session {
        label == session
            || session
                .strip_prefix(label.as_str())
                .is_some_and(|suffix| matches!(suffix, ":pre" | ":post"))
    } else {
        false
    }
}

pub fn create(
    path: &Path,
    input: &[u8],
    source: BmpSource,
    maximum: u64,
    bmp_limits: BmpLimits,
    limits: Limits,
) -> Result<BmpReplayArchive> {
    create_with_options(
        path,
        input,
        source,
        maximum,
        bmp_limits,
        limits,
        BmpReplayOptions::default(),
    )
}
pub fn create_with_options(
    path: &Path,
    input: &[u8],
    source: BmpSource,
    maximum: u64,
    bmp_limits: BmpLimits,
    limits: Limits,
    options: BmpReplayOptions,
) -> Result<BmpReplayArchive> {
    prepare(input, source, maximum, bmp_limits, limits, options)?.write_new(path)
}

/// An accepted BMP source: parsed, replayed and sealed, not yet written.
pub struct PreparedBmpStore<'a> {
    archive: BmpReplayArchive,
    sealed: sealed::Sealed<'a>,
}

impl PreparedBmpStore<'_> {
    pub fn archive(&self) -> &BmpReplayArchive {
        &self.archive
    }
    /// Create `path`, which must not exist, and write the sealed store.
    pub fn write_new(self, path: &Path) -> Result<BmpReplayArchive> {
        self.sealed.write_new(path)?;
        Ok(self.archive)
    }
}

/// Every check [`create_with_options`] makes, without touching the
/// filesystem, so a caller can create its destination only after acceptance.
pub fn prepare(
    input: &[u8],
    source: BmpSource,
    maximum: u64,
    bmp_limits: BmpLimits,
    limits: Limits,
    options: BmpReplayOptions,
) -> Result<PreparedBmpStore<'_>> {
    limits.validate()?;
    bmp_limits.validate()?;
    let size = STORE.encoded_size(
        input.len(),
        source.source_id.len(),
        source.checkpoint_id.len(),
    )?;
    if size as u64 > maximum {
        return Err(Error::limit("bmp_store_disk"));
    }
    let batch = BmpBatch::parse(input, source.clone(), &bmp_limits)?;
    let sealed = STORE.seal(&source.source_id, &source.checkpoint_id, input)?;
    let archive = build_archive(batch, sealed.terminal(), &bmp_limits, limits, options)?;
    Ok(PreparedBmpStore { archive, sealed })
}
pub fn replay(
    path: &Path,
    maximum: u64,
    bmp_limits: BmpLimits,
    limits: Limits,
) -> Result<BmpReplayArchive> {
    replay_with_options(
        path,
        maximum,
        bmp_limits,
        limits,
        BmpReplayOptions::default(),
    )
}
pub fn replay_with_options(
    path: &Path,
    maximum: u64,
    bmp_limits: BmpLimits,
    limits: Limits,
    options: BmpReplayOptions,
) -> Result<BmpReplayArchive> {
    limits.validate()?;
    bmp_limits.validate()?;
    let bounds = bounds(&bmp_limits);
    let mut file = File::open(path)?;
    let metadata = file.metadata()?;
    let max_envelope = STORE.envelope(&bounds)?;
    if !metadata.is_file() || metadata.len() > maximum || metadata.len() > max_envelope as u64 {
        return Err(Error::limit("bmp_store_disk"));
    }
    let size = usize::try_from(metadata.len()).map_err(|_| Error::limit("bmp_store_disk"))?;
    let bytes = read_snapshot(&mut file, size)?;
    let opened = STORE.open(&bytes, &bounds)?;
    let batch = BmpBatch::parse(
        opened.source,
        BmpSource {
            source_id: opened.source_id,
            checkpoint_id: opened.checkpoint_id,
        },
        &bmp_limits,
    )?;
    build_archive(batch, opened.terminal, &bmp_limits, limits, options)
}
fn build_archive(
    batch: BmpBatch,
    terminal: [u8; 32],
    bmp_limits: &BmpLimits,
    limits: Limits,
    options: BmpReplayOptions,
) -> Result<BmpReplayArchive> {
    let mut state = CandidateState::new(limits.clone())?;
    let mut rib = AdjRibIn::for_embedded_projection(limits.clone())?;
    let mut decoder = crate::import::bmp::replay::ReplayState::new(options.peer_relationship);
    let mut events = Vec::new();
    let mut source_events = Vec::new();
    let mut source_event_spans = 0usize;
    let mut observations = Vec::new();
    let mut work = batch.work_charge;
    let mut retained = batch.retained_charge;
    for index in 0..batch.records.len() {
        let rib_work_before = rib.accounted_work();
        let mut native_continuity = Vec::new();
        let replay = crate::import::bmp::replay::replay_record(
            &batch,
            index,
            &limits,
            bmp_limits.peers,
            &mut decoder,
        )?;
        let event_bytes = replay
            .event
            .json()
            .encoded_len_bounded(limits.output_bytes)?;
        retained = retained
            .checked_add(event_bytes)
            .filter(|n| *n <= limits.retained_bytes)
            .ok_or_else(|| Error::limit("bmp_replay_retained"))?;
        work = work
            .checked_add(event_bytes)
            .filter(|n| *n <= limits.work)
            .ok_or_else(|| Error::limit("bmp_replay_work"))?;
        if events.len() >= limits.elements {
            return Err(Error::limit("bmp_replay_events"));
        }
        events
            .try_reserve(1)
            .map_err(|_| Error::limit("bmp_replay_events"))?;
        use crate::import::context::{ImportedSourceEvent, SourceEventIdentity};
        use crate::model::source::{ImportContinuityCut, ImportedSourceEventKind as K};
        // Preserve typed source scope before any JSON projection can reinterpret it.
        let cut_charge = replay
            .gaps
            .iter()
            .enumerate()
            .try_fold(0usize, |sum, (ordinal, c)| {
                let label_bytes = "bmp-gap:".len()
                    + decimal_digits(index)
                    + 1
                    + decimal_digits(ordinal)
                    + 1
                    + batch.records[index].sha256.len();
                let size = c
                    .retained_charge()?
                    .checked_add(label_bytes)
                    .and_then(|n| n.checked_add("quarantined_bmp_context_continuity".len()))
                    .and_then(|n| n.checked_add(128))
                    .ok_or_else(|| Error::limit("bmp_source_event_retained"))?;
                sum.checked_add(size)
                    .ok_or_else(|| Error::limit("bmp_source_event_retained"))
            })?;
        let prospective = imported_event_parts_charge(
            event_bytes,
            batch.source.source_id.len() + batch.source.checkpoint_id.len(),
            cut_charge,
        )?;
        let references = replay.gaps.iter().try_fold(0usize, |n, c| {
            n.checked_add(c.provenance.len())
                .ok_or_else(|| Error::limit("bmp_source_event_spans"))
        })?;
        let (copy_retained, copy_work) =
            imported_precopy_footprint(retained, work, &rib, &native_continuity, rib_work_before)?;
        EventTotals {
            retained: copy_retained,
            work: copy_work,
            spans: source_event_spans,
        }
        .admit(prospective, source_events.len(), references, &limits)?;
        let cuts = replay
            .gaps
            .iter()
            .enumerate()
            .map(|(ordinal, context)| ImportContinuityCut {
                context: context.clone(),
                record_id: format!("bmp-gap:{index}:{ordinal}:{}", batch.records[index].sha256),
                reason: "quarantined_bmp_context_continuity".into(),
            })
            .collect::<Vec<_>>();
        let container_kind = if !cuts.is_empty() {
            K::ContinuityGap
        } else {
            match &batch.records[index].body {
                crate::import::bmp::container::BmpBody::RouteMonitoring { .. } => {
                    K::SessionMetadata
                }
                crate::import::bmp::container::BmpBody::Termination { .. } => K::GenerationBoundary,
                crate::import::bmp::container::BmpBody::Opaque { .. } => K::Opaque,
                _ => K::SessionMetadata,
            }
        };
        let container_index = source_events.len();
        let container = ImportedSourceEvent::new(
            SourceEventIdentity {
                source_id: batch.source.source_id.clone(),
                checkpoint_id: batch.source.checkpoint_id.clone(),
                source_record_index: index,
                observation_index: None,
            },
            container_kind,
            None,
            cuts,
            Vec::new(),
            replay.event.json().clone(),
        )?;
        retain_imported_event(
            container,
            &mut source_events,
            &mut source_event_spans,
            &mut retained,
            &mut work,
            &limits,
        )?;
        events.push(replay.event.clone());
        for imported in replay.observations {
            let observation = imported.observation()?;
            let bytes = imported.json().encoded_len_bounded(limits.input_bytes)?;
            retained = retained
                .checked_add(bytes)
                .filter(|n| *n <= limits.retained_bytes)
                .ok_or_else(|| Error::limit("bmp_replay_retained"))?;
            work = work
                .checked_add(observation.batch_work()?)
                .filter(|n| *n <= limits.work)
                .ok_or_else(|| Error::limit("bmp_replay_work"))?;
            let context = observation
                .import_context()
                .ok_or_else(|| bad("bmp_source_event_context", index, "exact context required"))?;
            let source_kind = match observation.kind() {
                crate::rib::legacy::candidate_state::ObservationKind::Open => K::Open,
                crate::rib::legacy::candidate_state::ObservationKind::Notification => {
                    K::Notification
                }
                crate::rib::legacy::candidate_state::ObservationKind::Keepalive => K::Keepalive,
                crate::rib::legacy::candidate_state::ObservationKind::RouteRefresh => {
                    K::RouteRefresh
                }
                crate::rib::legacy::candidate_state::ObservationKind::Reset => {
                    K::GenerationBoundary
                }
                crate::rib::legacy::candidate_state::ObservationKind::Routes => {
                    if crate::store::rib_support::route_projection_incomplete(&observation) {
                        K::ContinuityGap
                    } else {
                        K::Update
                    }
                }
            };
            let clone_charge = imported_event_parts_charge(
                replay
                    .event
                    .json()
                    .encoded_len_bounded(limits.input_bytes)?,
                context
                    .retained_charge()?
                    .saturating_add(batch.source.source_id.len())
                    .saturating_add(batch.source.checkpoint_id.len()),
                0,
            )?;
            let (copy_retained, copy_work) = imported_precopy_footprint(
                retained,
                work,
                &rib,
                &native_continuity,
                rib_work_before,
            )?;
            EventTotals {
                retained: copy_retained,
                work: copy_work,
                spans: source_event_spans,
            }
            .admit(
                clone_charge,
                source_events.len(),
                context.provenance.len(),
                &limits,
            )?;
            let source_event = ImportedSourceEvent::new(
                SourceEventIdentity {
                    source_id: batch.source.source_id.clone(),
                    checkpoint_id: batch.source.checkpoint_id.clone(),
                    source_record_index: index,
                    observation_index: Some(observations.len()),
                },
                source_kind,
                Some(context.clone()),
                Vec::new(),
                Vec::new(),
                replay.event.json().clone(),
            )?;
            retain_imported_event(
                source_event,
                &mut source_events,
                &mut source_event_spans,
                &mut retained,
                &mut work,
                &limits,
            )?;
            if let Some(event) =
                crate::store::rib_support::observation_event(&observation, &limits)?
            {
                // Journal publication includes route-free, unsupported-family
                // observations. Their boundaries must remain in CandidateState,
                // but cannot reset a native scope that has never been admitted.
                // Once admitted (including EOR or Gap), forward the exact reset
                // so the canonical reducer still validates its predecessor.
                if !matches!(event.kind, RibEventKind::Reset { .. })
                    || native_scope_initialized(&rib, &event, &mut work, &limits)?
                {
                    let admitted_work = work
                        .checked_add(
                            rib.accounted_work()
                                .checked_sub(rib_work_before)
                                .ok_or_else(|| Error::limit("bmp_replay_work"))?,
                        )
                        .ok_or_else(|| Error::limit("bmp_replay_work"))?;
                    crate::import::context::apply_native_event(
                        &mut rib,
                        event,
                        Some(observation.sha256()),
                        &mut native_continuity,
                        (retained, admitted_work, 6, 6),
                        &limits,
                    )?;
                }
            }
            if observations.len() >= limits.elements {
                return Err(Error::limit("bmp_replay_observations"));
            }
            observations
                .try_reserve(1)
                .map_err(|_| Error::limit("bmp_replay_observations"))?;
            observations.push(observation);
        }
        for (ordinal, context) in replay.gaps.into_iter().enumerate() {
            let admitted_work = work
                .checked_add(
                    rib.accounted_work()
                        .checked_sub(rib_work_before)
                        .ok_or_else(|| Error::limit("bmp_replay_work"))?,
                )
                .ok_or_else(|| Error::limit("bmp_replay_work"))?;
            crate::import::context::apply_native_event(
                &mut rib,
                RibEvent {
                    scope: scope(&context, &limits)?,
                    record_id: format!("bmp-gap:{index}:{ordinal}:{}", batch.records[index].sha256),
                    kind: RibEventKind::Gap {
                        reason: "quarantined_bmp_context_continuity".into(),
                    },
                },
                None,
                &mut native_continuity,
                (retained, admitted_work, 6, 6),
                &limits,
            )?;
        }
        let native_bytes = crate::import::context::native_continuity_charge(
            &native_continuity,
            "bmp_source_event_retained",
        )?
        .checked_mul(6)
        .ok_or_else(|| Error::limit("bmp_source_event_retained"))?;
        // Move the admitted collector into its original container occurrence.
        retained = retained
            .checked_add(native_bytes)
            .filter(|n| *n <= limits.retained_bytes)
            .ok_or_else(|| Error::limit("bmp_source_event_retained"))?;
        work = work
            .checked_add(native_bytes)
            .filter(|n| *n <= limits.work)
            .ok_or_else(|| Error::limit("bmp_source_event_work"))?;
        source_events[container_index].native_continuity = native_continuity;
        // The canonical reducer owns and enforces its own retained representation.
        if rib
            .retained_bytes()
            .checked_add(retained)
            .is_none_or(|n| n > limits.retained_bytes)
        {
            return Err(Error::limit("bmp_replay_retained"));
        }
        work = work
            .checked_add(
                rib.accounted_work()
                    .checked_sub(rib_work_before)
                    .ok_or_else(|| Error::limit("bmp_replay_work"))?,
            )
            .filter(|n| *n <= limits.work)
            .ok_or_else(|| Error::limit("bmp_replay_work"))?;
    }
    state.apply_batch(observations)?;
    if state
        .retained_bytes()
        .checked_add(rib.retained_bytes())
        .and_then(|n| n.checked_add(batch.retained_charge))
        .is_none_or(|n| n > limits.retained_bytes)
    {
        return Err(Error::limit("bmp_replay_retained"));
    }
    let receipt = BmpStoreReceipt {
        source_id: batch.source.source_id.clone(),
        checkpoint_id: batch.source.checkpoint_id.clone(),
        source_sha256: sha256::digest(batch.bytes()),
        source_bytes: batch.byte_length,
        terminal_sha256: terminal,
        records: batch.records.len() as u64,
    };
    let archive = BmpReplayArchive {
        receipt,
        state,
        bmp_rib: rib,
        bmp_events: events,
        source_events,
        peer_relationship: options.peer_relationship,
        batch,
    };
    let output_size = archive.encoded_len_bounded(limits.output_bytes)?;
    work.checked_add(output_size)
        .filter(|n| *n <= limits.work)
        .ok_or_else(|| Error::limit("bmp_replay_work"))?;
    if archive.retained_charge()? > limits.retained_bytes {
        return Err(Error::limit("bmp_replay_retained"));
    }
    Ok(archive)
}
fn decimal_digits(value: usize) -> usize {
    value.max(1).ilog10() as usize + 1
}
fn imported_precopy_footprint(
    retained: usize,
    work: usize,
    rib: &AdjRibIn,
    effects: &[crate::import::context::ImportedNativeContinuity],
    native_work_before: usize,
) -> Result<(usize, usize)> {
    let carrier =
        crate::import::context::native_continuity_charge(effects, "bmp_source_event_retained")?
            .checked_mul(6)
            .ok_or_else(|| Error::limit("bmp_source_event_retained"))?;
    let retained = retained
        .checked_add(rib.retained_bytes())
        .and_then(|n| n.checked_add(carrier))
        .ok_or_else(|| Error::limit("bmp_source_event_retained"))?;
    let work = rib
        .accounted_work()
        .checked_sub(native_work_before)
        .and_then(|n| n.checked_add(work))
        .and_then(|n| n.checked_add(carrier))
        .ok_or_else(|| Error::limit("bmp_source_event_work"))?;
    Ok((retained, work))
}
fn imported_event_parts_charge(
    reference_bytes: usize,
    context_bytes: usize,
    cut_bytes: usize,
) -> Result<usize> {
    reference_bytes
        .checked_add(512)
        .and_then(|n| n.checked_add(context_bytes))
        .and_then(|n| n.checked_add(cut_bytes))
        .and_then(|n| n.checked_mul(6))
        .ok_or_else(|| Error::limit("bmp_source_event_retained"))
}
fn imported_event_charge(event: &crate::import::context::ImportedSourceEvent) -> Result<usize> {
    let context_bytes = event
        .context
        .as_ref()
        .map(|c| c.retained_charge())
        .transpose()?
        .unwrap_or(0);
    let cut_bytes = event.continuity_cuts.iter().try_fold(0usize, |n, c| {
        c.context
            .retained_charge()?
            .checked_add(c.record_id.len())
            .and_then(|v| v.checked_add(c.reason.len()))
            .and_then(|v| v.checked_add(128))
            .and_then(|v| n.checked_add(v))
            .ok_or_else(|| Error::limit("bmp_source_event_retained"))
    })?;
    imported_event_parts_charge(
        event.reference.encoded_len_bounded(usize::MAX)?,
        context_bytes
            .saturating_add(event.source_id.len())
            .saturating_add(event.checkpoint_id.len())
            .saturating_add(crate::import::context::native_continuity_charge(
                &event.native_continuity,
                "bmp_source_event_retained",
            )?),
        cut_bytes,
    )
}
/// Retained bytes, work and provenance spans held by imported source events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EventTotals {
    retained: usize,
    work: usize,
    spans: usize,
}
impl EventTotals {
    /// The totals after one more event of `size` bytes carrying `references`
    /// provenance spans, joining an inventory of `events` events.
    fn admit(self, size: usize, events: usize, references: usize, limits: &Limits) -> Result<Self> {
        let spans = self
            .spans
            .checked_add(references)
            .filter(|v| *v <= limits.spans)
            .ok_or_else(|| Error::limit("bmp_source_event_spans"))?;
        let retained = self
            .retained
            .checked_add(size)
            .filter(|v| *v <= limits.retained_bytes)
            .ok_or_else(|| Error::limit("bmp_source_event_retained"))?;
        let work = self
            .work
            .checked_add(size)
            .filter(|v| *v <= limits.work)
            .ok_or_else(|| Error::limit("bmp_source_event_work"))?;
        if events >= limits.elements {
            return Err(Error::limit("bmp_source_events"));
        }
        Ok(Self {
            retained,
            work,
            spans,
        })
    }
}
fn retain_imported_event(
    event: crate::import::context::ImportedSourceEvent,
    events: &mut Vec<crate::import::context::ImportedSourceEvent>,
    spans: &mut usize,
    retained: &mut usize,
    work: &mut usize,
    limits: &Limits,
) -> Result<()> {
    let size = imported_event_charge(&event)?;
    let mut references = event.context.as_ref().map_or(0, |c| c.provenance.len());
    for cut in &event.continuity_cuts {
        references = references.saturating_add(cut.context.provenance.len());
    }
    let next = EventTotals {
        retained: *retained,
        work: *work,
        spans: *spans,
    }
    .admit(size, events.len(), references, limits)?;
    *retained = next.retained;
    *work = next.work;
    *spans = next.spans;
    events.push(event);
    Ok(())
}
fn native_scope_initialized(
    rib: &AdjRibIn,
    event: &RibEvent,
    work: &mut usize,
    limits: &Limits,
) -> Result<bool> {
    // Reuse canonical admitted evidence instead of allocating a second scope
    // inventory. Native SessionKey consists only of source partition/session;
    // direction and generation cannot turn a missing predecessor into a reset.
    for prior in rib.events() {
        let comparison_bytes = [
            event.scope.source.source_id.len(),
            event.scope.source.partition_id.len(),
            event.scope.session.len(),
            prior.scope.source.source_id.len(),
            prior.scope.source.partition_id.len(),
            prior.scope.session.len(),
        ]
        .into_iter()
        .try_fold(1usize, usize::checked_add)
        .ok_or_else(|| Error::limit("bmp_replay_work"))?;
        *work = work
            .checked_add(comparison_bytes)
            .filter(|n| *n <= limits.work)
            .ok_or_else(|| Error::limit("bmp_replay_work"))?;
        if prior.scope.source == event.scope.source && prior.scope.session == event.scope.session {
            return Ok(true);
        }
    }
    Ok(false)
}
fn scope(context: &ImportContext, limits: &Limits) -> Result<RibScope> {
    Ok(RibScope {
        source: SourcePartition::from_import_context(context, limits)?,
        session: context.session.clone(),
        generation: context.generation,
        direction: context.direction,
        peer: context.peer.clone(),
    })
}
const STORE: sealed::Format = sealed::Format {
    magic: MAGIC,
    version: VERSION,
    domain: SEAL_DOMAIN,
    error: store_error,
};

fn bounds(bmp_limits: &BmpLimits) -> sealed::Bounds {
    sealed::Bounds {
        // Same printable rule as the MRT store and the BMP adapter.
        label: LabelPolicy {
            max_bytes: 1024,
            printable: true,
        },
        source_bytes: bmp_limits.input_bytes,
    }
}

/// The v1 error vocabulary of the sealed BMP source store.
fn store_error(fault: Fault) -> Error {
    match fault {
        Fault::Short => Error::new(
            ErrorCode::Truncated,
            0,
            "bmp_store",
            "truncated source store",
        ),
        Fault::Size => Error::limit("bmp_store_bytes"),
        Fault::Reserve => Error::limit("bmp_store_header"),
        Fault::Seal { at } => Error::new(
            ErrorCode::SourceMismatch,
            at as u64,
            "bmp_store_seal",
            "terminal digest mismatch",
        ),
        Fault::Truncated { at, .. } => Error::new(
            ErrorCode::Truncated,
            at as u64,
            "bmp_store",
            "truncated field",
        ),
        Fault::Magic => Error::new(
            ErrorCode::BadMagic,
            0,
            "bmp_store_magic",
            "not a BMP source store",
        ),
        Fault::Version => Error::new(
            ErrorCode::UnsupportedVersion,
            8,
            "bmp_store_version",
            "unsupported store version",
        ),
        Fault::LabelLength(_) => Error::limit("bmp_label"),
        Fault::LabelUtf8(_, at) => bad("bmp_label", at, "invalid UTF-8 label"),
        Fault::LabelRejected(_) => bad(
            "bmp_label",
            0,
            "nonempty bounded control-free source label required",
        ),
        Fault::SourceLength => Error::limit("bmp_source"),
        Fault::Trailing { at } => bad("bmp_store_trailing", at, "unexpected store data"),
        Fault::SourceDigest => Error::new(
            ErrorCode::SourceMismatch,
            0,
            "bmp_source_hash",
            "source digest mismatch",
        ),
    }
}
fn read_snapshot(reader: &mut impl Read, size: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(size)
        .map_err(|_| Error::limit("bmp_source_allocation"))?;
    bytes.resize(size, 0);
    reader.read_exact(&mut bytes)?;
    let mut probe = [0; 1];
    loop {
        match reader.read(&mut probe) {
            Ok(0) => return Ok(bytes),
            Ok(_) => {
                return Err(bad(
                    "bmp_source_growth",
                    size,
                    "source grew beyond admitted size",
                ))
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        }
    }
}
pub fn read_source(path: &Path, maximum: u64) -> Result<Vec<u8>> {
    if maximum == 0 || maximum > crate::budget::MAX_SOURCE_BYTES as u64 {
        return Err(Error::limit("bmp_input"));
    }
    let mut file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > maximum {
        return Err(Error::limit("bmp_input"));
    }
    read_snapshot(
        &mut file,
        usize::try_from(metadata.len()).map_err(|_| Error::limit("bmp_input"))?,
    )
}

#[cfg(test)]
mod label_tests {
    use super::*;

    /// A v1 store sealed by hand, as a tool other than `create` could write it.
    fn store(source_id: &str, checkpoint_id: &str, source: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&VERSION.to_le_bytes());
        for label in [source_id, checkpoint_id] {
            bytes.extend_from_slice(&(label.len() as u32).to_le_bytes());
            bytes.extend_from_slice(label.as_bytes());
        }
        bytes.extend_from_slice(&(source.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&sha256::digest(source));
        bytes.extend_from_slice(source);
        let mut seal = sha256::Sha256::new();
        seal.update(SEAL_DOMAIN);
        seal.update(&bytes);
        bytes.extend_from_slice(&seal.finalize());
        bytes
    }

    fn replay_bytes(name: &str, bytes: &[u8]) -> Error {
        let path = std::env::temp_dir().join(format!(
            "pcap-bgp-bmp-store-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, bytes).unwrap();
        let result = replay(&path, 1 << 20, BmpLimits::default(), Limits::default());
        std::fs::remove_file(&path).unwrap();
        result.err().expect("store must be rejected")
    }

    /// Named fix: the BMP store reader applies the same printable-label rule
    /// as the MRT store reader. A sealed store whose label carries a control
    /// character, or only spaces, is rejected at the label (`bmp_label`)
    /// before the source is hashed or parsed; it used to pass the store
    /// reader and fail later in the BMP adapter (`bmp_source`).
    #[test]
    fn store_reader_rejects_control_and_blank_labels() {
        for (name, source_id, checkpoint_id) in [
            ("control-source", "collector\u{7}", "cp"),
            ("control-checkpoint", "collector", "c\np"),
            ("blank-source", "   ", "cp"),
        ] {
            let error = replay_bytes(name, &store(source_id, checkpoint_id, b"bmp"));
            assert_eq!(error.field, "bmp_label", "{name}");
            assert_eq!(error.code, ErrorCode::ProtocolFraming, "{name}");
        }
        // Printable labels still reach the source parser.
        let error = replay_bytes("printable", &store("collector", "cp", b"bmp"));
        assert_ne!(error.field, "bmp_label");
    }
}

#[cfg(test)]
mod typed_source_charge_tests {
    use super::*;
    use crate::import::context::ImportedSourceEvent;
    use crate::model::source::{
        ClockPolicy, ImportContext, ImportContinuityCut, ImportedSourceEventKind, ObservationClock,
        SourceBatch, SourceRange,
    };
    #[test]
    fn borrowed_carrier_preflight_matches_independent_context_cut_floor() {
        let context = ImportContext {
            source_id: "s".into(),
            source_schema: "schema".into(),
            source_version: Some("v".into()),
            clock: ObservationClock {
                policy: ClockPolicy::SourceLabel,
                clock_id: Some("clock".into()),
                reported_uncertainty_ns: None,
            },
            batch: SourceBatch {
                batch_id: Some("batch".into()),
                sha256: Some("a".repeat(64)),
                byte_length: Some(20),
            },
            checkpoint_id: "cp".into(),
            session: "session".into(),
            generation: 0,
            direction: Some(0),
            peer: Some("peer".into()),
            local: Some("local".into()),
            provenance: vec![SourceRange {
                start: 0,
                end: 20,
                sha256: Some("b".repeat(64)),
            }],
        };
        let reference = Json::object([("source_record", "record-1".into())]);
        let cut = ImportContinuityCut {
            context: context.clone(),
            record_id: "gap-source".into(),
            reason: "lost-context".into(),
        };
        // 1024 + all ten independent label lengths + one 128/range and SHA64.
        let context_floor = 1024 + 1 + 6 + 1 + 5 + 5 + 64 + 2 + 7 + 4 + 5 + 128 + 64;
        let cut_floor = context_floor + 10 + 12 + 128;
        let exact = 6 * (reference.encode().len() + 512 + context_floor + cut_floor + 2);
        let borrowed = imported_event_parts_charge(
            reference.encode().len(),
            context.retained_charge().unwrap() + 2,
            cut.context.retained_charge().unwrap() + cut.record_id.len() + cut.reason.len() + 128,
        )
        .unwrap();
        assert_eq!(borrowed, exact);
        let event = ImportedSourceEvent {
            source_id: "s".into(),
            checkpoint_id: "c".into(),
            native_continuity: Vec::new(),
            source_record_index: 0,
            observation_index: None,
            kind: ImportedSourceEventKind::ContinuityGap,
            context: Some(context),
            continuity_cuts: vec![cut],
            reference,
        };
        assert_eq!(imported_event_charge(&event).unwrap(), exact);
        let limits = Limits {
            retained_bytes: 17 + exact,
            work: 19 + exact,
            spans: 3,
            elements: 1,
            ..Limits::default()
        };
        let held = EventTotals {
            retained: 17,
            work: 19,
            spans: 1,
        };
        assert_eq!(
            held.admit(borrowed, 0, 2, &limits).unwrap(),
            EventTotals {
                retained: 17 + exact,
                work: 19 + exact,
                spans: 3,
            }
        );
        for l in [
            Limits {
                retained_bytes: 16 + exact,
                ..limits.clone()
            },
            Limits {
                work: 18 + exact,
                ..limits.clone()
            },
            Limits {
                spans: 2,
                ..limits.clone()
            },
        ] {
            assert_eq!(
                held.admit(borrowed, 0, 2, &l).unwrap_err().code,
                pcap_evidence_core::ErrorCode::LimitExceeded
            );
        }
        assert!(held.admit(borrowed, 1, 2, &limits).is_err());
    }
    #[test]
    fn prospective_cut_label_length_matches_literal_source_ordinals() {
        for index in [0usize, 9, 10, 99, 100] {
            for ordinal in [0usize, 9, 10] {
                let sha = "a".repeat(64);
                let actual = format!("bmp-gap:{index}:{ordinal}:{sha}");
                assert_eq!(
                    "bmp-gap:".len()
                        + decimal_digits(index)
                        + 1
                        + decimal_digits(ordinal)
                        + 1
                        + sha.len(),
                    actual.len()
                );
            }
        }
    }
}
