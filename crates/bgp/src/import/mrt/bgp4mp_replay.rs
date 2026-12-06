//! Capability-safe replay of BGP messages embedded in MRT BGP4MP records.
//!
//! MRT records remain the source of truth. This adapter reuses the same BGP
//! OPEN and UPDATE parsers as packet-derived evidence and never manufactures
//! packet IDs or captured-evidence carriers.
use crate::budget::Meter;
use crate::import::event::{
    affected_scopes_json, AffectedScope, Bgp4mpEvent, Bgp4mpEventKind, ParseStatus,
};
use crate::import::mrt::container::{Bgp4mp, Bgp4mpPayload, MrtBatch, MrtBody, MrtRecord};
use crate::model::source::{
    ClockPolicy, ImportContext, ImportContinuityCut, ImportPartition, ImportedSourceEventKind,
    ObservationClock, SourceBatch, SourceRange,
};
use crate::render::claims;
use crate::render::import::{self as render, range_json};
use crate::render::semantic_identity::{capture_semantic_identity_parts, RenderedIdentity};
use crate::rib::candidate_state::{ImportedRoute, ImportedUpdate, Source as ObservationSource};
use crate::session::layout::SessionState;
use crate::wire::{
    envelope, parse_replayed_update, producer, AttributeRange, DecodedUpdate, EnvelopeDetails,
    Interpretation, OpaqueNlriKind, OpenState, PeerRelationship, RouteRecord, SessionContext,
    Source, SourceKind, UpdateAction,
};
use pcap_evidence_core::depth::{bad, be16, Limits};
use pcap_evidence_core::json::Integer;
use pcap_evidence_core::{json::Json, sha256, Error, ErrorCode, Result};
use std::collections::{BTreeMap, BTreeSet};

/// Capability basis of an UPDATE decoded under `SessionContext::MrtSubtype`
/// with no session evidence: the MRT subtype alone declared its grammar.
pub(crate) const MRT_SUBTYPE_DECLARED: &str = "mrt_subtype_declared";
/// Issue on every event and observation decoded with that basis.
pub(crate) const SESSION_STATE_NOT_OBSERVED: &str = "session_state_not_observed";
/// The unicast families the shared UPDATE parser decodes.
const SUBTYPE_DECLARED_FAMILIES: [(u16, u8); 4] = [(1, 1), (1, 2), (2, 1), (2, 2)];

#[derive(Default)]
pub(crate) struct ReplayState {
    sessions: Vec<ImportedSession>,
    session_index: BTreeMap<String, usize>,
    session_buckets: BTreeMap<SessionBucketKey, Vec<usize>>,
    sessions_retained: usize,
    // Logical bytes of the two session indexes: their owned keys, entries and
    // bucket slots.
    index_retained: usize,
    peer_relationship: Option<PeerRelationship>,
    session_context: SessionContext,
    evidence_layout: crate::store::mrt_blob::EvidenceLayout,
    // Exact source scopes observed by the decoder, keyed by session id then partition.
    continuity_contexts: BTreeMap<String, BTreeMap<ImportPartition, (ImportContext, usize)>>,
    continuity_context_count: usize,
    pending_cuts: BTreeMap<(String, Option<u8>), PendingContinuityCut>,
    continuity_retained: usize,
}

type SessionBucketKey = (String, String, u16, String, String);

impl ReplayState {
    fn sync_session_retained(&mut self, index: usize) {
        let old = self.sessions[index].retained_bytes;
        let new = self.sessions[index].measure_retained();
        self.sessions[index].retained_bytes = new;
        self.sessions_retained = self
            .sessions_retained
            .saturating_sub(old)
            .saturating_add(new);
    }

    fn sync_all_sessions_retained(&mut self) {
        let mut total = 0usize;
        for session in &mut self.sessions {
            let bytes = session.measure_retained();
            session.retained_bytes = bytes;
            total = total.saturating_add(bytes);
        }
        self.sessions_retained = total;
    }

    /// Logical aggregate session retention. Per-session parser caps remain in
    /// force; streaming consumers also enforce one aggregate retained ceiling.
    pub(crate) fn retained_bytes(&self, limits: &Limits) -> Result<usize> {
        let bytes = self
            .sessions
            .capacity()
            .checked_mul(std::mem::size_of::<ImportedSession>())
            .and_then(|n| n.checked_add(self.sessions_retained))
            .and_then(|n| n.checked_add(self.index_retained))
            .and_then(|n| n.checked_add(self.continuity_retained))
            .ok_or_else(|| Error::limit("bgp_mrt_sessions_retained"))?;
        if bytes > limits.retained_bytes {
            return Err(Error::limit("bgp_mrt_sessions_retained"));
        }
        Ok(bytes)
    }

    pub(crate) fn with_options(
        peer_relationship: Option<PeerRelationship>,
        session_context: SessionContext,
    ) -> Self {
        Self::with_layout(
            peer_relationship,
            session_context,
            crate::store::mrt_blob::EvidenceLayout::LegacyV2,
        )
    }

    pub(crate) fn with_layout(
        peer_relationship: Option<PeerRelationship>,
        session_context: SessionContext,
        evidence_layout: crate::store::mrt_blob::EvidenceLayout,
    ) -> Self {
        Self {
            sessions: Vec::new(),
            session_index: BTreeMap::new(),
            session_buckets: BTreeMap::new(),
            sessions_retained: 0,
            index_retained: 0,
            peer_relationship,
            session_context,
            evidence_layout,
            continuity_contexts: BTreeMap::new(),
            continuity_context_count: 0,
            pending_cuts: BTreeMap::new(),
            continuity_retained: 0,
        }
    }

    /// Carry negative continuity across later exact header enrichment, while
    /// retaining the original source witness and the decoder's real generation.
    pub(crate) fn continuity_cuts(
        &mut self,
        batch: &MrtBatch,
        record_index: usize,
        record: &MrtRecord,
        event: &Bgp4mpEvent,
        opaque_gap: Option<&ImportContinuityCut>,
        limits: &Limits,
    ) -> Result<(Vec<ImportContinuityCut>, usize)> {
        let mut undo = ContinuityUndo {
            count: self.continuity_context_count,
            retained: self.continuity_retained,
            ..ContinuityUndo::default()
        };
        let result = self.logged_continuity_cuts(
            batch,
            record_index,
            record,
            event,
            opaque_gap,
            limits,
            &mut undo,
        );
        match &result {
            // The record, and the replaced values it kept alive, go now.
            Ok(_) => self.continuity_retained -= undo.held,
            Err(_) => undo.restore(self),
        }
        result
    }

    /// [`Self::continuity_cuts`], logging each change to the state in `undo`
    /// so a failure part way through leaves the state as it was.
    #[allow(clippy::too_many_arguments)]
    fn logged_continuity_cuts(
        &mut self,
        batch: &MrtBatch,
        record_index: usize,
        record: &MrtRecord,
        event: &Bgp4mpEvent,
        opaque_gap: Option<&ImportContinuityCut>,
        limits: &Limits,
        undo: &mut ContinuityUndo,
    ) -> Result<(Vec<ImportContinuityCut>, usize)> {
        self.retained_bytes(limits)?;
        // Retention walks JSON nodes and reads string/capacity lengths; it does
        // not scan or serialize every retained OPEN byte on every record.
        let mut work = Meter::new(limits.work, "bgp_mrt_gap_work");
        work.charge(
            self.retention_scan_work()?
                .checked_mul(2)
                .ok_or_else(|| Error::limit("bgp_mrt_gap_work"))?,
        )?;
        let session = event.session.as_deref();
        let generation = event.generation;
        let mut discovered = None;
        if let (Some(session), Some(generation)) = (session, generation) {
            let recovered;
            let outer = match &record.body {
                MrtBody::Bgp4mp(outer) => Some(outer),
                MrtBody::Opaque {
                    reason: "malformed_bgp4mp_record",
                    ..
                } => {
                    recovered = crate::import::mrt::container::malformed_bgp4mp_scope(record)?;
                    recovered.as_ref()
                }
                _ => None,
            };
            if let (Some(outer), Some(&index)) = (outer, self.session_index.get(session)) {
                let next = self.sessions[index].decoder.generation();
                let mut context = import_context(
                    RecordContext::new(batch, record_index, record, outer).event(
                        session,
                        Some(u8::from(outer.locally_generated)),
                        generation,
                    ),
                    record_source_range(record)?,
                    limits,
                )?;
                context.generation = next;
                context.direction = None;
                let partition = context.partition();
                let old_bytes = self
                    .continuity_contexts
                    .get(&context.session)
                    .and_then(|partitions| partitions.get(&partition))
                    .map_or(0, |(_, n)| *n);
                if old_bytes == 0
                    && self.continuity_context_count >= limits.elements.max(limits.active)
                {
                    return Err(Error::limit("bgp_mrt_continuity_contexts"));
                }
                let bytes = crate::budget::json_memory(&context.json())
                    .checked_add(crate::budget::json_memory(&partition.json()))
                    .and_then(|n| n.checked_add(context.session.len()))
                    .ok_or_else(|| Error::limit("bgp_mrt_continuity_retained"))?;
                // A replaced context stays alive in `undo` until the call
                // ends, so it stays charged until then.
                self.admit_continuity_retained(0, bytes, limits, &mut work)?;
                charge_cut_work(&mut work, bytes)?;
                if old_bytes == 0 {
                    discovered = Some((context.session.clone(), partition.clone()));
                    self.continuity_context_count += 1;
                }
                self.continuity_retained += bytes;
                undo.held += old_bytes;
                let replaced = self
                    .continuity_contexts
                    .entry(context.session.clone())
                    .or_default()
                    .insert(partition.clone(), (context.clone(), bytes));
                undo.context = Some((context.session, partition, replaced));
                // Only an actual generation advance retires pending negative
                // evidence. ASN/interface enrichment is not a fresh generation.
                if self.sessions[index]
                    .continuity_generation
                    .is_some_and(|old| old != next)
                {
                    let count = self
                        .continuity_contexts
                        .get(session)
                        .map_or(0, BTreeMap::len);
                    let held = count
                        .checked_mul(std::mem::size_of::<u64>())
                        .and_then(|n| n.checked_add(session.len()))
                        .ok_or_else(|| Error::limit("bgp_mrt_continuity_retained"))?;
                    self.admit_continuity_retained(0, held, limits, &mut work)?;
                    self.continuity_retained += held;
                    undo.held += held;
                    if let Some(partitions) = self.continuity_contexts.get_mut(session) {
                        let mut previous = Vec::new();
                        previous
                            .try_reserve_exact(count)
                            .map_err(|_| Error::limit("bgp_mrt_continuity_retained"))?;
                        let generations =
                            &mut undo.generations.insert((session.to_owned(), previous)).1;
                        for (context, _) in partitions.values_mut() {
                            charge_cut_work(&mut work, session.len() + 1)?;
                            generations.push(context.generation);
                            context.generation = next;
                        }
                    }
                    for direction in [None, Some(0), Some(1)] {
                        let key = (session.to_owned(), direction);
                        if let Some(old) = self.pending_cuts.remove(&key) {
                            // Charged until the call ends: `undo` keeps it.
                            undo.held += old.retained_bytes(session);
                            undo.removed_pending.push((key, old));
                        }
                    }
                }
                undo.session_generation = Some((index, self.sessions[index].continuity_generation));
                self.sessions[index].continuity_generation = Some(next);
            }
        }
        let status = event.status;
        let rejected = status != ParseStatus::QuarantinedSessionReset && status.is_rejection();
        let affected = if rejected && status.names_affected_scopes() {
            match &event.affected_scopes {
                Some(scopes) if scopes.len() <= limits.elements => Some(scopes),
                _ => {
                    return Err(bad(
                        "bgp_mrt_gap_scope",
                        record_index,
                        "affected scopes invalid",
                    ))
                }
            }
        } else {
            None
        };
        let original = PendingContinuityCut {
            generation: generation.unwrap_or(0),
            direction: None,
            record_id: format!("mrt-bgp4mp-quarantine:{record_index}:{}", record.sha256),
            reason: format!("source_message_{}", status.as_str()),
            provenance: record_source_range(record)?,
        };
        let opaque_original = if let Some(gap) = opaque_gap {
            let provenance = gap.context.provenance.first().ok_or_else(|| {
                bad(
                    "bgp_mrt_gap_scope",
                    record_index,
                    "opaque gap witness absent",
                )
            })?;
            let bytes = gap
                .record_id
                .len()
                .checked_add(gap.reason.len())
                .and_then(|n| n.checked_add(provenance.sha256.as_ref().map_or(0, String::len)))
                .and_then(|n| n.checked_add(std::mem::size_of::<PendingContinuityCut>()))
                .ok_or_else(|| Error::limit("bgp_mrt_gap_retained"))?;
            self.admit_continuity_retained(0, bytes, limits, &mut work)?;
            charge_cut_work(&mut work, bytes)?;
            Some(PendingContinuityCut {
                generation: gap.context.generation,
                direction: gap.context.direction,
                record_id: gap.record_id.clone(),
                reason: gap.reason.clone(),
                provenance: provenance.clone(),
            })
        } else {
            None
        };
        let mut cuts = Vec::new();
        let mut cut_bytes = 0usize;
        let mut pending = Vec::new();
        let mut pending_bytes = 0usize;
        let mut target_sessions: BTreeSet<&str> = BTreeSet::new();
        if rejected {
            if let Some(scopes) = affected {
                for scope in scopes {
                    target_sessions.insert(scope.session.as_str());
                }
            } else if let Some(known) = session {
                target_sessions.insert(known);
            }
        }
        if let Some((known, _)) = &discovered {
            target_sessions.insert(known.as_str());
        }
        if let Some(gap) = opaque_gap {
            target_sessions.insert(gap.context.session.as_str());
        }
        for known in target_sessions {
            let Some(partitions) = self.continuity_contexts.get(known) else {
                continue;
            };
            for (partition, (context, bytes)) in partitions {
                charge_cut_work(&mut work, known.len() + 1)?;
                let selected = rejected
                    && if let Some(scopes) = affected {
                        charge_cut_work(&mut work, scopes.len())?;
                        scopes.iter().any(|scope| {
                            scope.session == known && scope.generation == context.generation
                        })
                    } else {
                        session == Some(known) && generation == Some(context.generation)
                    };
                let inherit_scope = discovered
                    .as_ref()
                    .is_some_and(|(s, p)| s == known && p == partition)
                    && !self.pending_cuts.is_empty();
                if inherit_scope {
                    // Only three directions can be admitted. Account the temporary
                    // lookup key and each probe/copy before cloning session bytes.
                    let key_bytes = known
                        .len()
                        .checked_add(std::mem::size_of::<(String, Option<u8>)>())
                        .ok_or_else(|| Error::limit("bgp_mrt_gap_retained"))?;
                    self.admit_continuity_retained(
                        0,
                        cut_bytes
                            .checked_add(pending_bytes)
                            .and_then(|n| n.checked_add(key_bytes))
                            .ok_or_else(|| Error::limit("bgp_mrt_gap_retained"))?,
                        limits,
                        &mut work,
                    )?;
                    let probe_bytes = known
                        .len()
                        .checked_add(1)
                        .and_then(|n| n.checked_mul(3))
                        .ok_or_else(|| Error::limit("bgp_mrt_gap_work"))?;
                    charge_cut_work(&mut work, probe_bytes)?;
                }
                let inherited = [None, Some(0), Some(1)]
                    .into_iter()
                    .filter_map(|direction| {
                        if !inherit_scope {
                            return None;
                        }
                        self.pending_cuts
                            .get(&(known.to_owned(), direction))
                            .filter(|cut| cut.generation == context.generation)
                    });
                // The observation owns the original partition's initial Gap.
                // Every other already known metadata partition must receive the
                // same cut now, including partitions seen only by route-free rows.
                let opaque_selected = opaque_gap.is_some_and(|gap| {
                    context.session == gap.context.session
                        && context.generation == gap.context.generation
                        && context.partition() != gap.context.partition()
                });
                for origin in selected
                    .then_some(&original)
                    .into_iter()
                    .chain(inherited)
                    .chain(
                        opaque_selected
                            .then_some(opaque_original.as_ref())
                            .flatten(),
                    )
                {
                    let new_bytes = bytes
                        .checked_add(origin.record_id.len())
                        .and_then(|n| n.checked_add(origin.reason.len()))
                        .ok_or_else(|| Error::limit("bgp_mrt_gap_retained"))?;
                    cut_bytes = cut_bytes
                        .checked_add(new_bytes)
                        .filter(|n| *n <= limits.retained_bytes)
                        .ok_or_else(|| Error::limit("bgp_mrt_gap_retained"))?;
                    self.admit_continuity_retained(
                        0,
                        cut_bytes
                            .checked_add(pending_bytes)
                            .ok_or_else(|| Error::limit("bgp_mrt_gap_retained"))?,
                        limits,
                        &mut work,
                    )?;
                    if cuts.len() >= limits.elements {
                        return Err(Error::limit("bgp_mrt_gap_scope"));
                    }
                    charge_cut_work(&mut work, new_bytes)?;
                    let mut cut = context.clone();
                    cut.direction = origin.direction;
                    cut.provenance = vec![origin.provenance.clone()];
                    cuts.try_reserve(1)
                        .map_err(|_| Error::limit("bgp_mrt_gap_scope"))?;
                    cuts.push(ImportContinuityCut {
                        context: cut,
                        record_id: origin.record_id.clone(),
                        reason: origin.reason.clone(),
                    });
                }
                let pending_key = (known.to_owned(), None);
                if selected
                    && !self.pending_cuts.contains_key(&pending_key)
                    && !pending.iter().any(|(key, _)| key == &pending_key)
                {
                    let mut origin = original.clone();
                    origin.generation = context.generation;
                    pending_bytes = pending_bytes
                        .checked_add(origin.retained_bytes(known))
                        .ok_or_else(|| Error::limit("bgp_mrt_gap_retained"))?;
                    self.admit_continuity_retained(
                        0,
                        pending_bytes
                            .checked_add(cut_bytes)
                            .ok_or_else(|| Error::limit("bgp_mrt_gap_retained"))?,
                        limits,
                        &mut work,
                    )?;
                    pending
                        .try_reserve(1)
                        .map_err(|_| Error::limit("bgp_mrt_gap_scope"))?;
                    pending.push((pending_key, origin));
                }
            }
        }
        // The checked normalized observation remains the initial Gap owner.
        // Retain its exact directional cut only for later exact partitions.
        if let Some(gap) = opaque_gap {
            let context = &gap.context;
            let key = (context.session.clone(), context.direction);
            if !self.pending_cuts.contains_key(&key) {
                let provenance = context.provenance.first().ok_or_else(|| {
                    bad(
                        "bgp_mrt_gap_scope",
                        record_index,
                        "opaque gap witness absent",
                    )
                })?;
                let bytes = context.session.len()
                    + gap.record_id.len()
                    + gap.reason.len()
                    + provenance.sha256.as_ref().map_or(0, String::len)
                    + std::mem::size_of::<PendingContinuityCut>();
                pending_bytes = pending_bytes
                    .checked_add(bytes)
                    .ok_or_else(|| Error::limit("bgp_mrt_gap_retained"))?;
                self.admit_continuity_retained(
                    0,
                    pending_bytes
                        .checked_add(cut_bytes)
                        .ok_or_else(|| Error::limit("bgp_mrt_gap_retained"))?,
                    limits,
                    &mut work,
                )?;
                pending
                    .try_reserve(1)
                    .map_err(|_| Error::limit("bgp_mrt_gap_scope"))?;
                pending.push((
                    key,
                    PendingContinuityCut {
                        generation: context.generation,
                        direction: context.direction,
                        record_id: gap.record_id.clone(),
                        reason: gap.reason.clone(),
                        provenance: provenance.clone(),
                    },
                ));
            }
        }
        for (session, origin) in pending {
            let bytes = origin.retained_bytes(&session.0);
            if self.pending_cuts.len() >= limits.elements {
                return Err(Error::limit("bgp_mrt_gap_scope"));
            }
            self.admit_continuity_retained(0, bytes + cut_bytes, limits, &mut work)?;
            charge_cut_work(&mut work, bytes)?;
            self.continuity_retained += bytes;
            let replaced = self.pending_cuts.insert(session.clone(), origin);
            undo.inserted_pending.push((session, replaced));
        }
        Ok((cuts, work.used()))
    }

    /// Project only an event just produced by this decoder, using its admitted
    /// session identity and the parsed outer record. No external event JSON is
    /// accepted by this internal replay seam.
    pub(crate) fn source_context(
        &self,
        batch: &MrtBatch,
        record_index: usize,
        record: &MrtRecord,
        event: &Bgp4mpEvent,
        limits: &Limits,
    ) -> Result<Option<ImportContext>> {
        let (Some(session), Some(generation)) = (event.session.as_deref(), event.generation) else {
            return Ok(None);
        };
        if event.status.names_affected_scopes() {
            return Ok(None);
        }
        let recovered;
        let outer = match &record.body {
            MrtBody::Bgp4mp(outer) => Some(outer),
            MrtBody::Opaque {
                reason: "malformed_bgp4mp_record",
                ..
            } => {
                recovered = crate::import::mrt::container::malformed_bgp4mp_scope(record)?;
                recovered.as_ref()
            }
            _ => None,
        };
        let Some(outer) = outer else {
            return Ok(None);
        };
        let direction = event.direction;
        let mut context = import_context(
            RecordContext::new(batch, record_index, record, outer).event(
                session,
                Some(u8::from(outer.locally_generated)),
                generation,
            ),
            record_source_range(record)?,
            limits,
        )?;
        context.direction = direction;
        context.validate(limits)?;
        Ok(Some(context))
    }

    pub(crate) fn source_event_kind(
        &self,
        record: &MrtRecord,
        event: &Bgp4mpEvent,
        boundary: bool,
        selected: bool,
    ) -> ImportedSourceEventKind {
        use ImportedSourceEventKind as Kind;
        let status = event.status;
        let state_advanced = selected
            && matches!(&record.body, MrtBody::Bgp4mp(outer)
            if matches!(&outer.payload, Bgp4mpPayload::State { old, new }
                if *new == 1 || (*old == 4 && *new == 3)
                    || matches!(status, ParseStatus::Rejected | ParseStatus::Quarantined)));
        if boundary
            || state_advanced
            || matches!(
                status,
                ParseStatus::DecodedNotificationReset | ParseStatus::QuarantinedSessionReset
            )
        {
            return Kind::GenerationBoundary;
        }
        if status.is_rejection() || status == ParseStatus::OpaqueUpdateContinuityGap {
            return Kind::ContinuityGap;
        }
        match &record.body {
            MrtBody::Bgp4mp(outer) => match &outer.payload {
                Bgp4mpPayload::State { .. } => Kind::SessionMetadata,
                Bgp4mpPayload::Message(bytes) => match bytes.get(18) {
                    Some(1) => Kind::Open,
                    Some(2) => Kind::Update,
                    Some(3) => Kind::Notification,
                    Some(4) => Kind::Keepalive,
                    Some(5) => Kind::RouteRefresh,
                    _ => Kind::Opaque,
                },
            },
            _ => Kind::Opaque,
        }
    }

    fn retention_scan_work(&self) -> Result<usize> {
        // Retention is tracked incrementally in O(1); charge a constant check cost.
        Ok(16)
    }

    fn admit_continuity_retained(
        &self,
        old: usize,
        new: usize,
        limits: &Limits,
        work: &mut Meter,
    ) -> Result<()> {
        work.charge(
            self.retention_scan_work()?
                .checked_mul(2)
                .ok_or_else(|| Error::limit("bgp_mrt_gap_work"))?,
        )?;
        self.retained_bytes(limits)?
            .checked_sub(old)
            .and_then(|n| n.checked_add(new))
            .filter(|n| *n <= limits.retained_bytes)
            .ok_or_else(|| Error::limit("bgp_mrt_continuity_retained"))?;
        Ok(())
    }
}

type PendingKey = (String, Option<u8>);
type ContinuityEntry = (ImportContext, usize);

/// The changes [`ReplayState::continuity_cuts`] made, in the order it made
/// them, so a failed call can put them back.
#[derive(Default)]
struct ContinuityUndo {
    count: usize,
    retained: usize,
    /// Bytes this record keeps alive (replaced contexts and cuts, prior
    /// generations), charged in `continuity_retained` until the call ends.
    held: usize,
    /// The partition inserted for the record's session and the value it replaced.
    context: Option<(String, ImportPartition, Option<ContinuityEntry>)>,
    /// The session's partition generations before an advance, in map order.
    generations: Option<(String, Vec<u64>)>,
    removed_pending: Vec<(PendingKey, PendingContinuityCut)>,
    session_generation: Option<(usize, Option<u64>)>,
    inserted_pending: Vec<(PendingKey, Option<PendingContinuityCut>)>,
}

impl ContinuityUndo {
    fn restore(self, state: &mut ReplayState) {
        for (key, replaced) in self.inserted_pending.into_iter().rev() {
            match replaced {
                Some(cut) => state.pending_cuts.insert(key, cut),
                None => state.pending_cuts.remove(&key),
            };
        }
        if let Some((index, generation)) = self.session_generation {
            state.sessions[index].continuity_generation = generation;
        }
        for (key, cut) in self.removed_pending {
            state.pending_cuts.insert(key, cut);
        }
        if let Some((session, generations)) = self.generations {
            if let Some(partitions) = state.continuity_contexts.get_mut(&session) {
                for ((context, _), generation) in partitions.values_mut().zip(generations) {
                    context.generation = generation;
                }
            }
        }
        if let Some((session, partition, replaced)) = self.context {
            if let Some(partitions) = state.continuity_contexts.get_mut(&session) {
                match replaced {
                    Some(value) => {
                        partitions.insert(partition, value);
                    }
                    None => {
                        partitions.remove(&partition);
                        if partitions.is_empty() {
                            state.continuity_contexts.remove(&session);
                        }
                    }
                }
            }
        }
        state.continuity_context_count = self.count;
        state.continuity_retained = self.retained;
    }
}

#[derive(Clone)]
struct PendingContinuityCut {
    generation: u64,
    direction: Option<u8>,
    record_id: String,
    reason: String,
    provenance: SourceRange,
}
impl PendingContinuityCut {
    fn retained_bytes(&self, session: &str) -> usize {
        session.len()
            + self.record_id.len()
            + self.reason.len()
            + self.provenance.sha256.as_ref().map_or(0, String::len)
            + std::mem::size_of::<Self>()
    }
}
fn charge_cut_work(work: &mut Meter, bytes: usize) -> Result<()> {
    work.charge(
        bytes
            .checked_mul(8)
            .ok_or_else(|| Error::limit("bgp_mrt_gap_work"))?,
    )
}

#[derive(Default)]
struct ImportedSession {
    id: String,
    identity: SessionIdentity,
    decoder: SessionState,
    fsm: Option<u16>,
    state_conflict: bool,
    /// Any state-change, OPEN or NOTIFICATION record, or a session reset this
    /// replay decided, has been seen for this session. Sticky across
    /// generations: once state evidence exists, its absence is never bridged.
    state_evidence_seen: bool,
    continuity_generation: Option<u64>,
    retained_bytes: usize,
}

impl ImportedSession {
    fn measure_retained(&self) -> usize {
        let identity = &self.identity;
        let mut bytes = self.id.capacity()
            + identity.source_id.capacity()
            + identity.checkpoint_id.capacity()
            + identity.peer_address.capacity()
            + identity.local_address.capacity();
        for opens in self.decoder.opens.values() {
            bytes = bytes.saturating_add(
                opens
                    .capacity()
                    .saturating_mul(std::mem::size_of::<OpenState>()),
            );
            for open in opens {
                let add = crate::budget::json_memory(&open.witness.value)
                    .saturating_add(open.capabilities.mp.len().saturating_mul(48))
                    .saturating_add(open.capabilities.add_path.len().saturating_mul(64))
                    .saturating_add(
                        open.capability_issues
                            .capacity()
                            .saturating_mul(std::mem::size_of::<&str>()),
                    );
                bytes = bytes.saturating_add(add);
            }
        }
        bytes
    }
    /// No state or OPEN evidence for this session precedes this point in the
    /// source, so `SessionContext::MrtSubtype` may decode its next UPDATE with
    /// the grammar the MRT subtype declares. Evidence already seen is never
    /// overridden; evidence later in the source does not revise earlier UPDATEs.
    fn state_evidence_absent(&self) -> bool {
        self.fsm.is_none()
            && !self.state_conflict
            && !self.state_evidence_seen
            && self.decoder.opens.is_empty()
    }

    fn clear_grammar(&mut self) {
        self.decoder.opens.clear();
        self.fsm = None;
        self.state_conflict = true;
    }
}

enum SessionResolution {
    Selected(usize),
    Ambiguous(Vec<AffectedScope>),
}

fn affected_scopes(
    state: &ReplayState,
    predicate: impl Fn(&ImportedSession) -> bool,
    limits: &Limits,
) -> Result<Vec<AffectedScope>> {
    let mut count = 0usize;
    let mut bytes = 0usize;
    for session in state.sessions.iter().filter(|s| predicate(s)) {
        count = count
            .checked_add(1)
            .filter(|n| *n <= limits.elements)
            .ok_or_else(|| Error::limit("bgp_mrt_affected_scopes"))?;
        bytes = session
            .id
            .len()
            .checked_mul(6)
            .and_then(|escaped| bytes.checked_add(escaped))
            .and_then(|n| n.checked_add(128))
            .filter(|n| {
                *n <= limits.retained_bytes && *n <= limits.output_bytes && *n <= limits.work
            })
            .ok_or_else(|| Error::limit("bgp_mrt_affected_scopes"))?;
    }
    let mut scopes = Vec::new();
    scopes
        .try_reserve_exact(count)
        .map_err(|_| Error::limit("bgp_mrt_affected_scopes"))?;
    for session in state.sessions.iter().filter(|s| predicate(s)) {
        scopes.push(AffectedScope {
            session: session.id.clone(),
            generation: session.decoder.generation(),
        });
    }
    Ok(scopes)
}

fn ambiguous_event(
    source: RecordContext<'_>,
    direction: Option<u8>,
    kind: Bgp4mpEventKind,
    scopes: Vec<AffectedScope>,
    range: Option<SourceRange>,
) -> Bgp4mpEvent {
    let mut event = event_json(
        source.event(
            &ambiguous_session_key(source.batch, source.outer),
            direction,
            0,
        ),
        kind,
        ParseStatus::QuarantinedAmbiguousSession,
        vec!["ambiguous_bgp4mp_session_identity"],
        Some(Json::object([
            ("coverage_scope", "compatible_sessions".into()),
            ("affected_scopes", affected_scopes_json(&scopes)),
            ("decoder_generation_advanced", false.into()),
        ])),
        range,
    );
    event.affected_scopes = Some(scopes);
    event
}

#[derive(Default)]
struct SessionIdentity {
    source_id: String,
    checkpoint_id: String,
    address_afi: u16,
    peer_address: String,
    local_address: String,
    peer_asn: Option<u32>,
    local_asn: Option<u32>,
    interface_index: Option<u16>,
}

impl SessionIdentity {
    fn from_record(batch: &MrtBatch, outer: &Bgp4mp) -> Self {
        let known_asn = |asn| (asn != 0 && !(outer.asn_width == 2 && asn == 23_456)).then_some(asn);
        Self {
            source_id: batch.source.source_id.clone(),
            checkpoint_id: batch.source.checkpoint_id.clone(),
            address_afi: outer.address_afi,
            peer_address: outer.peer_address.to_string(),
            local_address: outer.local_address.to_string(),
            peer_asn: known_asn(outer.peer_asn),
            local_asn: known_asn(outer.local_asn),
            interface_index: (outer.interface_index != 0).then_some(outer.interface_index),
        }
    }

    fn bucket_key(&self) -> SessionBucketKey {
        (
            self.source_id.clone(),
            self.checkpoint_id.clone(),
            self.address_afi,
            self.peer_address.clone(),
            self.local_address.clone(),
        )
    }

    fn same_partition_and_addresses(&self, other: &Self) -> bool {
        self.source_id == other.source_id
            && self.checkpoint_id == other.checkpoint_id
            && self.address_afi == other.address_afi
            && self.peer_address == other.peer_address
            && self.local_address == other.local_address
    }

    fn compatible(&self, other: &Self) -> bool {
        self.same_partition_and_addresses(other)
            && compatible_value(self.peer_asn, other.peer_asn)
            && compatible_value(self.local_asn, other.local_asn)
            && compatible_value(self.interface_index, other.interface_index)
    }

    fn enrich(&mut self, other: &Self) {
        self.peer_asn = self.peer_asn.or(other.peer_asn);
        self.local_asn = self.local_asn.or(other.local_asn);
        self.interface_index = self.interface_index.or(other.interface_index);
    }
}

fn compatible_value<T: Copy + Eq>(left: Option<T>, right: Option<T>) -> bool {
    left.is_none() || right.is_none() || left == right
}

pub(crate) struct ReplayRecord {
    pub event: Bgp4mpEvent,
    pub observation: Option<ImportedUpdate>,
    pub continuity_gap: Option<ImportContinuityCut>,
}

#[derive(Clone, Copy)]
pub(crate) struct RecordContext<'a> {
    pub(crate) batch: &'a MrtBatch,
    pub(crate) record_index: usize,
    pub(crate) record: &'a MrtRecord,
    pub(crate) outer: &'a Bgp4mp,
}

impl<'a> RecordContext<'a> {
    fn new(
        batch: &'a MrtBatch,
        record_index: usize,
        record: &'a MrtRecord,
        outer: &'a Bgp4mp,
    ) -> Self {
        Self {
            batch,
            record_index,
            record,
            outer,
        }
    }

    fn event(self, key: &'a str, direction: Option<u8>, generation: u64) -> EventContext<'a> {
        EventContext {
            source: self,
            key,
            direction,
            generation,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct EventContext<'a> {
    pub(crate) source: RecordContext<'a>,
    pub(crate) key: &'a str,
    pub(crate) direction: Option<u8>,
    pub(crate) generation: u64,
}

/// Apply one source-ordered BGP4MP state-change record. The record is evidence
/// of a reported FSM transition, not endpoint truth.
pub(crate) fn replay_state_record(
    batch: &MrtBatch,
    record_index: usize,
    record: &MrtRecord,
    limits: &Limits,
    state: &mut ReplayState,
) -> Result<Bgp4mpEvent> {
    let MrtBody::Bgp4mp(outer) = &record.body else {
        return Err(bad("bgp_mrt_state", record_index, "record is not BGP4MP"));
    };
    let source = RecordContext::new(batch, record_index, record, outer);
    let Bgp4mpPayload::State { old, new } = &outer.payload else {
        return Err(bad(
            "bgp_mrt_state",
            record_index,
            "record is not a state change",
        ));
    };
    let (old, new) = (*old, *new);
    let source_range = record_source_range(record)?;
    let session_index = match resolve_session(batch, outer, limits, state)? {
        SessionResolution::Selected(index) => index,
        SessionResolution::Ambiguous(scopes) => {
            return Ok(ambiguous_event(
                source,
                None,
                Bgp4mpEventKind::StateChange,
                scopes,
                None,
            ))
        }
    };
    let key = state.sessions[session_index].id.clone();
    let result = (|| -> Result<Bgp4mpEvent> {
        let session = &mut state.sessions[session_index];
        session.state_evidence_seen = true;
        let mut issues = Vec::new();
        let mut parse_status = ParseStatus::ReportedTransition;

        if !(1..=6).contains(&old) || !(1..=6).contains(&new) {
            issues.push("invalid_fsm_state_value");
            parse_status = ParseStatus::Rejected;
            session.decoder.reset()?;
            session.fsm = None;
            session.state_conflict = true;
        } else if !valid_fsm_transition(old, new) {
            issues.push("illegal_reported_fsm_transition");
            parse_status = ParseStatus::Quarantined;
            session.decoder.reset()?;
            session.fsm = None;
            session.state_conflict = true;
        } else if session.fsm.is_some_and(|prior| prior != old) {
            issues.push("reported_old_state_conflicts_with_prior_new_state");
            parse_status = ParseStatus::Quarantined;
            session.decoder.reset()?;
            session.fsm = None;
            session.state_conflict = true;
        } else {
            // Idle begins a fresh session generation. OpenSent -> Active reports
            // a failed TCP attempt (RFC 4271, Section 8.2.2); OPEN evidence from
            // that attempt must not negotiate capabilities for the retry.
            if new == 1 || (old == 4 && new == 3) {
                session.decoder.reset()?;
            }
            session.fsm = Some(new);
            session.state_conflict = false;
            if new == 6 {
                let (_, basis) = crate::session::layout::layout_evidence(&session.decoder, true);
                if basis != "both_four_octet_advertisements"
                    && basis != "two_octet_bilateral_advertisements"
                {
                    issues.push("established_state_without_unambiguous_bilateral_open");
                }
            }
        }

        let generation = session.decoder.generation();
        Ok(event_json(
            source.event(&key, None, generation),
            Bgp4mpEventKind::StateChange,
            parse_status,
            issues,
            Some(Json::object([
                ("old_state", old.into()),
                ("new_state", new.into()),
                ("session_state_known", session.fsm.is_some().into()),
                ("source_range", range_json(&source_range)),
            ])),
            None,
        ))
    })();
    state.sync_session_retained(session_index);
    result
}

/// Replay one BGP4MP message from its checked absolute source range. The caller
/// has already reparsed the original source, verified its seal/hash, and
/// compared this range with the embedded message bytes.
pub(crate) fn replay_message_record(
    batch: &MrtBatch,
    record_index: usize,
    record: &MrtRecord,
    message_range: SourceRange,
    limits: &Limits,
    state: &mut ReplayState,
) -> Result<ReplayRecord> {
    let MrtBody::Bgp4mp(outer) = &record.body else {
        return Err(bad("bgp_mrt_message", record_index, "record is not BGP4MP"));
    };
    let source = RecordContext::new(batch, record_index, record, outer);
    let Bgp4mpPayload::Message(bytes) = &outer.payload else {
        return Err(bad(
            "bgp_mrt_message",
            record_index,
            "record is not a message",
        ));
    };
    let direction = u8::from(outer.locally_generated);
    let session_index = match resolve_session(batch, outer, limits, state)? {
        SessionResolution::Selected(index) => index,
        SessionResolution::Ambiguous(scopes) => {
            return Ok(ReplayRecord {
                event: ambiguous_event(
                    source,
                    Some(direction),
                    Bgp4mpEventKind::Message,
                    scopes,
                    Some(message_range),
                ),
                observation: None,
                continuity_gap: None,
            })
        }
    };
    let key = state.sessions[session_index].id.clone();
    let session_context = state.session_context;
    let shared_output = state.evidence_layout == crate::store::mrt_blob::EvidenceLayout::SharedV3;
    let result = (|| -> Result<ReplayRecord> {
        let session = &mut state.sessions[session_index];
        let (negotiated, capability_basis) = crate::session::layout::layout_evidence(
            &session.decoder,
            session.fsm == Some(6) && !session.state_conflict,
        );
        let extended_message = negotiated.extended_message_senders.contains(&direction);

        let message_type = match producer::validate_message_frame(bytes, extended_message) {
            Ok(message_type) => message_type,
            Err(error) if error.code == ErrorCode::LimitExceeded => return Err(error),
            Err(error) => {
                session.clear_grammar();
                return Ok(ReplayRecord {
                    event: rejected_message_event(
                        source.event(&key, Some(direction), session.decoder.generation()),
                        &message_range,
                        ParseStatus::Rejected,
                        "bgp4mp_message_frame_rejected",
                        &error,
                    ),
                    observation: None,
                    continuity_gap: None,
                });
            }
        };
        let generation = session.decoder.generation();
        let mut issues = Vec::new();
        // Bridging is decided before this record counts as evidence: an OPEN or
        // NOTIFICATION is itself session-state evidence for every later record.
        let subtype_declared =
            session_context == SessionContext::MrtSubtype && session.state_evidence_absent();
        if matches!(message_type, 1 | 3) {
            session.state_evidence_seen = true;
        }

        match message_type {
            1 => {
                let source_metadata =
                    source_json(batch, record_index, record, outer, &key, direction);
                let evidence = message_evidence(record, outer, &message_range);
                let mut open =
                    match producer::parse_open_imported(bytes, source_metadata, evidence, limits) {
                        Ok(open) => open,
                        Err(error) if error.code == ErrorCode::LimitExceeded => return Err(error),
                        Err(error) => {
                            return Ok(ReplayRecord {
                                event: rejected_message_event(
                                    source.event(&key, Some(direction), generation),
                                    &message_range,
                                    ParseStatus::Rejected,
                                    "bgp4mp_open_rejected",
                                    &error,
                                ),
                                observation: None,
                                continuity_gap: None,
                            });
                        }
                    };
                let expected_asn = if outer.locally_generated {
                    outer.local_asn
                } else {
                    outer.peer_asn
                };
                // The 2-octet MRT subtypes carry the legacy ASN field. In an
                // AS_TRANS session, the OPEN's four-octet capability is not
                // comparable to that container field; 4-octet MRT subtypes are.
                let advertised_asn = if outer.asn_width == 4 {
                    open.four_octet_asn
                        .unwrap_or(u32::from(open.autonomous_system))
                } else {
                    u32::from(open.autonomous_system)
                };
                if advertised_asn != expected_asn {
                    open.ambiguous = true;
                    open.capabilities.valid = false;
                    open.capability_issues
                        .push("open_asn_disagrees_with_mrt_peer_metadata");
                    issues.push("open_asn_disagrees_with_mrt_peer_metadata");
                }
                let opening_state_known =
                    !session.state_conflict && matches!(session.fsm, Some(2..=4));
                if opening_state_known {
                    let open_count: usize = session.decoder.opens.values().map(Vec::len).sum();
                    if open_count >= limits.elements {
                        return Err(Error::limit("bgp_mrt_open_records"));
                    }
                    session
                        .decoder
                        .opens
                        .entry(direction)
                        .or_default()
                        .push(open.clone());
                } else {
                    issues.push("open_outside_opening_fsm_state_not_used_for_layout");
                }
                let (_, basis) = crate::session::layout::layout_evidence(&session.decoder, true);
                let event = event_json(
                    source.event(&key, Some(direction), generation),
                    Bgp4mpEventKind::Message,
                    if opening_state_known {
                        ParseStatus::DecodedOpen
                    } else {
                        ParseStatus::QuarantinedOpenFsmState
                    },
                    issues,
                    Some(claims::object!([
                        ("open_witness", open.witness.value),
                        ("capability_context_basis", basis.into()),
                        ..claims::MRT_OPEN_DETAIL,
                    ])),
                    Some(message_range),
                );
                Ok(ReplayRecord {
                    event,
                    observation: None,
                    continuity_gap: None,
                })
            }
            2 => {
                // RFC 8050 Section 2: MRT subtypes signal how capability-dependent
                // structures are parsed. Only the absence of any session evidence
                // is bridged, and the output says so on every event/observation.
                let capability_basis = if subtype_declared {
                    issues.push(SESSION_STATE_NOT_OBSERVED);
                    MRT_SUBTYPE_DECLARED
                } else {
                    capability_basis
                };
                if !subtype_declared && (session.fsm != Some(6) || session.state_conflict) {
                    issues.push("update_without_known_established_state");
                    return Ok(ReplayRecord {
                        event: event_json(
                            source.event(&key, Some(direction), generation),
                            Bgp4mpEventKind::Message,
                            ParseStatus::Quarantined,
                            issues,
                            Some(Json::object([
                                ("capability_context_basis", capability_basis.into()),
                                ("container_add_path", outer.add_path.into()),
                            ])),
                            Some(message_range),
                        ),
                        observation: None,
                        continuity_gap: None,
                    });
                }
                if !subtype_declared
                    && !matches!(
                        capability_basis,
                        "both_four_octet_advertisements" | "two_octet_bilateral_advertisements"
                    )
                {
                    issues.push("capability_context_unresolved");
                    return Ok(ReplayRecord {
                        event: event_json(
                            source.event(&key, Some(direction), generation),
                            Bgp4mpEventKind::Message,
                            ParseStatus::Quarantined,
                            issues,
                            Some(Json::object([
                                ("capability_context_basis", capability_basis.into()),
                                ("container_add_path", outer.add_path.into()),
                            ])),
                            Some(message_range),
                        ),
                        observation: None,
                        continuity_gap: None,
                    });
                }
                if negotiated
                    .unresolved_add_path
                    .iter()
                    .any(|(sender, _, _)| *sender == direction)
                {
                    issues.push("add_path_capability_context_unresolved");
                    return Ok(ReplayRecord {
                        event: event_json(
                            source.event(&key, Some(direction), generation),
                            Bgp4mpEventKind::Message,
                            ParseStatus::Quarantined,
                            issues,
                            Some(Json::object([
                                ("capability_context_basis", capability_basis.into()),
                                ("container_add_path", outer.add_path.into()),
                            ])),
                            Some(message_range),
                        ),
                        observation: None,
                        continuity_gap: None,
                    });
                }

                let mut wire_layout = negotiated.clone();
                if subtype_declared {
                    // Without OPEN evidence no family is excluded: each MP_REACH/
                    // MP_UNREACH attribute names its own AFI/SAFI, as a stateless
                    // MRT parser reads it.
                    wire_layout.mp = SUBTYPE_DECLARED_FAMILIES.into_iter().collect();
                }
                let asn_width_conflict =
                    !subtype_declared && usize::from(outer.asn_width) != negotiated.asn_width;
                // RFC 6396's AS4 subtype defines the embedded AS_PATH width;
                // RFC 8050's ADD-PATH subtype defines this record's NLRI layout.
                // OPEN capabilities remain the independent negotiation evidence.
                wire_layout.asn_width = usize::from(outer.asn_width);
                for (afi, safi) in [(1u16, 1u8), (1, 2), (2, 1), (2, 2)]
                    .into_iter()
                    .chain(negotiated.mp.iter().copied())
                {
                    wire_layout.add_path.remove(&(direction, afi, safi));
                    if outer.add_path {
                        wire_layout.add_path.insert((direction, afi, safi));
                    }
                }
                wire_layout.shared_output = shared_output;
                let mut budget = producer::Budget::new(limits);
                let mut parsed = match parse_replayed_update(
                    bytes,
                    &wire_layout,
                    Some(direction),
                    limits,
                    &mut budget,
                ) {
                    Ok(parsed) => parsed,
                    Err(error) if error.code == ErrorCode::LimitExceeded => return Err(error),
                    Err(error) => {
                        let mut rejected_issues = vec!["bgp4mp_update_rejected"];
                        if subtype_declared {
                            rejected_issues.push(SESSION_STATE_NOT_OBSERVED);
                        }
                        return Ok(ReplayRecord {
                            event: rejected_message_event_with(
                                source.event(&key, Some(direction), generation),
                                &message_range,
                                ParseStatus::Rejected,
                                rejected_issues,
                                &error,
                            ),
                            observation: None,
                            continuity_gap: None,
                        });
                    }
                };

                if session.decoder.opens.values().flatten().any(|open| {
                    open.capability_issues.iter().any(|issue| {
                        matches!(
                            *issue,
                            "unsupported_capability_retained_by_hash"
                                | "unsupported_open_parameter_retained_by_hash"
                        )
                    })
                }) {
                    parsed
                        .issues
                        .push("unsupported_session_capabilities_not_interpreted");
                }

                let add_path_conflict = !subtype_declared
                    && parsed.records.iter().any(|route| {
                        let family = (direction, route.prefix.afi, route.prefix.safi);
                        negotiated.unresolved_add_path.contains(&family)
                            || negotiated.add_path.contains(&family) != route.path_id.is_some()
                    });
                if asn_width_conflict || add_path_conflict {
                    issues.push(if asn_width_conflict {
                        "container_asn_width_conflicts_with_bilateral_open"
                    } else {
                        "container_add_path_layout_conflicts_with_bilateral_open"
                    });
                    return Ok(ReplayRecord {
                        event: event_json(
                            source.event(&key, Some(direction), generation),
                            Bgp4mpEventKind::Message,
                            ParseStatus::Quarantined,
                            issues,
                            Some(update_detail(
                                &parsed,
                                outer,
                                capability_basis,
                                &message_range,
                                shared_output,
                            )),
                            Some(message_range),
                        ),
                        observation: None,
                        continuity_gap: None,
                    });
                }
                if parsed.known_disposition == UpdateAction::SessionReset {
                    issues.push("malformed_update_requires_session_reset");
                    session.decoder.reset()?;
                    session.fsm = None;
                    session.state_evidence_seen = true;
                    return Ok(ReplayRecord {
                        event: event_json(
                            source.event(&key, Some(direction), generation),
                            Bgp4mpEventKind::Message,
                            ParseStatus::QuarantinedSessionReset,
                            issues,
                            Some(update_detail(
                                &parsed,
                                outer,
                                capability_basis,
                                &message_range,
                                shared_output,
                            )),
                            Some(message_range),
                        ),
                        observation: None,
                        continuity_gap: None,
                    });
                }

                if parsed.peer_relationship_unresolved {
                    issues.push("peer_relationship_context_unresolved_update_not_admitted");
                }

                issues.extend(parsed.issues.iter().copied());
                if observation_time_ns(record).is_none() {
                    issues.push("invalid_mrt_record_timestamp");
                }
                let context = import_context(
                    source.event(&key, Some(direction), generation),
                    message_range.clone(),
                    limits,
                )?;
                let details = update_detail(
                    &parsed,
                    outer,
                    capability_basis,
                    &message_range,
                    shared_output,
                );
                let event_issues = issues.clone();
                // Imported observations bind the complete BGP message through
                // ImportContext. Packet-relative route spans belong only to the
                // captured evidence carrier and must not be asserted here.
                let mut imported_records = std::mem::take(&mut parsed.records);
                let (occurrence_inventory, attribute_section) = imported_attribute_inventory_with(
                    &parsed.attribute_ranges,
                    bytes,
                    &message_range,
                    imported_records.len(),
                    shared_output,
                    limits,
                )?;
                let identities = imported_route_identities(&mut imported_records, limits)?;
                let observation_source = ObservationSource {
                    kind: SourceKind::Imported,
                    source_id: batch.source.source_id.clone(),
                    record_id: record_id(record_index, record, &message_range),
                    session: Some(key.clone()),
                    generation: Some(generation),
                    direction: Some(direction),
                    observed_at_ns: observation_time_ns(record),
                    peer: Some(peer_identity(outer)),
                    local: Some(local_identity(outer)),
                };
                let atomic_aggregate = crate::wire::accepted_attribute(&parsed.attribute_ranges, 6);
                let msg_source = Source {
                    kind: SourceKind::Imported,
                    source_id: observation_source.source_id.clone(),
                    record_id: observation_source.record_id.clone(),
                    observed_at_ns: observation_source.observed_at_ns,
                    session: observation_source.session.clone(),
                    direction: observation_source.direction,
                    peer: observation_source.peer.clone(),
                    local: observation_source.local.clone(),
                };
                let envelope_details = EnvelopeDetails {
                    message_detail: Some(details),
                    evidence: None,
                    import_context: Some(context.json()),
                };
                let normalized = if shared_output {
                    crate::render::route_evidence_v2::imported_update_v3(
                        msg_source,
                        generation,
                        &imported_records,
                        &identities,
                        occurrence_inventory,
                        atomic_aggregate,
                        issues,
                        envelope_details,
                        limits,
                    )?
                } else {
                    let mut normalized = envelope(
                        msg_source,
                        generation,
                        0,
                        &imported_records,
                        issues,
                        envelope_details,
                        limits,
                    )?;
                    crate::render::route_evidence_v2::finish_imported_update(
                        &mut normalized,
                        &identities,
                        occurrence_inventory,
                        atomic_aggregate,
                        limits,
                    )?;
                    normalized
                };
                // `envelope` renders one route per record.
                let route_count = imported_records.len();
                let projection_incomplete = route_projection_incomplete(&parsed);
                let observation = ImportedUpdate {
                    rendered: normalized,
                    source: observation_source,
                    context: context.clone(),
                    routes: imported_routes(imported_records, identities)?,
                    occurrences: std::mem::take(&mut parsed.attribute_ranges),
                    message: imported_message(bytes)?,
                    attributes: attribute_section,
                    atomic_aggregate,
                    limits: limits.clone(),
                };
                Ok(ReplayRecord {
                    event: event_json(
                        source.event(&key, Some(direction), generation),
                        Bgp4mpEventKind::Message,
                        if projection_incomplete {
                            ParseStatus::OpaqueUpdateContinuityGap
                        } else {
                            ParseStatus::DecodedUpdateCandidate
                        },
                        event_issues,
                        Some(Json::object([
                            ("capability_context_basis", capability_basis.into()),
                            (
                                "observation_record_id",
                                record_id(record_index, record, &message_range).into(),
                            ),
                            ("route_count", route_count.json()),
                        ])),
                        Some(message_range.clone()),
                    ),
                    observation: Some(observation),
                    continuity_gap: projection_incomplete.then(|| ImportContinuityCut {
                        context,
                        record_id: record_id(record_index, record, &message_range),
                        reason: "decoded_update_opaque_route_evidence".to_owned(),
                    }),
                })
            }
            3 => {
                if bytes.len() < 21 {
                    let error = bad(
                        "bgp_notification",
                        19,
                        "NOTIFICATION is shorter than its header",
                    );
                    return Ok(ReplayRecord {
                        event: rejected_message_event(
                            source.event(&key, Some(direction), generation),
                            &message_range,
                            ParseStatus::Rejected,
                            "bgp4mp_notification_rejected",
                            &error,
                        ),
                        observation: None,
                        continuity_gap: None,
                    });
                }
                session.decoder.reset()?;
                session.fsm = None;
                let next_generation = session.decoder.generation();
                let mut event = event_json(
                    source.event(&key, Some(direction), generation),
                    Bgp4mpEventKind::Message,
                    ParseStatus::DecodedNotificationReset,
                    Vec::new(),
                    Some(Json::object([
                        ("error_code", bytes[19].into()),
                        ("error_subcode", bytes[20].into()),
                        (
                            "data_sha256",
                            sha256::hex(&sha256::digest(&bytes[21..])).into(),
                        ),
                        ("next_generation", next_generation.json()),
                    ])),
                    Some(message_range),
                );
                event.next_generation = Some(next_generation);
                Ok(ReplayRecord {
                    event,
                    observation: None,
                    continuity_gap: None,
                })
            }
            4 => {
                if bytes.len() != 19 {
                    let error = bad("bgp_keepalive", 16, "KEEPALIVE must be 19 bytes");
                    return Ok(ReplayRecord {
                        event: rejected_message_event(
                            source.event(&key, Some(direction), generation),
                            &message_range,
                            ParseStatus::Rejected,
                            "bgp4mp_keepalive_rejected",
                            &error,
                        ),
                        observation: None,
                        continuity_gap: None,
                    });
                }
                // RFC 4271 sends the local KEEPALIVE before entering OpenConfirm,
                // including DelayOpen paths. This does not authorize incoming controls
                // in an opening state or infer negotiation from one OPEN.
                let (_, opening_basis) =
                    crate::session::layout::layout_evidence(&session.decoder, true);
                let opening_sender = outer.locally_generated
                    && matches!(session.fsm, Some(2..=4))
                    && matches!(
                        opening_basis,
                        "both_four_octet_advertisements" | "two_octet_bilateral_advertisements"
                    );
                let accepted_state = !session.state_conflict
                    && (matches!(session.fsm, Some(5 | 6)) || opening_sender);
                Ok(ReplayRecord {
                    event: event_json(
                        source.event(&key, Some(direction), generation),
                        Bgp4mpEventKind::Message,
                        if accepted_state {
                            ParseStatus::DecodedKeepalive
                        } else {
                            ParseStatus::QuarantinedKeepaliveFsmState
                        },
                        if accepted_state {
                            Vec::new()
                        } else {
                            vec!["keepalive_outside_open_confirm_or_established"]
                        },
                        None,
                        Some(message_range),
                    ),
                    observation: None,
                    continuity_gap: None,
                })
            }
            5 => {
                if bytes.len() != 23 {
                    let error = bad("bgp_route_refresh", 16, "invalid ROUTE-REFRESH length");
                    return Ok(ReplayRecord {
                        event: rejected_message_event(
                            source.event(&key, Some(direction), generation),
                            &message_range,
                            ParseStatus::Rejected,
                            "bgp4mp_route_refresh_rejected",
                            &error,
                        ),
                        observation: None,
                        continuity_gap: None,
                    });
                }
                let accepted_state = !session.state_conflict && session.fsm == Some(6);
                // RFC 7313 section 4 describes the sender's procedure: the
                // opposite-side receiver advertised support to that sender.
                // This is observed wire layout evidence, not proof that either
                // endpoint negotiated or processed the refresh. The separate
                // receiver error-handling condition in section 5 is not inferred.
                let (receiver_capability70, refresh_basis) =
                    refresh_sender_layout(&session.decoder, direction);
                let subtype = bytes[21];
                let parse_status = if subtype > 2 {
                    issues.push("unknown_route_refresh_subtype_ignored");
                    ParseStatus::IgnoredUnknownRouteRefreshSubtype
                } else if !accepted_state {
                    ParseStatus::QuarantinedRouteRefreshFsmState
                } else if matches!(subtype, 1 | 2) && !receiver_capability70 {
                    issues.push("enhanced_route_refresh_unresolved_context");
                    ParseStatus::QuarantinedRouteRefreshCapabilityContext
                } else {
                    ParseStatus::DecodedRouteRefresh
                };
                if !accepted_state {
                    issues.push("route_refresh_outside_established");
                }
                Ok(ReplayRecord {
                    event: event_json(
                        source.event(&key, Some(direction), generation),
                        Bgp4mpEventKind::Message,
                        parse_status,
                        issues,
                        Some(claims::object!([
                            ("afi", be16(bytes, 19)?.into()),
                            ("subtype", subtype.into()),
                            ("safi", bytes[22].into()),
                            ("receiver_open_direction", (1 - direction).into()),
                            (
                                "receiver_capability70_advertised",
                                receiver_capability70.into(),
                            ),
                            ("sender_layout_basis", refresh_basis.into()),
                            ..claims::MRT_ROUTE_REFRESH_DETAIL,
                        ])),
                        Some(message_range),
                    ),
                    observation: None,
                    continuity_gap: None,
                })
            }
            _ => Ok(ReplayRecord {
                event: event_json(
                    source.event(&key, Some(direction), generation),
                    Bgp4mpEventKind::Message,
                    ParseStatus::Rejected,
                    vec!["unsupported_bgp_message_type"],
                    Some(Json::object([("message_type", message_type.into())])),
                    Some(message_range),
                ),
                observation: None,
                continuity_gap: None,
            }),
        }
    })();
    state.sync_session_retained(session_index);
    result
}

/// Qualify only the RFC 7313 sender layout from same-generation wire OPENs.
/// Session/FSM admission is checked separately; no reported BMP OPEN is used.
fn refresh_sender_layout(state: &SessionState, direction: u8) -> (bool, &'static str) {
    let Some(opens) = state.opens.get(&(1 - direction)) else {
        return (false, "missing_receiver_open");
    };
    if opens.is_empty() {
        return (false, "missing_receiver_open");
    }
    let Some(open) = state.unambiguous_open(1 - direction) else {
        return (false, "ambiguous_receiver_open");
    };
    if open.ambiguous || !open.capabilities.valid {
        return (false, "invalid_receiver_open");
    }
    if !open.capabilities.enhanced_refresh {
        return (false, "receiver_did_not_advertise_capability70");
    }
    (true, "observed_peer_capability70_for_sender_layout")
}

fn resolve_session(
    batch: &MrtBatch,
    outer: &Bgp4mp,
    limits: &Limits,
    state: &mut ReplayState,
) -> Result<SessionResolution> {
    let incoming = SessionIdentity::from_record(batch, outer);
    let bucket_key = incoming.bucket_key();
    let mut selected = None;
    let mut ambiguous = false;
    if let Some(candidates) = state.session_buckets.get(&bucket_key) {
        for &index in candidates {
            if state.sessions[index].identity.compatible(&incoming)
                && selected.replace(index).is_some()
            {
                ambiguous = true;
                break;
            }
        }
    }
    if ambiguous {
        let affected = affected_scopes(
            state,
            |session| session.identity.compatible(&incoming),
            limits,
        )?;
        if let Some(candidates) = state.session_buckets.get(&bucket_key).cloned() {
            for index in candidates {
                if state.sessions[index].identity.compatible(&incoming) {
                    state.sessions[index].clear_grammar();
                    state.sync_session_retained(index);
                }
            }
        }
        return Ok(SessionResolution::Ambiguous(affected));
    }
    if let Some(index) = selected {
        state.sessions[index].identity.enrich(&incoming);
        state.sync_session_retained(index);
        return Ok(SessionResolution::Selected(index));
    }
    if state.sessions.len() >= limits.active {
        return Err(Error::limit("bgp_mrt_active_sessions"));
    }
    let slot = state.session_buckets.get(&bucket_key).map_or(0, Vec::len);
    let id = session_key(batch, outer, slot);
    let mut decoder = SessionState::default();
    if let Some(relationship) = state.peer_relationship {
        decoder.set_peer_relationship(relationship);
    }
    state
        .sessions
        .try_reserve(1)
        .map_err(|_| Error::limit("bgp_mrt_active_sessions"))?;
    let index = state.sessions.len();
    let mut index_charge = id.len() + std::mem::size_of::<(String, usize)>();
    if !state.session_buckets.contains_key(&bucket_key) {
        let (a, b, _, c, d) = &bucket_key;
        index_charge += a.len()
            + b.len()
            + c.len()
            + d.len()
            + std::mem::size_of::<(SessionBucketKey, Vec<usize>)>();
    }
    state.sessions.push(ImportedSession {
        id: id.clone(),
        identity: incoming,
        decoder,
        ..ImportedSession::default()
    });
    state.session_index.insert(id, index);
    // A bucket is charged by its allocated slots, which grow one at a time.
    let bucket = state.session_buckets.entry(bucket_key).or_default();
    let slots = bucket.capacity();
    bucket.reserve_exact(1);
    bucket.push(index);
    index_charge += (bucket.capacity() - slots) * std::mem::size_of::<usize>();
    state.index_retained = state.index_retained.saturating_add(index_charge);
    state.sync_session_retained(index);
    Ok(SessionResolution::Selected(index))
}

/// An opaque malformed record has a full-record witness, not an embedded
/// message range. Recover only independently validated header scope; otherwise
/// conservatively report unknown coverage of this source/checkpoint.
pub(crate) fn replay_malformed_record(
    batch: &MrtBatch,
    record_index: usize,
    record: &MrtRecord,
    limits: &Limits,
    state: &mut ReplayState,
) -> Result<Bgp4mpEvent> {
    if let Some(outer) = crate::import::mrt::container::malformed_bgp4mp_scope(record)? {
        let source = RecordContext::new(batch, record_index, record, &outer);
        let index = match resolve_session(batch, &outer, limits, state)? {
            SessionResolution::Selected(index) => index,
            SessionResolution::Ambiguous(scopes) => {
                return Ok(ambiguous_event(
                    source,
                    None,
                    Bgp4mpEventKind::MalformedRecord,
                    scopes,
                    None,
                ))
            }
        };
        let session = &mut state.sessions[index];
        session.clear_grammar();
        let id = session.id.clone();
        let generation = session.decoder.generation();
        state.sync_session_retained(index);
        return Ok(event_json(
            source.event(&id, None, generation),
            Bgp4mpEventKind::MalformedRecord,
            ParseStatus::Rejected,
            vec!["malformed_bgp4mp_record"],
            Some(Json::object([
                ("coverage_scope", "validated_header_session".into()),
                ("decoder_generation_advanced", false.into()),
            ])),
            None,
        ));
    }
    let affected = affected_scopes(state, |_| true, limits)?;
    for session in &mut state.sessions {
        session.clear_grammar();
    }
    state.sync_all_sessions_retained();
    let record_range = record_source_range(record)?;
    let rendered =
        render::malformed_record_event(batch, record_index, record, &record_range, &affected);
    Ok(Bgp4mpEvent {
        kind: Bgp4mpEventKind::MalformedRecord,
        status: ParseStatus::QuarantinedCoverageUnknown,
        session: None,
        generation: None,
        direction: None,
        affected_scopes: Some(affected),
        next_generation: None,
        rendered,
    })
}

fn valid_fsm_transition(old: u16, new: u16) -> bool {
    match old {
        1 => matches!(new, 2 | 3),
        2 => matches!(new, 1 | 3 | 4 | 5),
        3 => matches!(new, 1 | 2 | 4 | 5),
        4 => matches!(new, 1 | 3 | 5),
        5 => matches!(new, 1 | 6),
        6 => new == 1,
        _ => false,
    }
}

fn session_key(batch: &MrtBatch, outer: &Bgp4mp, slot: usize) -> String {
    format!(
        "mrt-bgp4mp:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}",
        batch.source.source_id.len(),
        batch.source.source_id,
        batch.source.checkpoint_id.len(),
        batch.source.checkpoint_id,
        outer.address_afi,
        outer.peer_address.to_string().len(),
        outer.peer_address,
        outer.local_address.to_string().len(),
        outer.local_address,
        outer.peer_asn,
        outer.local_asn,
        outer.interface_index,
        slot,
    )
}

fn ambiguous_session_key(batch: &MrtBatch, outer: &Bgp4mp) -> String {
    format!(
        "mrt-bgp4mp-ambiguous:{}",
        session_key(batch, outer, usize::MAX)
    )
}

fn peer_identity(outer: &Bgp4mp) -> String {
    format!("{}@{}", outer.peer_asn, outer.peer_address)
}

fn local_identity(outer: &Bgp4mp) -> String {
    format!("{}@{}", outer.local_asn, outer.local_address)
}

pub(crate) fn record_id(
    record_index: usize,
    record: &MrtRecord,
    message_range: &SourceRange,
) -> String {
    format!(
        "mrt-bgp4mp:{}:{}:{}:{}",
        record.offset,
        record.subtype,
        record_index,
        message_range.sha256.as_deref().unwrap_or(&record.sha256),
    )
}

fn observation_time_ns(record: &MrtRecord) -> Option<i64> {
    let micros = if record.record_type == 17 {
        // RFC 6396 ET is an explicit microsecond field, not an optional zero.
        // Preserve malformed raw values in record/event evidence, but expose
        // no usable numeric observation time when the field is absent/invalid.
        record.time.microseconds.filter(|us| *us < 1_000_000)?
    } else {
        0
    };
    let seconds = i64::from(record.time.seconds).checked_mul(1_000_000_000)?;
    seconds.checked_add(i64::from(micros).checked_mul(1_000)?)
}

/// Exact imported value bytes and message-relative coordinates, with no packet
/// carrier. The sealed store independently binds this inventory to source.
/// Shared imported semantic donor. A sizing pass holds one identity at a time;
/// aggregate admission precedes the retained vector and span clearing.
pub(crate) fn imported_route_identities(
    records: &mut [RouteRecord],
    limits: &Limits,
) -> Result<Vec<RenderedIdentity>> {
    let cap = limits
        .input_bytes
        .min(limits.retained_bytes)
        .min(limits.output_bytes);
    let mut size = 0usize;
    for record in records.iter() {
        let identity = capture_semantic_identity_parts(record, limits)?;
        size = size
            .checked_add(
                identity
                    .json
                    .encoded_len_bounded(cap.saturating_sub(size))?,
            )
            .filter(|size| *size <= cap)
            .ok_or_else(|| Error::limit("bgp_mrt_semantic_identity_fanout"))?;
    }
    if size
        .checked_mul(2)
        .filter(|size| *size <= limits.work)
        .is_none()
    {
        return Err(Error::limit("bgp_mrt_semantic_identity_work"));
    }
    let mut identities = Vec::new();
    identities
        .try_reserve_exact(records.len())
        .map_err(|_| Error::limit("bgp_mrt_semantic_identity"))?;
    for route in records {
        identities.push(capture_semantic_identity_parts(route, limits)?);
        route.start = 0;
        route.end = 0;
        route.attribute_ranges = std::sync::Arc::from([]);
    }
    Ok(identities)
}

/// The typed routes of an imported UPDATE: each span-cleared record with the
/// semantic identity computed before its spans were cleared.
pub(crate) fn imported_routes(
    records: Vec<RouteRecord>,
    identities: Vec<RenderedIdentity>,
) -> Result<Vec<ImportedRoute>> {
    if records.len() != identities.len() {
        return Err(bad(
            "bgp_mrt_import",
            0,
            "identity fanout does not match routes",
        ));
    }
    let mut routes = Vec::new();
    routes
        .try_reserve_exact(records.len())
        .map_err(|_| Error::limit("bgp_mrt_semantic_identity"))?;
    routes.extend(
        records
            .into_iter()
            .zip(identities)
            .map(|(record, identity)| ImportedRoute { record, identity }),
    );
    Ok(routes)
}

/// An owned copy of the UPDATE an imported observation closes over.
pub(crate) fn imported_message(message: &[u8]) -> Result<Vec<u8>> {
    let mut copy = Vec::new();
    copy.try_reserve_exact(message.len())
        .map_err(|_| Error::limit("bgp_mrt_imported_occurrences"))?;
    copy.extend_from_slice(message);
    Ok(copy)
}

pub(crate) fn imported_attribute_inventory(
    ranges: &[AttributeRange],
    message: &[u8],
    message_range: &SourceRange,
    route_count: usize,
    limits: &Limits,
) -> Result<(Json, std::ops::Range<usize>)> {
    imported_attribute_inventory_with(ranges, message, message_range, route_count, false, limits)
}

pub(crate) fn imported_attribute_inventory_with(
    ranges: &[AttributeRange],
    message: &[u8],
    message_range: &SourceRange,
    route_count: usize,
    shared_output: bool,
    limits: &Limits,
) -> Result<(Json, std::ops::Range<usize>)> {
    let withdrawn_length = message.get(19..21).ok_or_else(|| {
        bad(
            "bgp_mrt_imported_occurrences",
            19,
            "UPDATE withdrawn length absent",
        )
    })?;
    let attribute_length_start = 21usize
        .checked_add(usize::from(u16::from_be_bytes([
            withdrawn_length[0],
            withdrawn_length[1],
        ])))
        .ok_or_else(|| Error::limit("bgp_mrt_imported_occurrences"))?;
    let attribute_length_end = attribute_length_start
        .checked_add(2)
        .ok_or_else(|| Error::limit("bgp_mrt_imported_occurrences"))?;
    let attribute_length = message
        .get(attribute_length_start..attribute_length_end)
        .ok_or_else(|| {
            bad(
                "bgp_mrt_imported_occurrences",
                attribute_length_start,
                "UPDATE attribute length absent",
            )
        })?;
    let attributes_end = attribute_length_end
        .checked_add(usize::from(u16::from_be_bytes([
            attribute_length[0],
            attribute_length[1],
        ])))
        .filter(|end| *end <= message.len())
        .ok_or_else(|| Error::limit("bgp_mrt_imported_occurrences"))?;
    let prefix = &message[..attribute_length_end];
    let suffix = &message[attributes_end..];

    // Admit every raw hex byte, including endpoints and route fanout, before
    // allocating any occurrence or hex String. Endpoint bytes close membership:
    // the consumer can reconstruct all declared TLVs and the full message hash.
    let mut raw_bytes = prefix
        .len()
        .checked_add(suffix.len())
        .ok_or_else(|| Error::limit("bgp_mrt_imported_occurrences"))?;
    for range in ranges {
        let value = message.get(range.value_start..range.end).ok_or_else(|| {
            bad(
                "bgp_mrt_imported_occurrences",
                range.value_start,
                "attribute outside message",
            )
        })?;
        raw_bytes = raw_bytes
            .checked_add(value.len())
            .ok_or_else(|| Error::limit("bgp_mrt_imported_occurrences"))?;
    }
    let fanout = if shared_output { 1 } else { route_count.max(1) };
    let hex_bytes = raw_bytes
        .checked_mul(2)
        .and_then(|size| size.checked_mul(fanout))
        .filter(|size| {
            *size
                <= limits
                    .input_bytes
                    .min(limits.retained_bytes)
                    .min(limits.output_bytes)
        })
        .ok_or_else(|| Error::limit("bgp_mrt_imported_occurrence_hex_fanout"))?;
    if hex_bytes
        .checked_mul(2)
        .filter(|size| *size <= limits.work)
        .is_none()
    {
        return Err(Error::limit("bgp_mrt_imported_occurrence_hex_work"));
    }
    let mut occurrences = Vec::new();
    occurrences
        .try_reserve_exact(ranges.len())
        .map_err(|_| Error::limit("bgp_mrt_imported_occurrences"))?;
    for range in ranges {
        let value = message.get(range.value_start..range.end).ok_or_else(|| {
            bad(
                "bgp_mrt_imported_occurrences",
                range.value_start,
                "attribute outside message",
            )
        })?;
        let value_hex = imported_hex(value)?;
        occurrences.push(if shared_output {
            render::imported_attribute_occurrence_compact(range, value_hex)
        } else {
            render::imported_attribute_occurrence(range, value_hex)
        });
    }
    let message_sha256 = message_range
        .sha256
        .clone()
        .ok_or_else(|| bad("bgp_mrt_imported_occurrences", 0, "message digest absent"))?;
    let prefix_hex = imported_hex(prefix)?;
    let suffix_hex = imported_hex(suffix)?;
    let inventory = render::imported_attribute_occurrences(
        message.len(),
        message_sha256,
        occurrences,
        prefix_hex,
        suffix_hex,
    );
    let length = inventory.encoded_len_bounded(limits.input_bytes)?;
    let check_fanout = if shared_output { 1 } else { route_count };
    if length
        .checked_mul(check_fanout)
        .filter(|size| {
            *size
                <= limits
                    .retained_bytes
                    .min(limits.output_bytes)
                    .min(limits.work)
        })
        .is_none()
    {
        return Err(Error::limit("bgp_mrt_imported_occurrence_fanout"));
    }
    Ok((inventory, attribute_length_end..attributes_end))
}

fn imported_hex(bytes: &[u8]) -> Result<String> {
    let size = bytes
        .len()
        .checked_mul(2)
        .ok_or_else(|| Error::limit("bgp_mrt_imported_occurrences"))?;
    let mut hex = String::new();
    hex.try_reserve_exact(size)
        .map_err(|_| Error::limit("bgp_mrt_imported_occurrences"))?;
    for byte in bytes {
        use std::fmt::Write as _;
        write!(&mut hex, "{byte:02x}").map_err(|_| Error::limit("bgp_mrt_imported_occurrences"))?;
    }
    Ok(hex)
}

fn import_context(
    event: EventContext<'_>,
    message_range: SourceRange,
    limits: &Limits,
) -> Result<ImportContext> {
    let direction = event.direction.ok_or_else(|| {
        bad(
            "bgp_mrt_import_context",
            event.source.record_index,
            "imported BGP4MP message is missing its direction label",
        )
    })?;
    let context = ImportContext {
        source_id: event.source.batch.source.source_id.clone(),
        source_schema: crate::import::mrt::container::SCHEMA.into(),
        source_version: Some("1".into()),
        clock: ObservationClock {
            policy: ClockPolicy::SourceLabel,
            clock_id: Some("mrt-bgp4mp-record-timestamp".into()),
            reported_uncertainty_ns: None,
        },
        batch: SourceBatch {
            batch_id: None,
            sha256: Some(event.source.batch.sha256.clone()),
            byte_length: Some(event.source.batch.byte_length),
        },
        checkpoint_id: event.source.batch.source.checkpoint_id.clone(),
        session: event.key.to_owned(),
        generation: event.generation,
        direction: Some(direction),
        peer: Some(peer_identity(event.source.outer)),
        local: Some(local_identity(event.source.outer)),
        provenance: vec![message_range],
    };
    context.validate(limits)?;
    // A source label may have unknown numeric time. Exact byte provenance and
    // checkpoint/session identity remain available independently of that clock.
    Ok(context)
}

fn source_json(
    batch: &MrtBatch,
    record_index: usize,
    record: &MrtRecord,
    outer: &Bgp4mp,
    key: &str,
    direction: u8,
) -> Json {
    Json::object([
        ("source_kind", "imported".into()),
        ("source_id", batch.source.source_id.clone().into()),
        ("checkpoint_id", batch.source.checkpoint_id.clone().into()),
        (
            "record_id",
            format!("mrt-bgp4mp:{}:{}", record.offset, record_index).into(),
        ),
        ("session", key.into()),
        ("direction", direction.into()),
        ("peer", peer_identity(outer).into()),
        ("local", local_identity(outer).into()),
    ])
}

fn message_evidence(record: &MrtRecord, outer: &Bgp4mp, range: &SourceRange) -> Json {
    claims::object!([
        ("kind", "mrt_bgp4mp_message_range".into()),
        ("record_offset", record.offset.json()),
        ("record_sha256", record.sha256.clone().into()),
        ("record_type", record.record_type.into()),
        ("record_subtype", record.subtype.into()),
        ("asn_width", outer.asn_width.into()),
        ("add_path_layout", outer.add_path.into()),
        ("locally_generated", outer.locally_generated.into()),
        ("source_range", range_json(range)),
        ..claims::MRT_MESSAGE_EVIDENCE,
    ])
}

pub(crate) fn record_source_range(record: &MrtRecord) -> Result<SourceRange> {
    let end = record
        .offset
        .checked_add(12)
        .and_then(|value| value.checked_add(u64::from(record.length)))
        .ok_or_else(|| Error::limit("bgp_mrt_source_range"))?;
    Ok(SourceRange {
        start: record.offset,
        end,
        sha256: Some(record.sha256.clone()),
    })
}

/// One BGP4MP session event: the typed record and its rendered document,
/// built from the same values. Ambiguous and NOTIFICATION events then set
/// their affected scopes and next generation from the values they rendered.
fn event_json(
    context: EventContext<'_>,
    event_kind: Bgp4mpEventKind,
    parse_status: ParseStatus,
    issues: Vec<&'static str>,
    detail: Option<Json>,
    message_range: Option<SourceRange>,
) -> Bgp4mpEvent {
    let rendered = render::session_event(
        &context,
        event_kind,
        parse_status,
        issues,
        detail,
        message_range,
    );
    let EventContext {
        key,
        direction,
        generation,
        ..
    } = context;
    Bgp4mpEvent {
        kind: event_kind,
        status: parse_status,
        session: Some(key.to_owned()),
        generation: Some(generation),
        direction,
        affected_scopes: None,
        next_generation: None,
        rendered,
    }
}

fn rejected_message_event(
    context: EventContext<'_>,
    range: &SourceRange,
    status: ParseStatus,
    issue: &'static str,
    error: &Error,
) -> Bgp4mpEvent {
    rejected_message_event_with(context, range, status, vec![issue], error)
}

fn rejected_message_event_with(
    context: EventContext<'_>,
    range: &SourceRange,
    status: ParseStatus,
    issues: Vec<&'static str>,
    error: &Error,
) -> Bgp4mpEvent {
    event_json(
        context,
        Bgp4mpEventKind::Message,
        status,
        issues,
        Some(Json::object([
            ("code", format!("{:?}", error.code).into()),
            ("offset", error.offset.json()),
            (
                "message_sha256",
                range.sha256.clone().map_or(Json::Null, Json::String),
            ),
        ])),
        Some(range.clone()),
    )
}

/// Opaque route payloads cannot establish continuity of native candidates.
/// A family-header-only MP_UNREACH contains no NLRI, even when the family is
/// unsupported; retain that journal boundary without poisoning native routes.
/// The shared parser emits exactly one multiprotocol opaque item per unresolved
/// attribute, so the range census also distinguishes mixed/partial updates.
pub(crate) fn route_projection_incomplete(parsed: &DecodedUpdate) -> bool {
    if parsed.opaque_nlri.is_empty() {
        return false;
    }
    let only_multiprotocol = parsed
        .opaque_nlri
        .iter()
        .all(|item| item.kind == OpaqueNlriKind::MultiprotocolLayoutUnresolved);
    let only_empty_unreach = parsed
        .attribute_ranges
        .iter()
        .filter(|range| {
            matches!(range.code, 14 | 15)
                && range.interpretation == Interpretation::OpaqueFamilyCapabilityOrAddPathLayout
        })
        .all(|range| range.code == 15 && range.end - range.value_start == 3);
    !(only_multiprotocol && only_empty_unreach)
}

fn update_detail(
    parsed: &DecodedUpdate,
    outer: &Bgp4mp,
    capability_basis: &str,
    message_range: &SourceRange,
    shared_output: bool,
) -> Json {
    let mut fields = if shared_output {
        crate::render::route_evidence_v2::imported_update_fields_v3(
            parsed,
            route_projection_incomplete(parsed),
            capability_basis,
        )
    } else {
        crate::render::route_evidence_v2::imported_update_fields(
            parsed,
            route_projection_incomplete(parsed),
            capability_basis,
        )
    };
    fields.extend([
        (
            "container_layout",
            Json::object([
                ("asn_width", outer.asn_width.into()),
                ("add_path", outer.add_path.into()),
                ("layout_source", "mrt_subtype".into()),
            ]),
        ),
        ("message_range", range_json(message_range)),
        (
            "message_sha256",
            message_range
                .sha256
                .clone()
                .map_or(Json::Null, Json::String),
        ),
    ]);
    Json::Object(fields)
}

#[cfg(test)]
mod imported_occurrence_tests {
    use super::*;

    fn message() -> Vec<u8> {
        let mut bytes = vec![0xff; 16];
        bytes.extend([0, 31, 2, 0, 4, 24, 192, 0, 2, 0, 0, 24, 198, 51, 100]);
        bytes
    }

    #[test]
    fn imported_occurrence_endpoints_cover_withdrawals_lengths_and_announcements() {
        let message = message();
        let range = SourceRange {
            start: 100,
            end: 131,
            sha256: Some(sha256::hex(&sha256::digest(&message))),
        };
        let (inventory, attributes) =
            imported_attribute_inventory(&[], &message, &range, 1, &Limits::default()).unwrap();
        // Withdrawn routes end at 25; an empty attribute section follows its
        // two-byte length.
        assert_eq!(attributes, 27..27);
        let Json::Object(fields) = &inventory else {
            panic!("inventory")
        };
        let get = |name| &fields.iter().find(|(key, _)| *key == name).unwrap().1;
        assert_eq!(
            get("message_prefix_hex"),
            &Json::from(sha256::hex(&message[..27]))
        );
        assert_eq!(
            get("message_suffix_hex"),
            &Json::from(sha256::hex(&message[27..]))
        );
        assert_eq!(fields.len(), 7);
        let exact = inventory.encoded_len_bounded(usize::MAX).unwrap();
        for limit in [exact, exact - 1] {
            let result = imported_attribute_inventory(
                &[],
                &message,
                &range,
                1,
                &Limits {
                    input_bytes: limit,
                    retained_bytes: limit,
                    output_bytes: limit,
                    ..Limits::default()
                },
            );
            assert_eq!(result.is_ok(), limit == exact);
        }
    }

    #[test]
    fn imported_occurrence_endpoint_hex_fanout_is_admitted_before_materialization() {
        let message = message();
        let range = SourceRange {
            start: 100,
            end: 131,
            sha256: Some(sha256::hex(&sha256::digest(&message))),
        };
        let hex = message.len() * 2;
        for limits in [
            Limits {
                input_bytes: hex - 1,
                ..Limits::default()
            },
            Limits {
                retained_bytes: hex * 2 - 1,
                ..Limits::default()
            },
            Limits {
                output_bytes: hex * 2 - 1,
                ..Limits::default()
            },
        ] {
            let routes = if limits.input_bytes == hex - 1 { 1 } else { 2 };
            assert_eq!(
                imported_attribute_inventory(&[], &message, &range, routes, &limits)
                    .unwrap_err()
                    .field,
                "bgp_mrt_imported_occurrence_hex_fanout"
            );
        }
        assert_eq!(
            imported_attribute_inventory(
                &[],
                &message,
                &range,
                2,
                &Limits {
                    work: hex * 4 - 1,
                    ..Limits::default()
                }
            )
            .unwrap_err()
            .field,
            "bgp_mrt_imported_occurrence_hex_work"
        );
    }
}

#[cfg(test)]
mod transition_tests {
    use crate::import::mrt::bgp4mp_replay::valid_fsm_transition;

    #[test]
    fn reported_state_edges_follow_the_base_fsm() {
        for (old, new) in [
            (1, 2),
            (1, 3),
            (2, 1),
            (2, 3),
            (2, 4),
            (2, 5),
            (3, 1),
            (3, 2),
            (3, 4),
            (3, 5),
            (4, 1),
            (4, 3),
            (4, 5),
            (5, 1),
            (5, 6),
            (6, 1),
        ] {
            assert!(valid_fsm_transition(old, new), "{old} -> {new}");
        }
        for (old, new) in [
            (2, 6),
            (3, 6),
            (4, 6),
            (5, 4),
            (6, 5),
            (1, 1),
            (4, 4),
            (6, 6),
        ] {
            assert!(!valid_fsm_transition(old, new), "{old} -> {new}");
        }
    }
}

#[cfg(test)]
mod observation_time_tests {
    use super::*;
    use crate::import::mrt::container::MrtTime;

    #[test]
    fn ordinary_and_extended_raw_time_have_distinct_numeric_admission() {
        let mut record = MrtRecord {
            offset: 0,
            length: 0,
            record_type: 16,
            subtype: 99,
            time: MrtTime {
                seconds: 30,
                microseconds: None,
            },
            sha256: String::new(),
            body: MrtBody::Opaque {
                reason: "test",
                bytes: Vec::new(),
            },
        };
        assert_eq!(observation_time_ns(&record), Some(30_000_000_000));
        record.time.microseconds = Some(999_999);
        assert_eq!(observation_time_ns(&record), Some(30_000_000_000));
        record.record_type = 17;
        for (raw, expected) in [
            (None, None),
            (Some(0), Some(30_000_000_000)),
            (Some(999_999), Some(30_999_999_000)),
            (Some(1_000_000), None),
            (Some(u32::MAX), None),
        ] {
            record.time.microseconds = raw;
            assert_eq!(observation_time_ns(&record), expected);
            assert_eq!(
                record.time.microseconds, raw,
                "classification must preserve raw evidence"
            );
        }
    }
}

#[cfg(test)]
mod continuity_budget_tests {
    use super::*;
    use crate::import::mrt::container::{MrtLimits, MrtSource};

    fn fixture() -> (MrtBatch, ReplayState, Bgp4mpEvent) {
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
        let limits = Limits::default();
        let batch = MrtBatch::parse(
            &raw,
            MrtSource {
                source_id: "budget-source".into(),
                checkpoint_id: "budget-checkpoint".into(),
            },
            &MrtLimits::default(),
        )
        .unwrap();
        let mut state = ReplayState::default();
        let range = batch.bgp4mp_message_source_range(0).unwrap().unwrap();
        let replay =
            replay_message_record(&batch, 0, &batch.records[0], range, &limits, &mut state)
                .unwrap();
        assert_eq!(
            crate::util::text_at(replay.event.json(), "parse_status"),
            Some("rejected")
        );
        assert_eq!(replay.event.status, ParseStatus::Rejected);
        (batch, state, replay.event)
    }

    #[test]
    fn session_indexes_are_charged_once_per_new_session() {
        let (batch, mut state, _) = fixture();
        let id_len = state.sessions[0].id.len();
        let charged = state.index_retained;
        assert!(
            charged
                >= id_len
                    + std::mem::size_of::<(String, usize)>()
                    + std::mem::size_of::<(SessionBucketKey, Vec<usize>)>(),
            "the session key and the new bucket are both charged"
        );
        let without_index = state.retained_bytes(&Limits::default()).unwrap() - charged;
        let limits = Limits {
            retained_bytes: without_index + charged - 1,
            ..Limits::default()
        };
        assert!(state.retained_bytes(&limits).is_err());
        let range = batch.bgp4mp_message_source_range(0).unwrap().unwrap();
        replay_message_record(
            &batch,
            0,
            &batch.records[0],
            range,
            &Limits::default(),
            &mut state,
        )
        .unwrap();
        assert_eq!(state.sessions.len(), 1);
        assert_eq!(
            state.index_retained, charged,
            "a known session adds nothing"
        );
        let slots: usize = state.session_buckets.values().map(Vec::capacity).sum();
        let keys: usize = state
            .session_buckets
            .keys()
            .map(|(a, b, _, c, d)| a.len() + b.len() + c.len() + d.len())
            .sum();
        assert_eq!(
            charged,
            id_len
                + std::mem::size_of::<(String, usize)>()
                + keys
                + std::mem::size_of::<(SessionBucketKey, Vec<usize>)>()
                + slots * std::mem::size_of::<usize>(),
            "every allocated bucket slot is charged"
        );
    }

    fn continuity_state(state: &ReplayState) -> String {
        format!(
            "{} {} {:?} {:?} {:?}",
            state.continuity_context_count,
            state.continuity_retained,
            state.continuity_contexts,
            state
                .pending_cuts
                .iter()
                .map(|(key, cut)| (key.clone(), cut.generation, cut.record_id.clone()))
                .collect::<Vec<_>>(),
            state
                .sessions
                .iter()
                .map(|session| session.continuity_generation)
                .collect::<Vec<_>>()
        )
    }

    #[test]
    fn a_refused_continuity_update_leaves_the_state_unchanged() {
        let run = |state: &mut ReplayState, batch: &MrtBatch, event: &Bgp4mpEvent, limits| {
            state
                .continuity_cuts(batch, 0, &batch.records[0], event, None, &limits)
                .map(|(cuts, work)| (cuts.len(), work))
        };
        let (batch, mut state, event) = fixture();
        let before = continuity_state(&state);
        let retained = state.retained_bytes(&Limits::default()).unwrap();
        let (cuts, work) = run(&mut state, &batch, &event, Limits::default()).unwrap();
        let after = continuity_state(&state);
        let peak = state.retained_bytes(&Limits::default()).unwrap();
        assert_ne!(before, after, "the call discovers a context");
        let refusals = (0..work)
            .map(|cap| Limits {
                work: cap,
                ..Limits::default()
            })
            .chain((retained..peak).map(|cap| Limits {
                retained_bytes: cap,
                ..Limits::default()
            }));
        let mut refused = 0;
        for limits in refusals {
            let (batch, mut state, event) = fixture();
            if run(&mut state, &batch, &event, limits).is_ok() {
                continue;
            }
            refused += 1;
            assert_eq!(continuity_state(&state), before);
            assert_eq!(
                run(&mut state, &batch, &event, Limits::default()).unwrap(),
                (cuts, work)
            );
            assert_eq!(continuity_state(&state), after);
        }
        assert!(refused > 0);
    }

    #[test]
    fn a_replaced_context_stays_charged_until_the_call_ends() {
        fn cuts(
            state: &mut ReplayState,
            batch: &MrtBatch,
            event: &Bgp4mpEvent,
            limits: &Limits,
        ) -> Result<(Vec<ImportContinuityCut>, usize)> {
            state.continuity_cuts(batch, 0, &batch.records[0], event, None, limits)
        }
        let (batch, mut state, event) = fixture();
        let (first, _) = cuts(&mut state, &batch, &event, &Limits::default()).unwrap();
        let settled = state.retained_bytes(&Limits::default()).unwrap();
        let context = state
            .continuity_contexts
            .values()
            .next()
            .unwrap()
            .values()
            .next()
            .unwrap()
            .1;
        let cut = context + first[0].record_id.len() + first[0].reason.len();
        // The same record again replaces its context with an equal one: both
        // are alive while the call runs.
        let peak = settled + context + cut;
        for cap in [peak - 1, peak] {
            let mut state = {
                let (batch, mut state, event) = fixture();
                cuts(&mut state, &batch, &event, &Limits::default()).unwrap();
                state
            };
            let before = continuity_state(&state);
            let result = cuts(
                &mut state,
                &batch,
                &event,
                &Limits {
                    retained_bytes: cap,
                    ..Limits::default()
                },
            );
            assert_eq!(result.is_ok(), cap == peak, "cap={cap} peak={peak}");
            assert_eq!(continuity_state(&state), before);
            assert_eq!(state.retained_bytes(&Limits::default()).unwrap(), settled);
        }
    }

    #[test]
    fn exact_continuity_inventory_peak_and_work_reject_one_below() {
        let (batch, mut state, event) = fixture();
        let (cuts, work) = state
            .continuity_cuts(
                &batch,
                0,
                &batch.records[0],
                &event,
                None,
                &Limits::default(),
            )
            .unwrap();
        assert_eq!(cuts.len(), 1);
        let cut_bytes = state
            .continuity_contexts
            .values()
            .next()
            .unwrap()
            .values()
            .next()
            .unwrap()
            .1
            + cuts[0].record_id.len()
            + cuts[0].reason.len();
        let peak = state.retained_bytes(&Limits::default()).unwrap() + cut_bytes;
        for cap in [peak, peak - 1] {
            let (batch, mut state, event) = fixture();
            let result = state.continuity_cuts(
                &batch,
                0,
                &batch.records[0],
                &event,
                None,
                &Limits {
                    retained_bytes: cap,
                    ..Limits::default()
                },
            );
            assert_eq!(result.is_ok(), cap == peak, "cap={cap} peak={peak}");
            if let Err(error) = result {
                assert_eq!(error.field, "bgp_mrt_continuity_retained");
                assert!(
                    state.pending_cuts.is_empty(),
                    "pending negative preflight precedes insertion"
                );
                assert!(state.retained_bytes(&Limits::default()).unwrap() <= cap);
            }
        }
        for cap in [work, work - 1] {
            let (batch, mut state, event) = fixture();
            let result = state.continuity_cuts(
                &batch,
                0,
                &batch.records[0],
                &event,
                None,
                &Limits {
                    work: cap,
                    ..Limits::default()
                },
            );
            assert_eq!(result.is_ok(), cap == work, "cap={cap} work={work}");
            if let Err(error) = result {
                assert_eq!(error.field, "bgp_mrt_gap_work");
            }
        }
    }
}

#[cfg(test)]
mod typed_event_tests {
    use super::*;
    use crate::import::mrt::container::{MrtLimits, MrtSource};
    use crate::util::{number_at, text_at, value_at, wide_at};
    use std::collections::BTreeSet;

    /// One BGP4MP record of `subtype` for peer/local 198.51.100.1/.2.
    fn record(subtype: u16, peer_asn: u32, tail: &[u8]) -> Vec<u8> {
        let mut body = peer_asn.to_be_bytes().to_vec();
        body.extend(65000u32.to_be_bytes());
        body.extend([0, 0, 0, 1, 198, 51, 100, 1, 198, 51, 100, 2]);
        body.extend(tail);
        let mut raw = 1u32.to_be_bytes().to_vec();
        raw.extend(16u16.to_be_bytes());
        raw.extend(subtype.to_be_bytes());
        raw.extend(u32::try_from(body.len()).unwrap().to_be_bytes());
        raw.extend(body);
        raw
    }
    fn state(peer_asn: u32, old: u16, new: u16) -> Vec<u8> {
        record(
            5,
            peer_asn,
            &[old.to_be_bytes(), new.to_be_bytes()].concat(),
        )
    }
    fn frame(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut b = vec![0xff; 16];
        b.extend(u16::try_from(19 + body.len()).unwrap().to_be_bytes());
        b.push(kind);
        b.extend(body);
        b
    }
    fn open(asn: u32) -> Vec<u8> {
        let mut body = vec![4];
        body.extend(u16::try_from(asn).unwrap().to_be_bytes());
        body.extend([0, 90, 192, 0, 2, 9, 8, 2, 6, 65, 4]);
        body.extend(asn.to_be_bytes());
        frame(1, &body)
    }

    /// Replay `records` and check that every event's typed fields are the
    /// values its rendered document carries (the values the replay read back
    /// from the document before they were typed). Returns the statuses seen.
    fn replay_and_compare(records: &[u8]) -> BTreeSet<&'static str> {
        let batch = MrtBatch::parse(
            records,
            MrtSource {
                source_id: "typed-source".into(),
                checkpoint_id: "typed-checkpoint".into(),
            },
            &MrtLimits::default(),
        )
        .unwrap();
        let limits = Limits::default();
        let mut state = ReplayState::default();
        let mut statuses = BTreeSet::new();
        for (index, record) in batch.records.iter().enumerate() {
            let event = match &record.body {
                MrtBody::Bgp4mp(outer) => match outer.payload {
                    Bgp4mpPayload::State { .. } => {
                        replay_state_record(&batch, index, record, &limits, &mut state).unwrap()
                    }
                    Bgp4mpPayload::Message(_) => {
                        let range = batch.bgp4mp_message_source_range(index).unwrap().unwrap();
                        replay_message_record(&batch, index, record, range, &limits, &mut state)
                            .unwrap()
                            .event
                    }
                },
                _ => replay_malformed_record(&batch, index, record, &limits, &mut state).unwrap(),
            };
            let json = event.json();
            assert_eq!(text_at(json, "event_kind"), Some(event.kind.as_str()));
            assert_eq!(text_at(json, "parse_status"), Some(event.status.as_str()));
            assert_eq!(text_at(json, "session"), event.session.as_deref());
            assert_eq!(wide_at(json, "generation"), event.generation);
            assert_eq!(
                number_at(json, "direction").map(|d| u8::try_from(d).unwrap()),
                event.direction
            );
            let detail = value_at(json, "detail");
            assert_eq!(
                detail.and_then(|detail| value_at(detail, "affected_scopes")),
                event
                    .affected_scopes
                    .as_deref()
                    .map(affected_scopes_json)
                    .as_ref(),
            );
            assert_eq!(
                event.affected_scopes.is_some(),
                event.status.names_affected_scopes()
            );
            assert_eq!(
                detail.and_then(|detail| wide_at(detail, "next_generation")),
                event.next_generation
            );
            statuses.insert(event.status.as_str());
        }
        statuses
    }

    #[test]
    fn typed_event_fields_match_the_rendered_event() {
        const A: u32 = 65001;
        let update = frame(
            2,
            &[
                &[0, 0, 0, 20][..],
                &[0x40, 1, 1, 0],
                &[0x40, 2, 6, 2, 1, 0, 0, 0xfd, 0xe9],
                &[0x40, 3, 4, 192, 0, 2, 1],
                &[24, 203, 0, 113],
            ]
            .concat(),
        );
        let unrecoverable = {
            let mut raw = 1u32.to_be_bytes().to_vec();
            raw.extend(16u16.to_be_bytes());
            raw.extend(4u16.to_be_bytes());
            raw.extend(3u32.to_be_bytes());
            raw.extend([0, 0, 1]);
            raw
        };
        let statuses = replay_and_compare(
            &[
                state(A, 1, 2),
                state(A, 2, 4),
                record(4, A, &open(A)),
                record(7, A, &open(65000)),
                state(A, 4, 5),
                state(A, 5, 6),
                record(4, A, &update),
                record(4, A, &frame(4, &[])),
                record(4, A, &frame(5, &[0, 1, 0, 1])),
                record(4, A, &frame(5, &[0, 1, 1, 1])),
                record(4, A, &frame(9, &[])),
                record(4, A, &frame(3, &[6, 2])),
                state(A, 6, 3),
                state(A, 9, 1),
                state(65002, 1, 2),
                state(0, 1, 2),
                record(4, 0, &frame(4, &[])),
                record(5, A, &[0, 1]),
                unrecoverable,
            ]
            .concat(),
        );
        for status in [
            "reported_transition",
            "decoded_open",
            "decoded_update_candidate",
            "decoded_keepalive",
            "decoded_route_refresh",
            "quarantined_route_refresh_capability_context",
            "decoded_notification_reset",
            "quarantined",
            "rejected",
            "quarantined_ambiguous_session",
            "quarantined_coverage_unknown",
        ] {
            assert!(
                statuses.contains(status),
                "{status} not reached: {statuses:?}"
            );
        }
    }
}
