//! A bounded reduction of normalized observations, NOT a BGP RIB or best path.
//!
//! This opt-in API does not change the existing BGP decoder or event contracts.
//! Apply order is caller order. Provenance is retained and checked structurally,
//! not authenticated or re-derived from packet bytes by this consumer.
use crate::budget::{tree_budget, Meter};
use crate::model::attrs::AttributeRange;
use crate::model::source::{GenerationBoundary, ImportContext, ImportPartition};
use crate::model::status::{AttributeDisposition, Interpretation};
use crate::render::candidate_state_v1 as render;
use crate::render::semantic_identity::capture_semantic_identity_parts;
use crate::session::observer::Family;
use crate::util::canonical_json as canonical;
use crate::util::{array, checked_add as add, member, number};
use crate::wire::{RouteAction, SourceKind};
use pcap_evidence_core::depth::{bad, Limits};
use pcap_evidence_core::provenance::Evidence;
use pcap_evidence_core::{json::Json, sha256, Error, Result};
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub use crate::model::path_id::PathId;
pub use crate::model::prefix::Prefix;
pub use crate::model::status::ApplyStatus;

pub const SCHEMA: &str = "pcap-evidence.bgp.candidate-state.v2";

pub(crate) mod imported;
mod journal;
mod shape;
pub(crate) use imported::{
    ImportedBoundary, ImportedObservation, ImportedRibEntry, ImportedRoute, ImportedUpdate,
};
use journal::{identity_text, optional_member};

/// Imported scope is an explicit caller assertion, never inferred from a peer,
/// timestamp, port, source preference, or the normalizer's placeholder zero.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ImportScope {
    pub generation: u64,
    pub direction: u8,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Source {
    pub kind: SourceKind,
    pub source_id: String,
    pub record_id: String,
    pub session: Option<String>,
    pub generation: Option<u64>,
    pub direction: Option<u8>,
    pub observed_at_ns: Option<i64>,
    pub peer: Option<String>,
    pub local: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObservationKind {
    Routes,
    Open,
    Notification,
    Keepalive,
    RouteRefresh,
    Reset,
}
impl ObservationKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Routes => "routes",
            Self::Open => "open",
            Self::Notification => "notification",
            Self::Keepalive => "keepalive",
            Self::RouteRefresh => "route_refresh",
            Self::Reset => "caller_reset",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteObservation {
    prefix: Prefix<String>,
    path_id: PathId,
    action: RouteAction,
    // Shared with the observation's other routes that carry the same values.
    attributes: std::sync::Arc<Json>,
    attribute_identity: std::sync::Arc<Json>,
    semantic_identity: Json,
    field_start: usize,
    field_end: usize,
    ambiguous_attributes: bool,
}
impl RouteObservation {
    pub fn prefix(&self) -> &Prefix<String> {
        &self.prefix
    }
    pub fn path_id(&self) -> PathId {
        self.path_id
    }
    pub fn action(&self) -> RouteAction {
        self.action
    }
    /// The route's canonical `attributes` object, of its schema's types.
    pub fn attributes(&self) -> &Json {
        &self.attributes
    }
    /// Canonical identity of every path-attribute occurrence after removing
    /// source offsets. This is evidence identity, not policy equivalence.
    pub fn attribute_identity(&self) -> &Json {
        &self.attribute_identity
    }
    /// Versioned source-neutral comparison identity, when supplied by a
    /// producer. It is informational and never merges source partitions.
    pub fn semantic_identity(&self) -> &Json {
        &self.semantic_identity
    }
    pub fn field_range(&self) -> std::ops::Range<usize> {
        self.field_start..self.field_end
    }
    pub fn ambiguous_attributes(&self) -> bool {
        self.ambiguous_attributes
    }
}

/// Immutable, validated observation. Retain the original normalized envelope:
/// route references in state output resolve through this ordered journal.
#[derive(Clone, Debug)]
pub struct Observation {
    source: Source,
    kind: ObservationKind,
    routes: Vec<RouteObservation>,
    normalized: Json,
    encoded: String,
    identity: Identity,
    nodes: usize,
    spans: usize,
    import_context: Option<ImportContext>,
    import_boundary: Option<GenerationBoundary>,
}

/// A validated observation's parts before its canonical encoding.
struct ObservationParts {
    source: Source,
    kind: ObservationKind,
    routes: Vec<RouteObservation>,
    /// The identity locator (see [`Identity`]).
    locator: String,
    /// JSON nodes and boundary-context spans the observation retains.
    nodes: usize,
    spans: usize,
}

// Sources of different kinds are never merged, even if all other labels agree.
type SessionKey = (u8, String, String, Option<ImportPartition>);
// Captured locators distinguish repeated wire messages from replay of one record.
// The locator contains packets/spans, NOT a possibly mislabeled payload digest.
type Identity = (u8, String, Option<String>, String, String);
type RouteKey = (SessionKey, u8, Prefix<String>, PathId);

impl Observation {
    /// The observation of a message decoded in this process, built from the
    /// typed message under the limits it was decoded with.
    ///
    /// It is the observation that [`Observation::from_normalized`] builds from
    /// the message's journalled `route-evidence.v2` projection, with the same
    /// accept/reject decisions and charges:
    ///
    /// - The tree, input and retention charges are defined over the rendered
    ///   projection and run on it here (`tree_budget`, then `encode_bounded`
    ///   at `input_bytes`, and at `retained_bytes` in `finish`). The retained
    ///   `normalized` value and `observation_sha256` are those of the rendered
    ///   projection.
    /// - The journal reader's other limit checks are kept as typed checks in
    ///   the reader's order: evidence length and span count, route count,
    ///   the message and per-route raw extended-community totals, each raw
    ///   value's size, and, for a complete semantic identity, the
    ///   LARGE_COMMUNITY count (the decoder does not cap that list by
    ///   `elements`). Its AS_PATH segment and value counts, COMMUNITIES count
    ///   and identity-payload size checks are implied by the decoder's caps
    ///   under the same limits.
    /// - A captured generation is required, as for a journalled copy.
    /// - The reader's shape, spelling and cross-field checks (identity labels,
    ///   span coverage and witnesses, attribute ranges, raw value bindings,
    ///   the semantic identity's fingerprint and its agreement with the route
    ///   attributes) hold by construction for a decoded message; the
    ///   `typed_observation_matches_its_journalled_projection` test and the
    ///   `bgp_wire` fuzz target check the two constructions agree.
    pub fn from_message(message: &crate::wire::Message) -> Result<Self> {
        let limits = message.limits();
        limits.validate()?;
        let value = message.route_evidence_v2();
        let stats = tree_budget(value, limits)?;
        value.encode_bounded(limits.input_bytes)?;
        let source = message.source();
        let kind = match (source.kind(), message.message_type()) {
            (SourceKind::Captured, 1) => ObservationKind::Open,
            (SourceKind::Captured, 2) => ObservationKind::Routes,
            (SourceKind::Captured, 3) => ObservationKind::Notification,
            (SourceKind::Captured, 4) => ObservationKind::Keepalive,
            (SourceKind::Captured, 5) => ObservationKind::RouteRefresh,
            _ => return Err(bad("bgp_state_message", 0, "source/message type mismatch")),
        };
        let Some(generation) = message.generation() else {
            return Err(bad("bgp_state_scope", 0, "captured generation is required"));
        };
        let (extent, spans, locator) = captured_extent(message.evidence(), limits)?;
        let records = message.routes();
        if records.len() > limits.elements {
            return Err(Error::limit("bgp_state_routes"));
        }
        raw_extended_total(
            records.iter().flat_map(|r| r.attribute_ranges.iter()),
            limits,
        )?;
        let routes = records
            .iter()
            .map(|record| route_from_record(record, extent, limits))
            .collect::<Result<Vec<_>>>()?;
        let parts = ObservationParts {
            source: Source {
                kind: SourceKind::Captured,
                source_id: source.source_id.clone(),
                record_id: source.record_id.clone(),
                session: source.session.clone(),
                generation: Some(generation),
                direction: source.direction,
                observed_at_ns: source.observed_at_ns,
                peer: source.peer.clone(),
                local: source.local.clone(),
            },
            kind,
            routes,
            locator,
            nodes: stats.nodes,
            spans,
        };
        Self::finish(parts, value, limits)
    }

    /// Establish a new caller-assigned generation, with an explicit reason and
    /// source record. This is not a synthetic wire NOTIFICATION. The generation
    /// must advance to affect existing state; counters never wrap or saturate.
    pub fn reset(source: Source, reason: &str, evidence: Json, limits: &Limits) -> Result<Self> {
        limits.validate()?;
        tree_budget(&evidence, limits)?;
        evidence.encode_bounded(limits.input_bytes)?;
        // Optional packet/span lists in caller boundary context consume the same
        // retention budget. Counting them does not certify their provenance.
        let mut context_references = 0;
        if let Json::Object(items) = &evidence {
            for (name, value) in items {
                if matches!(*name, "spans" | "packets") {
                    context_references =
                        add(context_references, array(value)?.len(), "bgp_state_spans")?;
                }
            }
        }
        if context_references > limits.spans {
            return Err(Error::limit("bgp_state_spans"));
        }
        for text in [&source.source_id, &source.record_id]
            .into_iter()
            .chain(source.session.iter())
            .chain(source.peer.iter())
            .chain(source.local.iter())
        {
            if text.len() > limits.input_bytes {
                return Err(Error::limit("bgp_state_input"));
            }
        }
        if reason.len() > limits.input_bytes {
            return Err(Error::limit("bgp_state_input"));
        }
        if source.session.is_none() || source.generation.is_none() || source.direction.is_some() {
            return Err(bad(
                "bgp_state_reset",
                0,
                "reset requires session/generation and no direction",
            ));
        }
        let raw = render::caller_boundary(&source, reason, evidence);
        limits.validate()?;
        let stats = tree_budget(&raw, limits)?;
        raw.encode_bounded(limits.input_bytes)?;
        identity_text(&Json::String(source.source_id.clone()))?;
        identity_text(&Json::String(source.record_id.clone()))?;
        if let Some(s) = &source.session {
            identity_text(&Json::String(s.clone()))?;
        }
        if reason.is_empty() {
            return Err(bad("bgp_state_reset", 0, "reason required"));
        }
        let parts = ObservationParts {
            source,
            kind: ObservationKind::Reset,
            routes: Vec::new(),
            locator: String::new(),
            nodes: stats.nodes,
            spans: context_references,
        };
        Self::finish(parts, &raw, limits)
    }

    fn finish(parts: ObservationParts, value: &Json, limits: &Limits) -> Result<Self> {
        let ObservationParts {
            source,
            kind,
            routes,
            locator,
            nodes,
            spans,
        } = parts;
        let normalized = canonical(value);
        let identity = (
            source_code(source.kind),
            source.source_id.clone(),
            source.session.clone(),
            source.record_id.clone(),
            locator,
        );
        let encoded = render::observation_commitment(&source, kind, &normalized)
            .encode_bounded(limits.retained_bytes)?;
        Ok(Self {
            source,
            kind,
            routes,
            normalized,
            encoded,
            identity,
            nodes,
            spans,
            import_context: None,
            import_boundary: None,
        })
    }
    pub fn import_context(&self) -> Option<&ImportContext> {
        self.import_context.as_ref()
    }
    pub fn import_boundary(&self) -> Option<&GenerationBoundary> {
        self.import_boundary.as_ref()
    }
    pub fn source(&self) -> &Source {
        &self.source
    }
    pub fn kind(&self) -> ObservationKind {
        self.kind
    }
    /// Explicit captured EOR projection, not an inference from empty routes.
    /// `None` means this observation representation has no EOR metadata owner;
    /// `Some([])` is an explicit non-EOR projection. Imported boundaries retain
    /// their source-specific typed event owners instead of borrowing wire claims.
    pub fn end_of_rib_families(&self) -> Result<Option<Vec<Family>>> {
        if self.kind != ObservationKind::Routes {
            return Ok(Some(Vec::new()));
        }
        if self.source.kind != SourceKind::Captured {
            return Ok(None);
        }
        let Some(detail) = optional_member(&self.normalized, "message_detail")? else {
            return Ok(None);
        };
        let Some(families) = optional_member(detail, "end_of_rib")? else {
            return Ok(None);
        };
        let families = array(families)?;
        if families.len() > 1 {
            return Err(bad(
                "bgp_state_eor",
                0,
                "one captured UPDATE cannot establish multiple EOR markers",
            ));
        }
        let families = families
            .iter()
            .map(|family| {
                let afi = u16::try_from(number(member(family, "afi")?)?)
                    .map_err(|_| bad("bgp_state_eor", 0, "AFI out of range"))?;
                let safi = u8::try_from(number(member(family, "safi")?)?)
                    .map_err(|_| bad("bgp_state_eor", 0, "SAFI out of range"))?;
                if afi == 0 || safi == 0 {
                    return Err(bad("bgp_state_eor", 0, "nonzero AFI and SAFI required"));
                }
                Ok(Family { afi, safi })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Some(families))
    }
    pub fn routes(&self) -> &[RouteObservation] {
        &self.routes
    }
    pub fn normalized(&self) -> &Json {
        &self.normalized
    }
    /// Whether the observation is a shared-attribute `route-evidence.v3`
    /// document, which only the stream store's readers take: the
    /// candidate-state and replay-feed documents carry route-evidence.v2.
    pub(crate) fn shared_layout(&self) -> bool {
        crate::util::text_at(&self.normalized, "schema")
            == Some(crate::render::route_evidence_v2::SCHEMA_V3)
    }
    pub fn sha256(&self) -> [u8; 32] {
        sha256::digest(self.encoded.as_bytes())
    }
    pub(crate) fn batch_work(&self) -> Result<usize> {
        observation_work(self, self.nodes)
    }
    fn session_key(&self) -> Option<SessionKey> {
        self.source.session.as_ref().map(|s| {
            (
                source_code(self.source.kind),
                self.source.source_id.clone(),
                s.clone(),
                self.import_context.as_ref().map(ImportContext::partition),
            )
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EffectKind {
    Announced,
    RepeatedAnnouncement,
    ConflictingAnnouncement,
    Withdrawn,
    AbsentWithdrawal,
    MixedActions,
    UnsupportedPrefix,
}
impl EffectKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Announced => "announced_candidate",
            Self::RepeatedAnnouncement => "repeated_announcement",
            Self::ConflictingAnnouncement => "conflicting_attributes",
            Self::Withdrawn => "withdrawn_candidate",
            Self::AbsentWithdrawal => "withdrawal_of_absent_candidate",
            Self::MixedActions => "ambiguous_actions_in_record",
            Self::UnsupportedPrefix => "unsupported_prefix_semantics",
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteEffect {
    pub prefix: Prefix<String>,
    pub path_id: PathId,
    pub kind: EffectKind,
    /// Indices into this observation, including duplicate routes in one record.
    pub routes: Vec<usize>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApplyOutcome {
    pub observation: usize,
    pub status: ApplyStatus,
    pub effects: Vec<RouteEffect>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RouteRef {
    pub observation: usize,
    pub route: usize,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Alternative {
    pub action: RouteAction,
    pub attributes: Json,
    /// Ordered type/flags/opaque tokens; byte offsets are NOT path identity.
    pub attribute_identity: Json,
    pub ambiguous_attributes: bool,
    pub witnesses: Vec<RouteRef>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CandidateRoute {
    pub source_kind: SourceKind,
    pub source_id: String,
    pub session: String,
    pub generation: u64,
    pub direction: u8,
    pub prefix: Prefix<String>,
    pub path_id: PathId,
    pub alternatives: Vec<Alternative>,
    pub import_partition: Option<ImportPartition>,
}
impl CandidateRoute {
    pub fn conflicting(&self) -> bool {
        self.alternatives.len() != 1
            || self
                .alternatives
                .iter()
                .any(|a| a.ambiguous_attributes || a.action == RouteAction::Withdraw)
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionView {
    pub source_kind: SourceKind,
    pub source_id: String,
    pub session: String,
    pub generation: u64,
    pub closed: bool,
    pub identity_conflict: bool,
    /// Journal entry that established the currently displayed generation.
    pub generation_witness: usize,
    pub import_partition: Option<ImportPartition>,
}

/// Bounded journal and derived view. All successful observations remain in the
/// journal, even after withdrawals/resets. Exhaustion returns Err without mutation:
/// callers must stop/cut explicitly, never silently evict history and continue.
/// Rebuilding derived views is transactional and simplifies fail-closed
/// reclassification of earlier rows after a record-identity conflict. Bulk
/// callers should use `apply_batch` so a source snapshot is reduced only once.
#[derive(Clone)]
pub struct CandidateState {
    limits: Limits,
    observations: Vec<Observation>,
    routes: Vec<CandidateRoute>,
    sessions: Vec<SessionView>,
    outcomes: Vec<ApplyOutcome>,
    encoded: String,
    retained: usize,
    last_work: usize,
}
impl CandidateState {
    pub fn new(limits: Limits) -> Result<Self> {
        limits.validate()?;
        let encoded = render::snapshot(&[], &[], &[], &[]).encode_bounded(limits.output_bytes)?;
        if encoded.len() > limits.retained_bytes {
            return Err(Error::limit("bgp_state_retained_bytes"));
        }
        let retained = encoded.len();
        Ok(Self {
            limits,
            observations: Vec::new(),
            routes: Vec::new(),
            sessions: Vec::new(),
            outcomes: Vec::new(),
            encoded,
            retained,
            last_work: 0,
        })
    }
    pub fn observations(&self) -> &[Observation] {
        &self.observations
    }
    pub fn routes(&self) -> &[CandidateRoute] {
        &self.routes
    }
    pub fn sessions(&self) -> &[SessionView] {
        &self.sessions
    }
    pub fn outcomes(&self) -> &[ApplyOutcome] {
        &self.outcomes
    }
    /// This already-bounded serialized snapshot has no fallible deferred work.
    pub fn encode(&self) -> &str {
        &self.encoded
    }
    /// Rebuild the already-validated snapshot as a structured value for a
    /// bounded parent output. This is the same representation as `encode`;
    /// callers must still apply their own enclosing output budget.
    pub fn json(&self) -> Json {
        render::snapshot(
            &self.observations,
            &self.routes,
            &self.sessions,
            &self.outcomes,
        )
    }
    /// Logical accounting, not process RSS or allocator overhead.
    pub fn retained_bytes(&self) -> usize {
        self.retained
    }
    /// Logical budget units consumed by the most recent successful application
    /// call. This is deterministic accounting, not CPU time or process memory.
    pub fn last_work(&self) -> usize {
        self.last_work
    }

    /// Apply several observations as one atomic journal update. The ordinary
    /// context-free and contextual paths validate and reduce the complete batch
    /// once, avoiding repeated full-history rebuilds for large imported snapshots.
    /// Contextual generations and explicit boundaries are checked in caller order;
    /// mixed legacy/context batches use the sequential validator on a staged copy.
    /// Accepted receipts use the final batch classification so an identity
    /// conflict can reclassify earlier observations in the same batch.
    pub fn apply_batch<I>(&mut self, observations: I) -> Result<Vec<ApplyOutcome>>
    where
        I: IntoIterator<Item = Observation>,
    {
        let mut batch = Vec::new();
        let mut staged_work = 0usize;
        for observation in observations {
            if batch.len() >= self.limits.elements {
                return Err(Error::limit("bgp_state_batch"));
            }
            if observation.shared_layout() {
                return Err(bad(
                    "bgp_state_route_evidence",
                    batch.len(),
                    "candidate state takes route-evidence.v2 observations",
                ));
            }
            staged_work = add(staged_work, observation.batch_work()?, "bgp_state_work")?;
            if staged_work > self.limits.work {
                return Err(Error::limit("bgp_state_work"));
            }
            batch
                .try_reserve(1)
                .map_err(|_| Error::limit("bgp_state_batch"))?;
            batch.push(observation);
        }
        if batch.is_empty() {
            self.last_work = 0;
            return Ok(Vec::new());
        }
        let context_free = batch.iter().all(|observation| {
            observation.import_context.is_none() && observation.import_boundary.is_none()
        });
        let contextual = batch
            .iter()
            .all(|observation| observation.import_context.is_some());
        if !context_free && !contextual {
            let mut staged = self.clone();
            let mut outcomes = Vec::new();
            outcomes
                .try_reserve(batch.len())
                .map_err(|_| Error::limit("bgp_state_batch"))?;
            let mut total_work = 0usize;
            for observation in batch {
                outcomes.push(staged.apply_one(observation)?);
                total_work = add(total_work, staged.last_work, "bgp_state_work")?;
                if total_work > staged.limits.work {
                    return Err(Error::limit("bgp_state_work"));
                }
            }
            // Match the indexed path: accepted receipts describe the FINAL
            // committed classification, including conflicts introduced later
            // in this mixed batch. Identical replay stays a replay receipt.
            for outcome in &mut outcomes {
                if outcome.status != ApplyStatus::IdenticalReplay {
                    *outcome = staged
                        .outcomes
                        .get(outcome.observation)
                        .cloned()
                        .ok_or_else(|| bad("bgp_state", 0, "missing final batch receipt"))?;
                }
            }
            staged.last_work = total_work;
            *self = staged;
            return Ok(outcomes);
        }
        self.apply_indexed_batch(batch, contextual)
    }

    pub fn apply(&mut self, observation: Observation) -> Result<ApplyOutcome> {
        self.apply_batch(std::iter::once(observation))?
            .into_iter()
            .next()
            .ok_or_else(|| bad("bgp_state", 0, "missing application receipt"))
    }

    fn apply_indexed_batch(
        &mut self,
        batch: Vec<Observation>,
        contextual: bool,
    ) -> Result<Vec<ApplyOutcome>> {
        let limits = self.limits.clone();
        let l = &limits;
        let existing_len = self.observations.len();
        let input_len = batch.len();
        let mut work = Meter::new(l.work, "bgp_state_work");
        let mut storage = 0usize;
        let mut route_count = 0usize;
        let mut spans = 0usize;
        let mut seen: HashMap<&Identity, HashMap<&str, usize>> = HashMap::new();
        let mut generations: BTreeMap<SessionKey, (u64, bool)> = BTreeMap::new();

        for (index, observation) in self.observations.iter().enumerate() {
            storage = add(
                storage,
                observation.encoded.len(),
                "bgp_state_retained_bytes",
            )?;
            route_count = add(route_count, observation.routes.len(), "bgp_state_routes")?;
            spans = add(spans, observation.spans, "bgp_state_spans")?;
            work.charge(observation_work(observation, observation.nodes)?)?;
            seen.try_reserve(1)
                .map_err(|_| Error::limit("bgp_state_identity_index"))?;
            let encoded = seen.entry(&observation.identity).or_default();
            encoded
                .try_reserve(1)
                .map_err(|_| Error::limit("bgp_state_identity_index"))?;
            encoded.entry(observation.encoded.as_str()).or_insert(index);
        }
        if contextual {
            for session in &self.sessions {
                generations.insert(
                    (
                        source_code(session.source_kind),
                        session.source_id.clone(),
                        session.session.clone(),
                        session.import_partition.clone(),
                    ),
                    (session.generation, session.identity_conflict),
                );
            }
        }

        let mut input_outcomes = Vec::new();
        input_outcomes
            .try_reserve(input_len)
            .map_err(|_| Error::limit("bgp_state_batch"))?;
        input_outcomes.resize_with(input_len, || None);
        let mut accepted_slots = Vec::new();
        accepted_slots
            .try_reserve(input_len)
            .map_err(|_| Error::limit("bgp_state_batch"))?;

        for (input_index, observation) in batch.iter().enumerate() {
            let stats = tree_budget(&observation.normalized, l)?;
            observation.normalized.encode_bounded(l.input_bytes)?;
            if observation.routes.len() > l.elements || observation.spans > l.spans {
                return Err(Error::limit("bgp_state_observation"));
            }
            if contextual {
                observation
                    .import_context
                    .as_ref()
                    .ok_or_else(|| bad("bgp_import_context", 0, "context is missing"))?
                    .validate(l)?;
            }
            work.charge(observation_work(observation, stats.nodes)?)?;

            if let Some(index) = seen
                .get(&observation.identity)
                .and_then(|encoded| encoded.get(observation.encoded.as_str()))
                .copied()
            {
                input_outcomes[input_index] = Some(ApplyOutcome {
                    observation: index,
                    status: ApplyStatus::IdenticalReplay,
                    effects: Vec::new(),
                });
                continue;
            }

            let mut contextual_key = None;
            if contextual {
                let context = observation
                    .import_context
                    .as_ref()
                    .ok_or_else(|| bad("bgp_import_context", 0, "context is missing"))?;
                let key = observation
                    .session_key()
                    .ok_or_else(|| bad("bgp_import_context", 0, "session is missing"))?;
                if let Some(boundary) = &observation.import_boundary {
                    match generations.get(&key) {
                        Some((previous, false)) if *previous == boundary.previous_generation => {
                            generations.insert(key.clone(), (context.generation, false));
                        }
                        _ => {
                            return Err(bad(
                                "bgp_import_transition",
                                0,
                                "boundary predecessor does not match the current unambiguous partition",
                            ));
                        }
                    }
                } else {
                    match generations.get(&key) {
                        Some((previous, _)) if *previous != context.generation => {
                            return Err(bad(
                                "bgp_import_transition",
                                0,
                                "generation change requires an explicit successor boundary",
                            ));
                        }
                        Some(_) => {}
                        None => {
                            generations.insert(key.clone(), (context.generation, false));
                        }
                    }
                }
                contextual_key = Some(key);
            }

            let identity_conflict = seen
                .get(&observation.identity)
                .is_some_and(|encodings| !encodings.is_empty());

            let index = existing_len
                .checked_add(accepted_slots.len())
                .ok_or_else(|| Error::limit("bgp_state_observations"))?;
            if index >= l.elements {
                return Err(Error::limit("bgp_state_observations"));
            }
            storage = add(
                storage,
                observation.encoded.len(),
                "bgp_state_retained_bytes",
            )?;
            route_count = add(route_count, observation.routes.len(), "bgp_state_routes")?;
            spans = add(spans, observation.spans, "bgp_state_spans")?;
            if storage > l.retained_bytes || route_count > l.elements || spans > l.spans {
                return Err(Error::limit("bgp_state_retention"));
            }
            seen.try_reserve(1)
                .map_err(|_| Error::limit("bgp_state_identity_index"))?;
            let encoded = seen.entry(&observation.identity).or_default();
            encoded
                .try_reserve(1)
                .map_err(|_| Error::limit("bgp_state_identity_index"))?;
            encoded.insert(observation.encoded.as_str(), index);
            if identity_conflict {
                if let Some(key) = contextual_key {
                    let Some((_, conflict)) = generations.get_mut(&key) else {
                        return Err(bad(
                            "bgp_import_context",
                            0,
                            "context session was not staged",
                        ));
                    };
                    *conflict = true;
                }
            }
            accepted_slots.push(input_index);
        }
        drop(seen);

        if accepted_slots.is_empty() {
            self.last_work = work.used();
            return input_outcomes
                .into_iter()
                .map(|outcome| outcome.ok_or_else(|| bad("bgp_state", 0, "missing replay receipt")))
                .collect();
        }
        if storage > l.retained_bytes || route_count > l.elements || spans > l.spans {
            return Err(Error::limit("bgp_state_retention"));
        }

        let next_len = existing_len
            .checked_add(accepted_slots.len())
            .ok_or_else(|| Error::limit("bgp_state_observations"))?;
        let mut next = Vec::new();
        next.try_reserve_exact(next_len)
            .map_err(|_| Error::limit("bgp_state_observations"))?;
        next.extend(self.observations.iter().cloned());
        let mut accepted_cursor = 0usize;
        for (input_index, observation) in batch.into_iter().enumerate() {
            if accepted_slots.get(accepted_cursor) == Some(&input_index) {
                next.push(observation);
                accepted_cursor += 1;
            }
        }

        let (routes, sessions, reduced_outcomes) = reduce(&next, l, &mut work)?;
        // Bound the transient tree before its construction as well as the exact
        // serialized output. All witness references are bounded by route_count.
        work.charge(
            storage
                .saturating_mul(3)
                .saturating_add(route_count.saturating_mul(32)),
        )?;
        let json = render::snapshot(&next, &routes, &sessions, &reduced_outcomes);
        let encoded =
            json.encode_bounded(l.output_bytes.min(l.retained_bytes.saturating_sub(storage)))?;
        let retained = add(storage, encoded.len(), "bgp_state_retained_bytes")?;
        for (offset, input_index) in accepted_slots.iter().copied().enumerate() {
            let state_index = existing_len
                .checked_add(offset)
                .ok_or_else(|| Error::limit("bgp_state_observations"))?;
            input_outcomes[input_index] = Some(
                reduced_outcomes
                    .get(state_index)
                    .cloned()
                    .ok_or_else(|| bad("bgp_state", state_index, "missing application receipt"))?,
            );
        }
        let input_outcomes = input_outcomes
            .into_iter()
            .map(|outcome| outcome.ok_or_else(|| bad("bgp_state", 0, "missing batch receipt")))
            .collect::<Result<Vec<_>>>()?;

        self.observations = next;
        self.routes = routes;
        self.sessions = sessions;
        self.outcomes = reduced_outcomes;
        self.encoded = encoded;
        self.retained = retained;
        self.last_work = work.used();
        Ok(input_outcomes)
    }

    fn apply_one(&mut self, observation: Observation) -> Result<ApplyOutcome> {
        let l = &self.limits;
        // Recheck limits: the observation may have been constructed with larger ones.
        tree_budget(&observation.normalized, l)?;
        observation.normalized.encode_bounded(l.input_bytes)?;
        if observation.routes.len() > l.elements || observation.spans > l.spans {
            return Err(Error::limit("bgp_state_observation"));
        }
        if let Some(context) = &observation.import_context {
            context.validate(l)?;
        }
        let mut work = Meter::new(l.work, "bgp_state_work");
        work.charge(observation.encoded.len())?;
        for (index, old) in self.observations.iter().enumerate() {
            work.charge(
                old.encoded
                    .len()
                    .saturating_add(observation.identity.4.len()),
            )?;
            if old.identity == observation.identity && old.encoded == observation.encoded {
                // Receipt only; no journal, derived-state, or serialized mutation,
                // even after a reset. The separate work diagnostic is refreshed.
                self.last_work = work.used();
                return Ok(ApplyOutcome {
                    observation: index,
                    status: ApplyStatus::IdenticalReplay,
                    effects: Vec::new(),
                });
            }
        }
        // Replays were handled above: replaying an old accepted record does not
        // replay its effects. New contextual records may not guess a generation.
        if let Some(context) = &observation.import_context {
            let partition = context.partition();
            let previous = self.sessions.iter().find(|s| {
                s.source_kind == observation.source.kind
                    && s.source_id == observation.source.source_id
                    && s.session == context.session
                    && s.import_partition.as_ref() == Some(&partition)
            });
            if let Some(boundary) = &observation.import_boundary {
                if previous.is_none_or(|s| {
                    s.identity_conflict || s.generation != boundary.previous_generation
                }) {
                    return Err(bad(
                        "bgp_import_transition",
                        0,
                        "boundary predecessor does not match the current unambiguous partition",
                    ));
                }
            } else if previous.is_some_and(|s| s.generation != context.generation) {
                return Err(bad(
                    "bgp_import_transition",
                    0,
                    "generation change requires an explicit successor boundary",
                ));
            }
        }
        if self.observations.len() >= l.elements {
            return Err(Error::limit("bgp_state_observations"));
        }
        let mut storage = 0usize;
        let mut route_count = 0usize;
        let mut spans = 0usize;
        for item in self
            .observations
            .iter()
            .chain(std::iter::once(&observation))
        {
            storage = add(storage, item.encoded.len(), "bgp_state_retained_bytes")?;
            route_count = add(route_count, item.routes.len(), "bgp_state_routes")?;
            spans = add(spans, item.spans, "bgp_state_spans")?;
            // Charge before cloning/rebuilding; covers input trees and lookup keys.
            work.charge(
                item.encoded
                    .len()
                    .saturating_mul(4)
                    .saturating_add(item.nodes),
            )?;
        }
        if storage > l.retained_bytes || route_count > l.elements || spans > l.spans {
            return Err(Error::limit("bgp_state_retention"));
        }
        let mut next = self.observations.clone();
        next.push(observation);
        let (routes, sessions, outcomes) = reduce(&next, l, &mut work)?;
        // Bound the transient tree before its construction as well as the exact
        // serialized output. All witness references are bounded by route_count.
        work.charge(
            storage
                .saturating_mul(3)
                .saturating_add(route_count.saturating_mul(32)),
        )?;
        let json = render::snapshot(&next, &routes, &sessions, &outcomes);
        let encoded =
            json.encode_bounded(l.output_bytes.min(l.retained_bytes.saturating_sub(storage)))?;
        let retained = add(storage, encoded.len(), "bgp_state_retained_bytes")?;
        let result = outcomes
            .last()
            .cloned()
            .ok_or_else(|| bad("bgp_state", 0, "missing application receipt"))?;
        self.observations = next;
        self.routes = routes;
        self.sessions = sessions;
        self.outcomes = outcomes;
        self.encoded = encoded;
        self.retained = retained;
        self.last_work = work.used();
        Ok(result)
    }
}

type Reduced = (Vec<CandidateRoute>, Vec<SessionView>, Vec<ApplyOutcome>);
fn reduce(observations: &[Observation], limits: &Limits, work: &mut Meter) -> Result<Reduced> {
    let mut identities: BTreeMap<&Identity, usize> = BTreeMap::new();
    let mut tainted = BTreeSet::new();
    let mut conflicting_rows = BTreeSet::new();
    for (index, o) in observations.iter().enumerate() {
        work.charge(o.encoded.len())?;
        if let Some(previous) = identities.insert(&o.identity, index) {
            conflicting_rows.insert(previous);
            conflicting_rows.insert(index);
            if let Some(key) = o.session_key() {
                tainted.insert(key);
            }
        }
    }
    let mut sessions: BTreeMap<SessionKey, SessionView> = BTreeMap::new();
    let mut routes: BTreeMap<RouteKey, CandidateRoute> = BTreeMap::new();
    let mut outcomes = Vec::new();
    for (index, o) in observations.iter().enumerate() {
        work.charge(1)?;
        let mut outcome = ApplyOutcome {
            observation: index,
            status: ApplyStatus::MissingScope,
            effects: Vec::new(),
        };
        let Some(key) = o.session_key() else {
            if conflicting_rows.contains(&index) {
                outcome.status = ApplyStatus::RecordIdentityConflict;
            }
            outcomes.push(outcome);
            continue;
        };
        let Some(generation) = o.source.generation else {
            if conflicting_rows.contains(&index) {
                outcome.status = ApplyStatus::RecordIdentityConflict;
            }
            outcomes.push(outcome);
            continue;
        };
        if !sessions.contains_key(&key) && sessions.len() >= limits.active {
            return Err(Error::limit("bgp_state_sessions"));
        }
        if tainted.contains(&key) {
            // Quarantine ALL generations of the ambiguous source/session. No old
            // winner survives and no suspect withdrawal/reset becomes authority.
            let session = sessions
                .entry(key.clone())
                .or_insert_with(|| session_view(o, generation, index));
            session.identity_conflict = true;
            outcome.status = ApplyStatus::RecordIdentityConflict;
            outcomes.push(outcome);
            continue;
        }
        // Unscoped route observations cannot advance or close an existing scope.
        if o.kind == ObservationKind::Routes && o.source.direction.is_none() {
            outcomes.push(outcome);
            continue;
        }
        let previous = sessions.get(&key).map(|s| (s.generation, s.closed));
        if previous.is_some_and(|(old, _)| generation < old) {
            outcome.status = ApplyStatus::LateGeneration;
            outcomes.push(outcome);
            continue;
        }
        if o.kind == ObservationKind::Reset && previous.is_some_and(|(old, _)| generation <= old) {
            outcome.status = ApplyStatus::NonAdvancingReset;
            outcomes.push(outcome);
            continue;
        }
        if previous.is_none_or(|(old, _)| generation > old) {
            work.charge(routes.len())?;
            routes.retain(|(k, _, _, _), _| k != &key);
            sessions.insert(key.clone(), session_view(o, generation, index));
        }
        let session = sessions
            .get_mut(&key)
            .ok_or_else(|| bad("bgp_state", 0, "missing session"))?;
        if session.closed {
            outcome.status = ApplyStatus::ClosedGeneration;
        } else if o.kind == ObservationKind::Notification {
            session.closed = true;
            work.charge(routes.len())?;
            routes.retain(|(k, _, _, _), _| k != &key);
            outcome.status = ApplyStatus::NotificationClosesGeneration;
        } else if o.kind == ObservationKind::Reset {
            outcome.status = ApplyStatus::CallerGenerationReset;
        } else if o.kind != ObservationKind::Routes {
            outcome.status = ApplyStatus::MetadataOnly;
        } else {
            outcome.status = ApplyStatus::Applied;
            let direction = o
                .source
                .direction
                .ok_or_else(|| bad("bgp_state", 0, "missing direction"))?;
            let mut groups: BTreeMap<(&Prefix<String>, PathId), Vec<usize>> = BTreeMap::new();
            for (i, r) in o.routes.iter().enumerate() {
                groups.entry((&r.prefix, r.path_id)).or_default().push(i);
            }
            for ((prefix, path_id), indices) in groups {
                work.charge(indices.len())?;
                let route_key = (key.clone(), direction, prefix.clone(), path_id);
                let announce = indices
                    .iter()
                    .any(|&i| o.routes[i].action == RouteAction::Announce);
                let withdraw = indices
                    .iter()
                    .any(|&i| o.routes[i].action == RouteAction::Withdraw);
                let effect = if !prefix.supported() {
                    EffectKind::UnsupportedPrefix
                } else if !announce {
                    if routes.remove(&route_key).is_some() {
                        EffectKind::Withdrawn
                    } else {
                        EffectKind::AbsentWithdrawal
                    }
                } else {
                    let entry = routes.entry(route_key).or_insert_with(|| CandidateRoute {
                        source_kind: o.source.kind,
                        source_id: o.source.source_id.clone(),
                        session: key.2.clone(),
                        generation,
                        direction,
                        prefix: prefix.clone(),
                        path_id,
                        alternatives: Vec::new(),
                        import_partition: key.3.clone(),
                    });
                    let existed = !entry.alternatives.is_empty();
                    for &i in &indices {
                        let r = &o.routes[i];
                        let mut found = None;
                        for (ai, a) in entry.alternatives.iter().enumerate() {
                            // Charge comparisons before walking potentially nested attributes.
                            work.charge(o.encoded.len())?;
                            if a.action == r.action
                                && a.attributes == *r.attributes
                                && a.attribute_identity == *r.attribute_identity
                            {
                                found = Some(ai);
                                break;
                            }
                        }
                        let witness = RouteRef {
                            observation: index,
                            route: i,
                        };
                        if let Some(ai) = found {
                            entry.alternatives[ai].witnesses.push(witness);
                        } else {
                            entry.alternatives.push(Alternative {
                                action: r.action,
                                attributes: (*r.attributes).clone(),
                                attribute_identity: (*r.attribute_identity).clone(),
                                ambiguous_attributes: r.ambiguous_attributes,
                                witnesses: vec![witness],
                            });
                        }
                    }
                    if withdraw {
                        EffectKind::MixedActions
                    } else if entry.conflicting() {
                        EffectKind::ConflictingAnnouncement
                    } else if existed || indices.len() > 1 {
                        EffectKind::RepeatedAnnouncement
                    } else {
                        EffectKind::Announced
                    }
                };
                outcome.effects.push(RouteEffect {
                    prefix: prefix.clone(),
                    path_id,
                    kind: effect,
                    routes: indices,
                });
            }
        }
        outcomes.push(outcome);
    }
    Ok((
        routes.into_values().collect(),
        sessions.into_values().collect(),
        outcomes,
    ))
}

fn session_view(o: &Observation, generation: u64, index: usize) -> SessionView {
    SessionView {
        source_kind: o.source.kind,
        source_id: o.source.source_id.clone(),
        session: o.source.session.clone().unwrap_or_default(),
        generation,
        closed: false,
        identity_conflict: false,
        generation_witness: index,
        import_partition: o.import_context.as_ref().map(ImportContext::partition),
    }
}
fn source_code(k: SourceKind) -> u8 {
    match k {
        SourceKind::Captured => 0,
        SourceKind::Imported => 1,
    }
}

/// Typed form of [`captured_evidence`]'s limit checks and locator for the
/// evidence of a decoded message, whose span layout the decoder validated.
fn captured_extent(evidence: &Evidence, l: &Limits) -> Result<(usize, usize, String)> {
    let extent = evidence.byte_length;
    if extent < 19 || extent > l.input_bytes {
        return Err(Error::limit("bgp_state_evidence_bytes"));
    }
    let count = add(
        evidence.spans.len(),
        evidence.packets.len(),
        "bgp_state_spans",
    )?;
    if count > l.spans {
        return Err(Error::limit("bgp_state_spans"));
    }
    let locator = render::captured_locator(evidence, l.input_bytes)?;
    Ok((extent, count, locator))
}

/// The raw extended-community total of [`Observation::from_normalized`] and
/// [`validate_captured_raw_extended_values`] over typed occurrences.
fn raw_extended_total<'a>(
    ranges: impl IntoIterator<Item = &'a AttributeRange>,
    limits: &Limits,
) -> Result<()> {
    let mut bytes = 0usize;
    let mut work = 0usize;
    for hex in ranges.into_iter().filter_map(|r| r.value_hex.as_deref()) {
        bytes = add(bytes, hex.len() / 2, "bgp_state_raw_extended")?;
        work = add(
            work,
            hex.len()
                .checked_mul(6)
                .ok_or_else(|| Error::limit("bgp_state_raw_extended"))?,
            "bgp_state_raw_extended",
        )?;
    }
    if bytes > limits.retained_bytes || work > limits.work {
        return Err(Error::limit("bgp_state_raw_extended"));
    }
    Ok(())
}

/// The prefix key of a decoded route, with [`parse_route`]'s address checks.
fn prefix_identity(prefix: &crate::wire::Prefix) -> Result<Prefix<String>> {
    let address: &[u8] = match (prefix.afi, prefix.address.len()) {
        (1, 4) | (2, 16) => &prefix.address,
        (1, _) => return Err(bad("bgp_state_prefix", 0, "invalid IPv4 address")),
        (2, _) => return Err(bad("bgp_state_prefix", 0, "invalid IPv6 address")),
        _ => &[],
    };
    if !address.is_empty()
        && (usize::from(prefix.length) > address.len() * 8
            || (usize::from(prefix.length)..address.len() * 8)
                .any(|bit| address[bit / 8] & (0x80 >> (bit % 8)) != 0))
    {
        return Err(bad(
            "bgp_state_prefix",
            0,
            "noncanonical prefix or excessive prefix length",
        ));
    }
    Ok(prefix.identity())
}

/// [`parse_route`] for a route decoded in this process: the same limit
/// checks in the same order, and the retained values rendered from the
/// typed record.
fn route_from_record(
    record: &crate::wire::RouteRecord,
    extent: usize,
    limits: &Limits,
) -> Result<RouteObservation> {
    let prefix = prefix_identity(&record.prefix)?;
    if record.start >= record.end || record.end > extent {
        return Err(bad(
            "bgp_state_range",
            record.start,
            "route range outside source evidence",
        ));
    }
    let ranges = record.attribute_ranges.as_ref();
    raw_extended_total(ranges.iter(), limits)?;
    for hex in ranges.iter().filter_map(|r| r.value_hex.as_deref()) {
        if hex.len() / 2 > limits.input_bytes.min(limits.retained_bytes) || hex.len() > limits.work
        {
            return Err(Error::limit("bgp_state_semantic_identity"));
        }
    }
    let identity = capture_semantic_identity_parts(record, limits)?;
    if identity.complete {
        let large = ranges
            .iter()
            .find(|range| range.code == 32)
            .filter(|range| range.disposition == AttributeDisposition::AcceptEvidenceOnly)
            .and_then(|range| range.large_communities.as_ref())
            .map_or(0, Vec::len);
        if large > limits.elements {
            return Err(Error::limit("bgp_state_semantic_identity"));
        }
    }
    let mut ambiguous_attributes = record.action == RouteAction::Announce && !identity.complete;
    let mut types = BTreeSet::new();
    let mut identities = Vec::new();
    for range in ranges {
        let duplicate = !types.insert(range.code);
        let duplicate_discarded = duplicate
            && range.disposition == AttributeDisposition::DiscardLaterOccurrence
            && !matches!(range.code, 14 | 15);
        ambiguous_attributes |= duplicate && !duplicate_discarded;
        ambiguous_attributes |= matches!(
            range.interpretation,
            Interpretation::UnresolvedAsnWidth
                | Interpretation::UnresolvedNextHopContext
                | Interpretation::UnresolvedCapabilityContext
        );
        identities.push(render::attribute_identity(range));
    }
    Ok(RouteObservation {
        prefix,
        path_id: record.path_id.map_or(PathId::Absent, PathId::Present),
        action: record.action,
        attributes: std::sync::Arc::new(render::route_attributes(&record.attributes)),
        attribute_identity: std::sync::Arc::new(Json::Array(identities)),
        semantic_identity: canonical(&identity.json),
        field_start: record.start,
        field_end: record.end,
        ambiguous_attributes,
    })
}

fn observation_work(observation: &Observation, nodes: usize) -> Result<usize> {
    let mut bytes = 1usize;
    for value in [
        observation.identity.1.len(),
        observation.identity.2.as_ref().map_or(0, String::len),
        observation.identity.3.len(),
        observation.identity.4.len(),
        observation.encoded.len(),
        nodes,
    ] {
        bytes = add(bytes, value, "bgp_state_work")?;
    }
    Ok(bytes)
}

#[cfg(test)]
mod message_tests {
    use super::Observation;
    use crate::session::decode::decode_message;
    use crate::session::layout::SessionState;
    use crate::wire::PcapMetadata;
    use pcap_evidence_core::depth::Limits;
    use pcap_evidence_core::provenance::{EvidenceBytes, PacketId};

    pub(super) fn frame(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut b = vec![0xff; 16];
        let length = u16::try_from(19 + body.len()).unwrap();
        b.extend_from_slice(&length.to_be_bytes());
        b.push(kind);
        b.extend_from_slice(body);
        b
    }

    pub(super) fn open(asn: u16, four: u32, ipv6: bool) -> Vec<u8> {
        let mut caps = vec![65, 4];
        caps.extend_from_slice(&four.to_be_bytes());
        if ipv6 {
            caps.extend_from_slice(&[1, 4, 0, 2, 0, 1]);
        }
        let mut body = vec![4];
        body.extend_from_slice(&asn.to_be_bytes());
        body.extend_from_slice(&[0, 90, 192, 0, 2, 9]);
        body.push(u8::try_from(caps.len() + 2).unwrap());
        body.extend_from_slice(&[2, u8::try_from(caps.len()).unwrap()]);
        body.extend_from_slice(&caps);
        frame(1, &body)
    }

    fn attribute(flags: u8, code: u8, value: &[u8]) -> Vec<u8> {
        let mut b = vec![flags, code];
        if flags & 0x10 != 0 {
            b.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
        } else {
            b.push(u8::try_from(value.len()).unwrap());
        }
        b.extend_from_slice(value);
        b
    }

    fn update(withdrawn: &[u8], attributes: &[Vec<u8>], nlri: &[u8]) -> Vec<u8> {
        let attributes = attributes.concat();
        let mut body = u16::try_from(withdrawn.len())
            .unwrap()
            .to_be_bytes()
            .to_vec();
        body.extend_from_slice(withdrawn);
        body.extend_from_slice(&u16::try_from(attributes.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&attributes);
        body.extend_from_slice(nlri);
        frame(2, &body)
    }

    fn path(width: usize, kind: u8, asns: &[u32]) -> Vec<u8> {
        let mut b = vec![kind, u8::try_from(asns.len()).unwrap()];
        for asn in asns {
            if width == 2 {
                b.extend_from_slice(&u16::try_from(*asn).unwrap().to_be_bytes());
            } else {
                b.extend_from_slice(&asn.to_be_bytes());
            }
        }
        b
    }

    fn large_communities(count: u32) -> Vec<u8> {
        let tuples: Vec<u8> = (0..count)
            .flat_map(|n| [65001u32, n, 7].into_iter().flat_map(u32::to_be_bytes))
            .collect();
        attribute(0xc0, 32, &tuples)
    }

    pub(super) fn updates(width: usize) -> Vec<Vec<u8>> {
        let origin = attribute(0x40, 1, &[0]);
        let as_path = attribute(0x40, 2, &path(width, 2, &[65001, 64512]));
        let as_set = attribute(
            0x50,
            2,
            &[path(width, 2, &[65001]), path(width, 1, &[3, 2, 2])].concat(),
        );
        let next_hop = attribute(0x40, 3, &[192, 0, 2, 1]);
        let med = attribute(0x80, 4, &[0, 0, 0, 5]);
        let local_pref = attribute(0x40, 5, &[0, 0, 0, 100]);
        let atomic = attribute(0x40, 6, &[]);
        let aggregator = attribute(
            0xc0,
            7,
            &[&path(width, 0, &[65001])[2..], &[192, 0, 2, 7]].concat(),
        );
        let communities = attribute(0xc0, 8, &[0, 1, 0, 2, 0, 1, 0, 2, 0, 0, 0, 9]);
        let extended = attribute(0xc0, 16, &[0, 2, 0xfd, 0xe9, 0, 0, 0, 1]);
        let large = large_communities(9);
        let as4_path = attribute(0xc0, 17, &path(4, 2, &[70000, 64512]));
        let as4_aggregator = attribute(0xc0, 18, &[0, 1, 0x11, 0x70, 192, 0, 2, 7]);
        let unknown = attribute(0xc0, 99, &[1, 2, 3]);
        let mut mp_reach = vec![0, 2, 1, 16];
        mp_reach.extend_from_slice(&[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        mp_reach.extend_from_slice(&[0, 48, 0x20, 1, 0xd, 0xb8, 0, 1]);
        let mp_reach = attribute(0x80, 14, &mp_reach);
        let mp_unreach = attribute(0x80, 15, &[0, 2, 1, 32, 0x20, 1, 0xd, 0xb8]);
        let nlri = [24, 203, 0, 113, 16, 198, 51];
        let base = [origin.clone(), as_path.clone(), next_hop.clone()];
        let with = |extra: &[&Vec<u8>]| -> Vec<Vec<u8>> {
            base.iter()
                .cloned()
                .chain(extra.iter().map(|a| (*a).clone()))
                .collect()
        };
        vec![
            update(&[], &base, &nlri),
            update(&[8, 10], &[], &[]),
            update(&[], &[], &[]),
            update(
                &[8, 10],
                &with(&[&med, &local_pref, &atomic, &aggregator]),
                &nlri,
            ),
            update(&[], &with(&[&communities, &extended, &large]), &nlri),
            update(
                &[],
                &with(&[&as4_path, &as4_aggregator, &aggregator]),
                &nlri,
            ),
            update(&[], &[origin.clone(), as_set, next_hop.clone()], &nlri),
            update(&[], &with(&[&unknown, &origin]), &nlri),
            update(&[], &with(&[&extended, &extended]), &nlri),
            update(
                &[],
                &[origin.clone(), as_path.clone(), mp_reach.clone()],
                &[],
            ),
            update(&[], &[mp_unreach], &[]),
            update(&[], &with(&[&mp_reach]), &nlri),
            update(&[], &[origin, as_path], &nlri),
            update(&[], &with(&[&attribute(0x40, 5, &[0, 1])]), &nlri),
            update(&[25, 10, 0, 0, 1], &base, &[33, 1, 2, 3, 4, 5]),
            update(&[], &with(&[&large]), &nlri[..4]),
        ]
    }

    fn controls() -> Vec<Vec<u8>> {
        vec![
            frame(4, &[]),
            frame(5, &[0, 1, 0, 1]),
            frame(5, &[0, 2, 1, 1]),
            frame(3, &[6, 2, 0xde, 0xad]),
        ]
    }

    fn evidence(data: &[u8], frame: u64) -> EvidenceBytes {
        let packet = |frame| PacketId {
            capture: [3; 32],
            frame,
            record_offset: frame * 100,
        };
        if data.len() < 30 {
            return EvidenceBytes::from_packet(data, packet(frame), 0);
        }
        // Two packets, so span and packet lists have more than one entry.
        let mut bytes = EvidenceBytes::from_packet(&data[..20], packet(frame), 54);
        bytes
            .append(
                &EvidenceBytes::from_packet(&data[20..], packet(frame + 1), 54),
                1 << 16,
            )
            .unwrap();
        bytes
    }

    fn metadata(record: u64, session: Option<u64>, direction: Option<u8>) -> PcapMetadata {
        PcapMetadata {
            source_id: "source".into(),
            record_id: format!("record-{record}"),
            observed_at_ns: (record % 2 == 0).then_some(-5),
            session,
            direction,
            peer: Some("198.51.100.2".into()),
            local: None,
        }
    }

    struct Run {
        state: SessionState,
        limits: Limits,
        session: Option<u64>,
        record: u64,
        compared: usize,
        rejected: usize,
    }
    impl Run {
        fn apply(&mut self, data: &[u8], direction: Option<u8>) {
            self.record += 1;
            let Ok(message) = decode_message(
                &evidence(data, self.record * 2),
                metadata(self.record, self.session, direction),
                &mut self.state,
                &self.limits,
            ) else {
                return;
            };
            let typed = Observation::from_message(&message);
            let journal =
                Observation::from_normalized(message.route_evidence_v2(), None, message.limits());
            assert_eq!(
                format!("{typed:?}"),
                format!("{journal:?}"),
                "record {} of {:?}",
                self.record,
                message.route_evidence_v2().encode()
            );
            self.compared += 1;
            self.rejected += usize::from(typed.is_err());
        }
    }

    /// Deterministic byte mutations of the corpus, so that ranges, flags and
    /// lengths the decoder still accepts reach both constructions.
    pub(super) fn mutations(seed: u64, base: &[Vec<u8>], count: usize) -> Vec<Vec<u8>> {
        let mut x = seed;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        (0..count)
            .map(|_| {
                let mut b = base[next() as usize % base.len()].clone();
                for _ in 0..1 + next() % 3 {
                    let at = 19 + next() as usize % (b.len() - 19);
                    b[at] = match next() % 4 {
                        0 => 0,
                        1 => 0xff,
                        2 => b[at] ^ (1 << (next() % 8)),
                        _ => next() as u8,
                    };
                }
                b
            })
            .collect()
    }

    /// The decoder does not cap a LARGE_COMMUNITY list by `elements`; a
    /// complete identity's list is refused by the observation under the same
    /// limits, by both constructions.
    #[test]
    fn complete_identity_large_community_count_is_held_to_elements() {
        let limits = Limits {
            elements: 8,
            ..Limits::default()
        };
        let mut run = Run {
            state: SessionState::default(),
            limits: limits.clone(),
            session: Some(9),
            record: 0,
            compared: 0,
            rejected: 0,
        };
        run.apply(&open(0xfde9, 65001, false), Some(0));
        run.apply(&open(0xfdea, 65002, false), Some(1));
        let large = updates(4).pop().unwrap();
        let message = decode_message(
            &evidence(&large, 99),
            metadata(99, Some(9), Some(0)),
            &mut run.state,
            &limits,
        )
        .unwrap();
        let error = Observation::from_message(&message).unwrap_err();
        assert_eq!(error.field, "bgp_state_semantic_identity");
        assert_eq!(
            format!("{:?}", Err::<Observation, _>(error)),
            format!(
                "{:?}",
                Observation::from_normalized(message.route_evidence_v2(), None, &limits)
            )
        );
    }

    /// `json` with every member called `name` set to `value`.
    fn replace_member(
        json: &pcap_evidence_core::json::Json,
        name: &str,
        value: &pcap_evidence_core::json::Json,
    ) -> pcap_evidence_core::json::Json {
        use pcap_evidence_core::json::Json;
        match json {
            Json::Object(members) => Json::Object(
                members
                    .iter()
                    .map(|(key, member)| {
                        if *key == name {
                            (*key, value.clone())
                        } else {
                            (*key, replace_member(member, name, value))
                        }
                    })
                    .collect(),
            ),
            Json::Array(items) => Json::Array(
                items
                    .iter()
                    .map(|item| replace_member(item, name, value))
                    .collect(),
            ),
            other => other.clone(),
        }
    }

    /// The journal reader holds every identity label to the rule association
    /// applies to the same observation, so a stored state never fails later.
    #[test]
    fn journalled_identity_labels_follow_the_identity_rule() {
        let limits = Limits::default();
        let mut run = Run {
            state: SessionState::default(),
            limits: limits.clone(),
            session: Some(9),
            record: 0,
            compared: 0,
            rejected: 0,
        };
        run.apply(&open(0xfde9, 65001, false), Some(0));
        run.apply(&open(0xfdea, 65002, false), Some(1));
        let message = decode_message(
            &evidence(&updates(4)[0], 99),
            metadata(99, Some(9), Some(0)),
            &mut run.state,
            &limits,
        )
        .unwrap();
        let stored = message.route_evidence_v2();
        assert!(Observation::from_normalized(stored, None, &limits).is_ok());
        for (member, label) in [
            ("source_id", "\t "),
            ("record_id", " "),
            ("peer", ""),
            ("peer", " "),
            ("peer", "198.51.100.2\n"),
            ("local", ""),
        ] {
            let edited = replace_member(
                stored,
                member,
                &pcap_evidence_core::json::Json::string(label),
            );
            let error = Observation::from_normalized(&edited, None, &limits)
                .expect_err(&format!("{member} = {label:?}"));
            assert_eq!(error.field, "bgp_state_identity", "{member} = {label:?}");
        }
    }

    #[test]
    fn typed_observation_matches_its_journalled_projection() {
        let profiles = [
            Limits::default(),
            // A LARGE_COMMUNITY list the decoder admits but the observation's
            // complete-identity check refuses.
            Limits {
                elements: 8,
                ..Limits::default()
            },
            // The raw extended-community value total.
            Limits {
                work: 1 << 14,
                ..Limits::default()
            },
            Limits {
                retained_bytes: 1 << 13,
                ..Limits::default()
            },
        ];
        let mut compared = 0;
        let mut rejected = 0;
        for limits in profiles {
            for (session, opens) in [
                (None, None),
                (Some(1), None),
                (
                    Some(2),
                    Some((open(0xfde9, 65001, true), open(0xfdea, 65002, true), 4)),
                ),
                (
                    Some(3),
                    Some((open(0xfde9, 65001, false), open(0xfde9, 65001, false), 4)),
                ),
                (
                    Some(4),
                    Some((
                        frame(1, &[4, 0xfd, 0xe9, 0, 90, 192, 0, 2, 9, 0]),
                        frame(1, &[4, 0xfd, 0xea, 0, 90, 192, 0, 2, 8, 0]),
                        2,
                    )),
                ),
            ] {
                let mut run = Run {
                    state: SessionState::default(),
                    limits: limits.clone(),
                    session,
                    record: 0,
                    compared: 0,
                    rejected: 0,
                };
                let width = opens.as_ref().map_or(4, |(_, _, width)| *width);
                if let Some((a, b, _)) = &opens {
                    run.apply(a, Some(0));
                    run.apply(b, Some(1));
                }
                let corpus = updates(width);
                for (index, message) in corpus.iter().enumerate() {
                    run.apply(message, [Some(0), Some(1), None][index % 3]);
                    run.apply(message, Some(0));
                }
                for message in mutations(0x9e37_79b9_7f4a_7c15 ^ width as u64, &corpus, 400) {
                    run.apply(&message, Some(0));
                }
                // NOTIFICATION last: it retires the session's OPENs.
                for message in controls() {
                    run.apply(&message, Some(1));
                    run.apply(&message, None);
                }
                compared += run.compared;
                rejected += run.rejected;
            }
        }
        // Both constructions were compared on accepted and rejected messages.
        assert!(compared > 1000, "{compared}");
        assert!(
            rejected > 0 && rejected < compared,
            "{rejected} of {compared}"
        );
    }
}
