//! Imported observations joined to the native reducer: normalization of
//! caller-supplied routes under an explicit import context, admitted native
//! continuity effects, and exact imported source occurrences.
use crate::budget::tree_budget;
use crate::model::source::{
    identity, identity_limit, optional, optional_identity, GenerationBoundary, ImportContext,
    ImportContinuityCut, ImportedSourceEventKind,
};
use crate::render::claims;
use crate::rib::legacy::candidate_state as bgp_state;
use crate::util::{array, member};
use crate::wire::{self as bgp, ImportedRouteObservation, PathAttributes, Prefix};
use pcap_evidence_core::depth::{bad, Limits};
use pcap_evidence_core::json::LegacyNumber;
use pcap_evidence_core::{json::Json, Error, Result};

/// Compatibility entry point: absent import context stays explicitly unknown.
pub fn normalize_imported(input: ImportedRouteObservation, limits: &Limits) -> Result<Json> {
    normalize_legacy(input, limits)
}

/// A continuity mutation admitted by the native reducer for this exact source
/// occurrence. Reporting context is retained separately; it cannot redefine the
/// native affected generation or turn immutable replay into another mutation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImportedNativeContinuity {
    pub scope: crate::rib::adj_rib_in::RibScope,
    pub record_id: String,
    pub reason: String,
    pub native_status: crate::rib::adj_rib_in::RibApplyStatus,
    pub(crate) kind: crate::rib::adj_rib_in::NativeContinuityKind,
    pub(crate) effect: crate::rib::adj_rib_in::NativeContinuityEffect,
}
impl ImportedNativeContinuity {
    pub fn is_reset(&self) -> bool {
        matches!(
            self.kind,
            crate::rib::adj_rib_in::NativeContinuityKind::Reset { .. }
        )
    }
    pub fn generations(&self) -> (u64, u64) {
        match self.kind {
            crate::rib::adj_rib_in::NativeContinuityKind::Gap => {
                (self.scope.generation, self.scope.generation)
            }
            crate::rib::adj_rib_in::NativeContinuityKind::Reset {
                previous_generation,
                next_generation,
            } => (previous_generation, next_generation),
        }
    }
    pub fn affects_scope(&self, candidate: &crate::rib::adj_rib_in::RibScope) -> bool {
        crate::rib::adj_rib_in::continuity_affects_scope(
            self.kind,
            self.effect,
            &self.scope,
            candidate,
        )
    }
    pub fn json(&self) -> Json {
        let (previous, next) = self.generations();
        let effect = match self.effect {
            crate::rib::adj_rib_in::NativeContinuityEffect::SessionGeneration => {
                "session_generation"
            }
            crate::rib::adj_rib_in::NativeContinuityEffect::SessionAllGenerations => {
                "session_all_generations"
            }
            crate::rib::adj_rib_in::NativeContinuityEffect::BaseDirectionalGeneration => {
                "base_directional_generation"
            }
        };
        Json::object([
            ("kind", if self.is_reset() { "reset" } else { "gap" }.into()),
            ("affected_scope", effect.into()),
            ("source_id", self.scope.source.source_id.clone().into()),
            (
                "partition_id",
                self.scope.source.partition_id.clone().into(),
            ),
            ("session", self.scope.session.clone().into()),
            ("reporting_generation", self.scope.generation.number()),
            (
                "direction",
                self.scope.direction.map_or(Json::Null, Json::from),
            ),
            (
                "peer",
                self.scope.peer.clone().map_or(Json::Null, Json::from),
            ),
            ("previous_generation", previous.number()),
            ("next_generation", next.number()),
            ("native_status", format!("{:?}", self.native_status).into()),
            ("record_id", self.record_id.clone().into()),
            ("reason", self.reason.clone().into()),
        ])
    }
    pub fn retained_charge(&self) -> usize {
        native_continuity_parts_charge(&self.scope, &self.record_id, &self.reason)
    }
}

// One logical carrier representation is shared by native preparation and both
// source-store collectors. Format-specific escaping factors remain at callers.
fn native_continuity_parts_charge(
    scope: &crate::rib::adj_rib_in::RibScope,
    record_id: &str,
    reason: &str,
) -> usize {
    std::mem::size_of::<ImportedNativeContinuity>()
        .saturating_add(scope.source.source_id.len())
        .saturating_add(scope.source.partition_id.len())
        .saturating_add(scope.session.len())
        .saturating_add(scope.peer.as_ref().map_or(0, String::len))
        .saturating_add(record_id.len())
        .saturating_add(reason.len())
}

pub(crate) fn native_continuity_charge(
    effects: &[ImportedNativeContinuity],
    field: &'static str,
) -> Result<usize> {
    effects
        .iter()
        .try_fold(0usize, |n, effect| n.checked_add(effect.retained_charge()))
        .ok_or_else(|| Error::limit(field))
}

/// The native owner supplies the effect before commit. Admit the retained
/// carrier against the complete prospective replay footprint before copying it.
/// Admission is (external retained, total work including all committed native
/// work, collector retained factor, collector copy-work factor). The collector
/// is not yet charged in the caller totals; prepared native growth is added once.
pub(crate) fn apply_native_event(
    rib: &mut crate::rib::adj_rib_in::AdjRibIn,
    event: crate::rib::adj_rib_in::RibEvent,
    origin: Option<[u8; 32]>,
    effects: &mut Vec<ImportedNativeContinuity>,
    admission: (usize, usize, usize, usize),
    limits: &Limits,
) -> Result<crate::rib::adj_rib_in::RibApplyStatus> {
    let plan = if let Some(origin) = origin {
        rib.prepare_with_origin(event, origin)?
    } else {
        rib.prepare(event)?
    };
    let status = plan.status();
    let added = plan.continuity_effect().map_or(0, |effect| {
        native_continuity_parts_charge(effect.scope, effect.record_id, effect.reason)
    });
    let charge = native_continuity_charge(effects, "bgp_import_native_continuity")?
        .checked_add(added)
        .ok_or_else(|| Error::limit("bgp_import_native_continuity"))?;
    if (added != 0 && effects.len() >= limits.elements)
        || charge
            .checked_mul(admission.2)
            .and_then(|n| n.checked_add(admission.0))
            .and_then(|n| n.checked_add(plan.prospective_retained_bytes()))
            .is_none_or(|n| n > limits.retained_bytes)
        || plan
            .prospective_work()
            .checked_sub(rib.accounted_work())
            .and_then(|n| n.checked_add(admission.1))
            .and_then(|n| {
                charge
                    .checked_mul(admission.3)
                    .and_then(|copy| n.checked_add(copy))
            })
            .is_none_or(|n| n > limits.work)
    {
        return Err(Error::limit("bgp_import_native_continuity"));
    }
    if let Some(effect) = plan.continuity_effect() {
        effects
            .try_reserve(1)
            .map_err(|_| Error::limit("bgp_import_native_continuity"))?;
        effects.push(ImportedNativeContinuity {
            scope: effect.scope.clone(),
            record_id: effect.record_id.into(),
            reason: effect.reason.into(),
            native_status: effect.status,
            kind: effect.kind,
            effect: effect.effect,
        });
    }
    debug_assert!(rib.prepared_current(&plan));
    rib.commit(plan);
    Ok(status)
}

/// An exact imported source occurrence, including route-free and rejected
/// records. The enclosing verified archive binds the source-store receipt.
#[derive(Clone, Debug)]
pub struct ImportedSourceEvent {
    /// Source identity from the enclosing verified raw-source producer.
    pub source_id: String,
    pub checkpoint_id: String,
    /// Actual newly admitted native mutations; an empty inventory is inert.
    pub native_continuity: Vec<ImportedNativeContinuity>,
    pub source_record_index: usize,
    pub observation_index: Option<usize>,
    pub kind: ImportedSourceEventKind,
    pub context: Option<ImportContext>,
    pub continuity_cuts: Vec<ImportContinuityCut>,
    pub reference: Json,
}

/// Where an imported source event sits: the enclosing raw source's labels, the
/// source record, and the observation that record produced, if any.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceEventIdentity {
    pub source_id: String,
    pub checkpoint_id: String,
    pub source_record_index: usize,
    pub observation_index: Option<usize>,
}

impl ImportedSourceEvent {
    /// Construct one source occurrence from explicit producer-owned parts.
    ///
    /// This checks enclosing labels and attached source identity. It does not
    /// equate context checkpoints with the enclosing checkpoint: collector
    /// contexts may use a more specific partition. It does not infer a kind, bind an
    /// observation ordinal, authenticate a source, or create native effects.
    /// Contexts and native effects remain the checked producer's responsibility;
    /// archive owners must admit any required copies before calling this method.
    /// Public fields remain available for existing callers.
    pub fn new(
        identity: SourceEventIdentity,
        kind: ImportedSourceEventKind,
        context: Option<ImportContext>,
        continuity_cuts: Vec<ImportContinuityCut>,
        native_continuity: Vec<ImportedNativeContinuity>,
        reference: Json,
    ) -> Result<Self> {
        let SourceEventIdentity {
            source_id,
            checkpoint_id,
            source_record_index,
            observation_index,
        } = identity;
        // Raw-source labels use a fixed cap independent of the wire-input cap.
        // A short opaque record can legitimately have a longer caller label.
        identity_limit(&source_id, 1024)?;
        identity_limit(&checkpoint_id, 1024)?;
        for attached in context
            .iter()
            .chain(continuity_cuts.iter().map(|cut| &cut.context))
        {
            if attached.source_id != source_id {
                return Err(bad(
                    "bgp_import_source_event_identity",
                    source_record_index,
                    "source occurrence context differs from source identity",
                ));
            }
        }
        if native_continuity
            .iter()
            .any(|effect| effect.scope.source.source_id != source_id)
        {
            return Err(bad(
                "bgp_import_source_event_identity",
                source_record_index,
                "native continuity differs from source identity",
            ));
        }
        Ok(Self {
            source_id,
            checkpoint_id,
            native_continuity,
            source_record_index,
            observation_index,
            kind,
            context,
            continuity_cuts,
            reference,
        })
    }
}

// Count variable metadata before the old normalizer allocates/clones its JSON.
// Unknown attribute semantics are not validated as endpoint behavior.
fn validate_input(input: &ImportedRouteObservation, l: &Limits) -> Result<()> {
    l.validate()?;
    for s in [&input.source_id, &input.record_id] {
        identity(s, l)?;
    }
    for s in [&input.session, &input.peer, &input.local] {
        optional_identity(s, l)?;
    }
    fn prefix(p: &Prefix, l: &Limits) -> Result<()> {
        if p.address.len() > l.input_bytes {
            return Err(Error::limit("bgp_import_prefix"));
        }
        let width = match p.afi {
            1 => Some(4),
            2 => Some(16),
            _ => None,
        };
        if let Some(width) = width {
            if p.address.len() != width
                || usize::from(p.length) > width * 8
                || (usize::from(p.length)..width * 8)
                    .any(|bit| p.address[bit / 8] & (0x80 >> (bit % 8)) != 0)
            {
                return Err(bad(
                    "bgp_import_prefix",
                    0,
                    "invalid or noncanonical prefix",
                ));
            }
        }
        Ok(())
    }
    prefix(&input.prefix, l)?;
    let a: &PathAttributes = &input.attributes;
    let mut count = 1usize;
    for n in [
        a.as_path.len(),
        a.communities.len(),
        a.cluster_list.len(),
        a.mp_reach.len(),
        a.mp_unreach.len(),
    ] {
        count = count
            .checked_add(n)
            .filter(|n| *n <= l.elements)
            .ok_or_else(|| Error::limit("bgp_import_elements"))?;
    }
    for s in &a.as_path {
        count = count
            .checked_add(s.values.len())
            .filter(|n| *n <= l.elements)
            .ok_or_else(|| Error::limit("bgp_import_elements"))?;
    }
    let mut string_bytes = input
        .source_id
        .len()
        .saturating_add(input.record_id.len())
        .saturating_add(input.prefix.address.len());
    for s in input
        .session
        .iter()
        .chain(input.peer.iter())
        .chain(input.local.iter())
        .chain(a.next_hop.iter())
        .chain(a.aggregator.iter())
        .chain(a.originator_id.iter())
        .chain(a.cluster_list.iter())
    {
        identity(s, l)?;
        string_bytes = string_bytes
            .checked_add(s.len())
            .filter(|n| *n <= l.input_bytes)
            .ok_or_else(|| Error::limit("bgp_import_input"))?;
    }
    for p in a.mp_reach.iter().chain(a.mp_unreach.iter()) {
        prefix(p, l)?;
        string_bytes = string_bytes
            .checked_add(p.address.len())
            .filter(|n| *n <= l.input_bytes)
            .ok_or_else(|| Error::limit("bgp_import_input"))?;
    }
    if string_bytes > l.input_bytes
        || count.saturating_add(32) > l.fields
        || count.saturating_mul(16).saturating_add(string_bytes) > l.work
    {
        return Err(Error::limit("bgp_import_work"));
    }
    Ok(())
}
fn replace(v: &mut Json, key: &'static str, value: Json) {
    // Every caller here holds an object produced locally, never arbitrary input.
    if let Json::Object(fields) = v {
        if let Some((_, old)) = fields.iter_mut().find(|(k, _)| *k == key) {
            *old = value;
        } else {
            fields.push((key, value));
        }
    }
}
fn finish(v: Json, l: &Limits) -> Result<Json> {
    if array(member(&v, "issues")?)?.len() > l.elements {
        return Err(Error::limit("bgp_import_issues"));
    }
    tree_budget(&v, l)?;
    v.encode_bounded(l.input_bytes.min(l.output_bytes))?;
    // Shares exact normalized route/provenance validation with the reducer.
    bgp_state::Observation::from_normalized(&v, None, l)?;
    Ok(v)
}

/// Compatibility implementation behind bgp::normalize_imported. No placeholder
/// generation is asserted by new output; old generation-zero envelopes remain readable.
pub(crate) fn normalize_legacy(input: ImportedRouteObservation, l: &Limits) -> Result<Json> {
    validate_input(&input, l)?;
    let mut v = bgp::normalize_imported_raw(input, l)?;
    replace(&mut v, "generation", Json::Null);
    replace(&mut v, "import_context", Json::Null);
    replace(&mut v, "import_boundary", Json::Null);
    finish(v, l)
}

/// Normalize one immutable imported record. No route selection or state mutation.
pub fn normalize_with_context(
    input: ImportedRouteObservation,
    context: ImportContext,
    l: &Limits,
) -> Result<Json> {
    validate_input(&input, l)?;
    context.validate(l)?;
    if input.source_id != context.source_id
        || input.session.as_deref() != Some(context.session.as_str())
        || input.peer != context.peer
        || input.local != context.local
    {
        return Err(bad(
            "bgp_import_context",
            0,
            "record and context identities disagree",
        ));
    }
    let mut v = bgp::normalize_imported_raw(input, l)?;
    replace(&mut v, "generation", context.generation.to_string().into());
    replace(
        &mut v,
        "direction",
        context.direction.map_or(Json::Null, Json::from),
    );
    replace(&mut v, "import_context", context.json());
    replace(&mut v, "import_boundary", Json::Null);
    finish(v, l)
}

/// A replayable caller boundary, not a wire message or an attribute transaction.
/// The reducer also checks the previous generation against its current partition.
pub fn normalize_boundary(
    context: ImportContext,
    boundary: GenerationBoundary,
    record_id: String,
    observed_at_ns: Option<i64>,
    l: &Limits,
) -> Result<Json> {
    context.validate(l)?;
    boundary.validate(&context, l)?;
    identity(&record_id, l)?;
    finish(
        claims::object!([
            ("schema", bgp::SCHEMA.into()),
            ("source_kind", "imported".into()),
            ("source_id", context.source_id.clone().into()),
            ("record_id", record_id.into()),
            (
                "observed_at_ns",
                observed_at_ns.map_or(Json::Null, |n| n.to_string().into()),
            ),
            ("session", context.session.clone().into()),
            ("direction", Json::Null),
            ("peer", optional(&context.peer)),
            ("local", optional(&context.local)),
            ("generation", context.generation.to_string().into()),
            ("message_type", 0u8.into()),
            ("routes", Json::Array(Vec::new())),
            ("message_detail", Json::Null),
            (
                "issues",
                Json::array(
                    [
                        "imported_observation_not_wire_verified",
                        "caller_import_generation_boundary",
                        "route_candidates_are_not_endpoint_state",
                        "cross_source_correlation_requires_explicit_join",
                    ]
                    .into_iter()
                    .map(Json::from),
                ),
            ),
            ("evidence", Json::Null),
            ..claims::ROUTE_EVIDENCE,
            ("import_context", context.json()),
            ("import_boundary", boundary.json()),
        ]),
        l,
    )
}

#[cfg(test)]
mod native_continuity_tests {
    use super::*;
    use crate::rib::adj_rib_in::{AdjRibIn, RibEvent, RibEventKind, RibScope};
    fn scope() -> RibScope {
        RibScope {
            source: crate::session::observer::SourcePartition {
                source_id: "source-a".into(),
                partition_id: "partition-a".into(),
                kind: crate::session::observer::PartitionKind::Imported,
            },
            session: "session-a".into(),
            generation: 0,
            direction: Some(0),
            peer: Some("peer-a".into()),
        }
    }
    fn gap() -> RibEvent {
        RibEvent {
            scope: scope(),
            record_id: "gap-a".into(),
            kind: RibEventKind::Gap {
                reason: "source-continuity-unknown".into(),
            },
        }
    }
    #[test]
    fn native_effect_is_newly_applied_generation_scope_and_replay_is_inert() {
        let limits = Limits::default();
        let mut rib = AdjRibIn::for_embedded_projection(limits.clone()).unwrap();
        let mut effects = Vec::new();
        let work_before = rib.accounted_work();
        apply_native_event(
            &mut rib,
            gap(),
            None,
            &mut effects,
            (0, work_before, 1, 8),
            &limits,
        )
        .unwrap();
        assert_eq!(effects.len(), 1);
        let first = effects.remove(0);
        assert!(!first.is_reset());
        let mut opposite = scope();
        opposite.direction = Some(1);
        opposite.peer = None;
        assert!(first.affects_scope(&opposite));
        opposite.generation = 1;
        assert!(!first.affects_scope(&opposite));
        opposite = scope();
        opposite.source.partition_id = "partition-b".into();
        assert!(!first.affects_scope(&opposite));
        let work_before = rib.accounted_work();
        apply_native_event(
            &mut rib,
            gap(),
            None,
            &mut effects,
            (0, work_before, 1, 8),
            &limits,
        )
        .unwrap();
        assert!(effects.is_empty());
        let mut next = scope();
        next.generation = 1;
        next.direction = None;
        let work_before = rib.accounted_work();
        apply_native_event(
            &mut rib,
            RibEvent {
                scope: next.clone(),
                record_id: "reset-a".into(),
                kind: RibEventKind::Reset {
                    previous_generation: 0,
                    reason: "source-generation-boundary".into(),
                },
            },
            None,
            &mut effects,
            (0, work_before, 1, 8),
            &limits,
        )
        .unwrap();
        assert_eq!(effects.len(), 1);
        assert!(effects[0].is_reset());
        assert_eq!(effects[0].generations(), (0, 1));
        assert!(effects[0].affects_scope(&scope()));
        assert!(!effects[0].affects_scope(&next));
    }
    #[test]
    fn native_carrier_precopy_admits_nonzero_native_and_multiple_effects_exactly() {
        let high = Limits::default();
        let mut next = scope();
        next.generation = 1;
        next.direction = None;
        let reset = RibEvent {
            scope: next,
            record_id: "reset-a".into(),
            kind: RibEventKind::Reset {
                previous_generation: 0,
                reason: "source-generation-boundary".into(),
            },
        };
        // The native owner's direct apply is an independent prospective-state
        // oracle. Carrier strings are counted individually, without its helper.
        let mut native = AdjRibIn::for_embedded_projection(high.clone()).unwrap();
        native.apply(gap()).unwrap();
        let before_native_work = native.accounted_work();
        assert!(native.retained_bytes() > 0);
        native.apply(reset.clone()).unwrap();
        let base = std::mem::size_of::<ImportedNativeContinuity>()
            + "source-a".len()
            + "partition-a".len()
            + "session-a".len()
            + "peer-a".len();
        let carrier_bytes = 2 * base
            + "gap-a".len()
            + "source-continuity-unknown".len()
            + "reset-a".len()
            + "source-generation-boundary".len();
        for (retained_factor, work_factor) in [(6, 6), (1, 8)] {
            let exact_retained = 17 + native.retained_bytes() + retained_factor * carrier_bytes;
            let exact_work = 19 + native.accounted_work() + work_factor * carrier_bytes;
            for below in [false, true] {
                for work_cap in [false, true] {
                    let limits = if work_cap {
                        Limits {
                            work: exact_work - usize::from(below),
                            ..high.clone()
                        }
                    } else {
                        Limits {
                            retained_bytes: exact_retained - usize::from(below),
                            ..high.clone()
                        }
                    };
                    let mut rib = AdjRibIn::for_embedded_projection(high.clone()).unwrap();
                    let mut effects = Vec::new();
                    apply_native_event(
                        &mut rib,
                        gap(),
                        None,
                        &mut effects,
                        (17, 19, retained_factor, work_factor),
                        &high,
                    )
                    .unwrap();
                    let before = (
                        rib.events().len(),
                        rib.retained_bytes(),
                        rib.accounted_work(),
                        effects.clone(),
                    );
                    let result = apply_native_event(
                        &mut rib,
                        reset.clone(),
                        None,
                        &mut effects,
                        (17, 19 + before_native_work, retained_factor, work_factor),
                        &limits,
                    );
                    assert_eq!(result.is_ok(), !below);
                    if below {
                        assert_eq!(
                            (
                                rib.events().len(),
                                rib.retained_bytes(),
                                rib.accounted_work()
                            ),
                            (before.0, before.1, before.2)
                        );
                        assert_eq!(effects, before.3);
                    } else {
                        assert_eq!(effects.len(), 2);
                        assert_eq!(rib.retained_bytes(), native.retained_bytes());
                        assert_eq!(rib.accounted_work(), native.accounted_work());
                        assert_eq!(
                            effects.iter().map(|e| e.retained_charge()).sum::<usize>(),
                            carrier_bytes
                        );
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod source_event_construction_tests {
    use super::*;
    use crate::model::source::{ObservationClock, SourceBatch};

    fn context() -> ImportContext {
        ImportContext {
            source_id: "collector-source".into(),
            source_schema: "collector-schema".into(),
            source_version: None,
            clock: ObservationClock::default(),
            batch: SourceBatch {
                batch_id: Some("batch-a".into()),
                sha256: None,
                byte_length: None,
            },
            checkpoint_id: "checkpoint-a:24:7".into(),
            session: "session-a".into(),
            generation: 3,
            direction: None,
            peer: Some("peer-a".into()),
            local: None,
            provenance: Vec::new(),
        }
    }

    #[test]
    fn explicit_inert_occurrence_preserves_refined_context_and_reference() {
        let context = context();
        let reference = Json::object([("record", "raw-source-witness".into())]);
        let event = ImportedSourceEvent::new(
            SourceEventIdentity {
                source_id: "collector-source".into(),
                checkpoint_id: "checkpoint-a".into(),
                source_record_index: 5,
                observation_index: Some(9),
            },
            ImportedSourceEventKind::Update,
            Some(context.clone()),
            Vec::new(),
            Vec::new(),
            reference.clone(),
        )
        .unwrap();
        assert_eq!(event.source_id, "collector-source");
        assert_eq!(event.checkpoint_id, "checkpoint-a");
        assert_eq!(event.source_record_index, 5);
        assert_eq!(event.observation_index, Some(9));
        assert_eq!(event.kind, ImportedSourceEventKind::Update);
        assert_eq!(event.context, Some(context));
        assert!(event.continuity_cuts.is_empty());
        assert!(event.native_continuity.is_empty());
        assert_eq!(event.reference, reference);
    }

    #[test]
    fn enclosing_labels_use_raw_source_cap_and_refuse_invalid_identities() {
        // Raw-source identity is independent of the wire-input budget.
        let exact = "s".repeat(1024);
        assert!(ImportedSourceEvent::new(
            SourceEventIdentity {
                source_id: exact.clone(),
                checkpoint_id: exact,
                source_record_index: 0,
                observation_index: None,
            },
            ImportedSourceEventKind::Opaque,
            None,
            Vec::new(),
            Vec::new(),
            Json::Null,
        )
        .is_ok());
        for label in [
            String::new(),
            " ".into(),
            "bad\nlabel".into(),
            "s".repeat(1025),
        ] {
            for source in [true, false] {
                let (source_id, checkpoint_id) = if source {
                    (label.clone(), "checkpoint-a".into())
                } else {
                    ("collector-source".into(), label.clone())
                };
                assert!(ImportedSourceEvent::new(
                    SourceEventIdentity {
                        source_id,
                        checkpoint_id,
                        source_record_index: 0,
                        observation_index: None,
                    },
                    ImportedSourceEventKind::Opaque,
                    None,
                    Vec::new(),
                    Vec::new(),
                    Json::Null,
                )
                .is_err());
            }
        }
    }

    #[test]
    fn contexts_and_cuts_cannot_cross_source_identity() {
        let mut foreign = context();
        foreign.source_id = "another-source".into();
        for cut in [false, true] {
            let (attached, cuts) = if cut {
                (
                    None,
                    vec![ImportContinuityCut {
                        context: foreign.clone(),
                        record_id: "gap-a".into(),
                        reason: "partial-source".into(),
                    }],
                )
            } else {
                (Some(foreign.clone()), Vec::new())
            };
            let error = ImportedSourceEvent::new(
                SourceEventIdentity {
                    source_id: "collector-source".into(),
                    checkpoint_id: "checkpoint-a".into(),
                    source_record_index: 5,
                    observation_index: None,
                },
                ImportedSourceEventKind::ContinuityGap,
                attached,
                cuts,
                Vec::new(),
                Json::Null,
            )
            .unwrap_err();
            assert_eq!(error.field, "bgp_import_source_event_identity");
        }
    }

    #[test]
    fn native_effects_preserve_reducer_decision_and_refuse_foreign_source() {
        use crate::rib::adj_rib_in::{AdjRibIn, RibEvent, RibEventKind, RibScope};
        use crate::session::observer::SourcePartition;
        let limits = Limits::default();
        let context = context();
        let mut rib = AdjRibIn::for_embedded_projection(limits.clone()).unwrap();
        let mut effects = Vec::new();
        apply_native_event(
            &mut rib,
            RibEvent {
                scope: RibScope {
                    source: SourcePartition::from_import_context(&context, &limits).unwrap(),
                    session: context.session.clone(),
                    generation: context.generation,
                    direction: context.direction,
                    peer: context.peer.clone(),
                },
                record_id: "gap-a".into(),
                kind: RibEventKind::Gap {
                    reason: "partial-source".into(),
                },
            },
            None,
            &mut effects,
            (0, 0, 1, 1),
            &limits,
        )
        .unwrap();
        assert_eq!(effects.len(), 1);
        let original = effects[0].clone();
        let event = ImportedSourceEvent::new(
            SourceEventIdentity {
                source_id: "collector-source".into(),
                checkpoint_id: "checkpoint-a".into(),
                source_record_index: 5,
                observation_index: None,
            },
            ImportedSourceEventKind::ContinuityGap,
            Some(context),
            Vec::new(),
            effects,
            Json::Null,
        )
        .unwrap();
        assert_eq!(event.native_continuity, vec![original]);
        let mut foreign = event.native_continuity;
        foreign[0].scope.source.source_id = "another-source".into();
        let error = ImportedSourceEvent::new(
            SourceEventIdentity {
                source_id: "collector-source".into(),
                checkpoint_id: "checkpoint-a".into(),
                source_record_index: 5,
                observation_index: None,
            },
            ImportedSourceEventKind::ContinuityGap,
            None,
            Vec::new(),
            foreign,
            Json::Null,
        )
        .unwrap_err();
        assert_eq!(error.field, "bgp_import_source_event_identity");
    }
}
