//! The observations of a BGP4MP or BMP UPDATE replayed in this process, of a
//! TABLE_DUMP_V2 RIB entry imported in it and of a generation boundary an MRT
//! or BMP replay emitted, built from their typed parts instead of being read
//! back from their rendered `route-evidence.v2` envelopes.
use super::journal::{identity_attribute_mismatch, identity_label};
use super::{
    prefix_identity, Observation, ObservationKind, ObservationParts, PathId, RouteObservation,
    Source,
};
use crate::budget::tree_budget;
use crate::model::attrs::{AttributeRange, PathAttributes};
use crate::model::prefix::Prefix;
use crate::model::source::{GenerationBoundary, ImportContext};
use crate::model::status::{AttributeDisposition, Interpretation, SourceKind};
use crate::render::candidate_state_v1 as render;
use crate::render::route_evidence_v2::rib_entry_attributes;
use crate::render::semantic_identity::RenderedIdentity;
use crate::util::{canonical_json as canonical, checked_add as add};
use crate::wire::{RouteAction, RouteRecord};
use pcap_evidence_core::depth::Limits;
use pcap_evidence_core::{json::Json, Error, ErrorCode, Result};
use std::collections::BTreeSet;
use std::ops::Range;

const IDENTITY: &str = "bgp_state_semantic_identity";

/// A replayed BGP4MP or BMP UPDATE: its rendered `route-evidence.v2`
/// envelope and the typed parts the envelope was rendered from.
#[derive(Clone)]
pub(crate) struct ImportedUpdate {
    /// The envelope as journalled, retained, hashed and charged.
    pub(crate) rendered: Json,
    pub(crate) source: Source,
    pub(crate) context: ImportContext,
    pub(crate) routes: Vec<ImportedRoute>,
    /// The message's attribute occurrences (its occurrence inventory).
    pub(crate) occurrences: Vec<AttributeRange>,
    /// The complete BGP message the inventory closes over.
    pub(crate) message: Vec<u8>,
    /// The path-attribute section of `message`.
    pub(crate) attributes: Range<usize>,
    /// Whether the message carried an accepted ATOMIC_AGGREGATE.
    pub(crate) atomic_aggregate: bool,
    /// The limits the UPDATE was replayed, rendered and decoded under; its
    /// observation is built under the same limits.
    pub(crate) limits: Limits,
}

/// One route of an [`ImportedUpdate`]: the record as rendered (source spans
/// and per-route occurrences cleared) and the semantic identity computed
/// before they were cleared.
#[derive(Clone)]
pub(crate) struct ImportedRoute {
    pub(crate) record: RouteRecord,
    pub(crate) identity: RenderedIdentity,
}

impl ImportedUpdate {
    /// The rendered `route-evidence.v2` envelope.
    pub(crate) fn json(&self) -> &Json {
        &self.rendered
    }
    /// The envelope alone, dropping the typed parts.
    pub(crate) fn into_json(self) -> Json {
        self.rendered
    }
}

/// A generation boundary an MRT or BMP replay emitted: the envelope
/// `import::context::imported_boundary` rendered and the typed parts it was
/// rendered from.
#[derive(Clone)]
pub(crate) struct ImportedBoundary {
    /// The envelope as journalled, retained, hashed and charged.
    pub(crate) rendered: Json,
    pub(crate) context: ImportContext,
    pub(crate) boundary: GenerationBoundary,
    pub(crate) record_id: String,
    pub(crate) observed_at_ns: Option<i64>,
    /// The limits the boundary was rendered under; its observation is built
    /// under the same limits.
    pub(crate) limits: Limits,
}

impl ImportedBoundary {
    /// The rendered `route-evidence.v2` envelope.
    pub(crate) fn json(&self) -> &Json {
        &self.rendered
    }
    /// The envelope alone, dropping the typed parts.
    pub(crate) fn into_json(self) -> Json {
        self.rendered
    }
}

/// A TABLE_DUMP_V2 RIB entry imported as one announced route: its rendered
/// `route-evidence.v2` envelope and the typed parts it was rendered from.
#[derive(Clone)]
pub(crate) struct ImportedRibEntry {
    /// The envelope as journalled, retained, hashed and charged.
    pub(crate) rendered: Json,
    pub(crate) source: Source,
    pub(crate) context: ImportContext,
    pub(crate) prefix: Prefix,
    /// The entry's attribute projection.
    pub(crate) attributes: PathAttributes,
    /// Whether the entry carried ATOMIC_AGGREGATE.
    pub(crate) atomic_aggregate: bool,
    /// The entry's LARGE_COMMUNITY values, sorted and deduplicated.
    pub(crate) large_communities: Vec<[u32; 3]>,
    pub(crate) identity: RenderedIdentity,
    /// The limits the entry was decoded and rendered under; its observation
    /// is built under the same limits.
    pub(crate) limits: Limits,
}

impl ImportedRibEntry {
    /// The rendered `route-evidence.v2` envelope.
    #[cfg(any(test, feature = "fuzzing"))]
    pub(crate) fn json(&self) -> &Json {
        &self.rendered
    }
    /// The envelope alone, dropping the typed parts.
    pub(crate) fn into_json(self) -> Json {
        self.rendered
    }
}

/// An observation a replay step produced: a replayed UPDATE or a generation
/// boundary, each with the limits the step ran under.
pub(crate) enum ImportedObservation {
    Update(Box<ImportedUpdate>),
    Boundary(Box<ImportedBoundary>),
}

impl ImportedObservation {
    /// The rendered `route-evidence.v2` envelope.
    pub(crate) fn json(&self) -> &Json {
        match self {
            Self::Update(update) => update.json(),
            Self::Boundary(boundary) => boundary.json(),
        }
    }

    /// The observation, under the limits the replay step ran with.
    pub(crate) fn observation(&self) -> Result<Observation> {
        match self {
            Self::Update(update) => Observation::from_imported_update(update),
            Self::Boundary(boundary) => Observation::from_imported_boundary(boundary),
        }
    }
}

/// `ImportContext::from_json`'s charges and checks on a typed context, in
/// its order: the tree and size of its rendered form, its span count, and
/// its validation.
fn import_context(context: &ImportContext, limits: &Limits) -> Result<()> {
    let rendered = context.json();
    tree_budget(&rendered, limits)?;
    rendered.encode_bounded(limits.input_bytes.min(limits.output_bytes))?;
    if context.provenance.len() > limits.spans.min(limits.elements) {
        return Err(Error::limit("bgp_import_spans"));
    }
    context.validate(limits)
}

impl Observation {
    /// The observation of an UPDATE replayed from an MRT or BMP source, built
    /// from its typed parts under the limits it was replayed with.
    ///
    /// It is the observation that [`Observation::from_normalized`] builds from
    /// the update's rendered envelope under those limits, with the same
    /// accept/reject decisions and charges:
    ///
    /// - The tree, input and retention charges are defined over the rendered
    ///   envelope and run on it (`tree_budget` and `encode_bounded` at
    ///   `input_bytes` here, `retained_bytes` in `finish`); so do the import
    ///   context's own tree and size charges, over its rendered form. The
    ///   retained `normalized` value and `observation_sha256` are those of
    ///   the rendered envelope.
    /// - The reader's other limit checks are typed checks in the reader's
    ///   order: the source, record and session labels, the context's span
    ///   count and validation, the route count, the message-closure work
    ///   summed over routes, and per route the message length, the
    ///   occurrence count, the closure's retained size, each raw value's
    ///   size, the alternate-layout MP_REACH/MP_UNREACH re-decode, and for a
    ///   complete identity the LARGE_COMMUNITY count.
    /// - The occurrence inventory's closure over the message (occurrences
    ///   tile the attribute section) is checked on the typed occurrences with
    ///   the reader's errors.
    /// - The reader's other shape, spelling and cross-field checks (labels,
    ///   raw value digests and decoded projections, the semantic identity's
    ///   fingerprint and its agreement with the route attributes) hold by
    ///   construction for a replayed UPDATE. So do its limit checks on the
    ///   decoded projections (AS_PATH re-decode and canonical forms, the
    ///   RFC 6793 recomputation): the replay decoded the same values under the
    ///   same limits. Under tighter limits than the replay's they do not
    ///   (an AS_PATH within the replay's `elements` exceeds a smaller one),
    ///   which is why the limits travel with the update.
    ///
    /// The `imported_observation_matches_its_journalled_envelope` tests check
    /// the two constructions agree over the importer corpus, its mutations
    /// and a sweep of each limit.
    pub(crate) fn from_imported_update(update: &ImportedUpdate) -> Result<Self> {
        let limits = &update.limits;
        limits.validate()?;
        let value = &update.rendered;
        let stats = tree_budget(value, limits)?;
        value.encode_bounded(limits.input_bytes)?;
        let source = &update.source;
        identity_label(&source.source_id)?;
        identity_label(&source.record_id)?;
        if let Some(session) = &source.session {
            identity_label(session)?;
        }
        let context = &update.context;
        import_context(context, limits)?;
        let locator = context
            .partition()
            .json()
            .encode_bounded(limits.input_bytes)?;
        if update.routes.len() > limits.elements {
            return Err(Error::limit("bgp_state_routes"));
        }
        let closure = closure_work(update)?;
        let mut total = 0usize;
        for _ in &update.routes {
            total = add(total, closure, IDENTITY)?;
            if total > limits.work {
                return Err(Error::limit(IDENTITY));
            }
        }
        let mut routes = Vec::new();
        for route in &update.routes {
            routes.push(imported_route(update, route, closure, limits)?);
        }
        let parts = ObservationParts {
            source: source.clone(),
            kind: ObservationKind::Routes,
            routes,
            locator,
            nodes: stats.nodes,
            spans: context.provenance.len(),
        };
        let mut observation = Self::finish(parts, value, limits)?;
        observation.import_context = Some(context.clone());
        Ok(observation)
    }

    /// The observation of a generation boundary an MRT or BMP replay
    /// emitted, built from its typed parts under the limits it was rendered
    /// with.
    ///
    /// It is the observation that [`Observation::from_normalized`] builds from
    /// the boundary's rendered envelope under those limits, with the same
    /// accept/reject decisions and charges. The tree, input and retention
    /// charges run on the rendered envelope, and the import context's on its
    /// rendered form, as in [`Observation::from_imported_update`]. The
    /// reader's other limit checks are typed checks in its order: the source,
    /// record and session labels, the context's span count and validation,
    /// and the boundary's validation against the context. Its shape,
    /// spelling and identity-agreement checks hold by construction: the
    /// envelope's source fields are rendered from the context.
    ///
    /// The `imported_observation_matches_its_journalled_envelope` tests check
    /// the two constructions agree over boundaries from MRT and BMP replays.
    pub(crate) fn from_imported_boundary(imported: &ImportedBoundary) -> Result<Self> {
        let limits = &imported.limits;
        limits.validate()?;
        let value = &imported.rendered;
        let stats = tree_budget(value, limits)?;
        value.encode_bounded(limits.input_bytes)?;
        let context = &imported.context;
        identity_label(&context.source_id)?;
        identity_label(&imported.record_id)?;
        identity_label(&context.session)?;
        import_context(context, limits)?;
        imported.boundary.validate(context, limits)?;
        let locator = context
            .partition()
            .json()
            .encode_bounded(limits.input_bytes)?;
        let parts = ObservationParts {
            source: Source {
                kind: SourceKind::Imported,
                source_id: context.source_id.clone(),
                record_id: imported.record_id.clone(),
                session: Some(context.session.clone()),
                generation: Some(context.generation),
                direction: None,
                observed_at_ns: imported.observed_at_ns,
                peer: context.peer.clone(),
                local: context.local.clone(),
            },
            kind: ObservationKind::Reset,
            routes: Vec::new(),
            locator,
            nodes: stats.nodes,
            spans: context.provenance.len(),
        };
        let mut observation = Self::finish(parts, value, limits)?;
        observation.import_context = Some(context.clone());
        observation.import_boundary = Some(imported.boundary.clone());
        Ok(observation)
    }

    /// The observation of a TABLE_DUMP_V2 RIB entry, built from its typed
    /// parts under the limits it was decoded and rendered with.
    ///
    /// It is the observation that [`Observation::from_normalized`] builds from
    /// the entry's rendered envelope under those limits, with the same
    /// accept/reject decisions and charges. The tree, input and retention
    /// charges run on the rendered envelope, and the import context's on its
    /// rendered form, as in [`Observation::from_imported_update`]. The
    /// reader's other limit checks are typed checks in its order: the source,
    /// record and session labels, the context's span count and validation,
    /// the route count, and for a complete identity the AS_PATH segment and
    /// value counts, the COMMUNITIES count and the LARGE_COMMUNITY count. Its
    /// shape, spelling and cross-field checks (the prefix spelling, the
    /// semantic identity's fingerprint and its agreement with the route
    /// attributes) hold by construction: the route and its identity are
    /// rendered from the same decoded attributes. The identity payload's own
    /// size check is implied by the envelope's.
    ///
    /// The `rib_entry_observation_matches_its_journalled_envelope` tests check
    /// the two constructions agree over a TABLE_DUMP_V2 corpus, its mutations
    /// and a sweep of each limit.
    pub(crate) fn from_imported_rib_entry(entry: &ImportedRibEntry) -> Result<Self> {
        let limits = &entry.limits;
        limits.validate()?;
        let value = &entry.rendered;
        let stats = tree_budget(value, limits)?;
        value.encode_bounded(limits.input_bytes)?;
        let source = &entry.source;
        identity_label(&source.source_id)?;
        identity_label(&source.record_id)?;
        if let Some(session) = &source.session {
            identity_label(session)?;
        }
        let context = &entry.context;
        import_context(context, limits)?;
        let locator = context
            .partition()
            .json()
            .encode_bounded(limits.input_bytes)?;
        // One route.
        if limits.elements == 0 {
            return Err(Error::limit("bgp_state_routes"));
        }
        let prefix = prefix_identity(&entry.prefix)?;
        if entry.identity.complete {
            // The reader's canonical AS_PATH, COMMUNITIES and LARGE_COMMUNITY
            // projections of the identity payload and the route attributes.
            let attributes = &entry.attributes;
            if attributes.as_path.len() > limits.elements
                || attributes
                    .as_path
                    .iter()
                    .any(|segment| segment.values.len() > limits.elements)
                || attributes.communities.len() > limits.elements
                || entry.large_communities.len() > limits.elements
            {
                return Err(Error::limit(IDENTITY));
            }
        }
        let route = RouteObservation {
            prefix,
            path_id: PathId::Absent,
            action: RouteAction::Announce,
            attributes: std::sync::Arc::new(canonical(&rib_entry_attributes(
                &entry.attributes,
                entry.atomic_aggregate,
                &entry.large_communities,
            ))),
            attribute_identity: std::sync::Arc::new(Json::Array(Vec::new())),
            semantic_identity: canonical(&entry.identity.json),
            field_start: 0,
            field_end: 0,
            ambiguous_attributes: !entry.identity.complete,
        };
        let parts = ObservationParts {
            source: source.clone(),
            kind: ObservationKind::Routes,
            routes: vec![route],
            locator,
            nodes: stats.nodes,
            spans: context.provenance.len(),
        };
        let mut observation = Self::finish(parts, value, limits)?;
        observation.import_context = Some(context.clone());
        Ok(observation)
    }
}

/// Length of an occurrence's attribute header (flags, type and length).
fn header(range: &AttributeRange) -> usize {
    if range.flags & 0x10 != 0 {
        4
    } else {
        3
    }
}

/// The reader's per-route message-closure work: the inventory's hex digits
/// (twice the raw bytes) and four units per message byte.
fn closure_work(update: &ImportedUpdate) -> Result<usize> {
    let length = update.message.len();
    let mut bytes = add(
        update.attributes.start,
        length - update.attributes.end,
        IDENTITY,
    )?;
    for range in &update.occurrences {
        bytes = add(bytes, range.end - range.value_start, IDENTITY)?;
    }
    add(
        bytes.checked_mul(2).ok_or_else(|| Error::limit(IDENTITY))?,
        length
            .checked_mul(4)
            .ok_or_else(|| Error::limit(IDENTITY))?,
        IDENTITY,
    )
}

/// The reader's size check on one raw value carried as hex.
fn raw_value(bytes: usize, limits: &Limits) -> Result<()> {
    if bytes > limits.input_bytes.min(limits.retained_bytes)
        || bytes.checked_mul(2).is_none_or(|hex| hex > limits.work)
    {
        return Err(Error::limit(IDENTITY));
    }
    Ok(())
}

/// The reader's message closure: the message prefix, the occurrences and the
/// message suffix rebuild the message.
fn message_closure(update: &ImportedUpdate, closure: usize, limits: &Limits) -> Result<()> {
    let ranges = &update.occurrences;
    if ranges.len() > limits.elements {
        return Err(Error::limit(IDENTITY));
    }
    let length = update.message.len();
    let prefix = update.attributes.start;
    let suffix = length - update.attributes.end;
    let mut wire = add(prefix, suffix, IDENTITY)?;
    for range in ranges {
        wire = add(wire, range.end - range.value_start, IDENTITY)?;
        wire = add(wire, header(range), IDENTITY)?;
    }
    if closure > limits.work
        || length
            .checked_mul(2)
            .is_none_or(|bytes| bytes > limits.retained_bytes)
        || wire != length
    {
        return if wire != length {
            Err(identity_attribute_mismatch(
                "imported message closure inventory length",
            ))
        } else {
            Err(Error::limit(IDENTITY))
        };
    }
    raw_value(prefix, limits)?;
    raw_value(suffix, limits)?;
    let mut at = prefix;
    for range in ranges {
        if range.start != at {
            return Err(identity_attribute_mismatch(
                "imported message closure occurrence start",
            ));
        }
        raw_value(range.end - range.value_start, limits)?;
        if range.value_start != at + header(range) {
            return Err(identity_attribute_mismatch(
                "imported message closure value start",
            ));
        }
        at = range.end;
    }
    if at != update.attributes.end {
        return Err(identity_attribute_mismatch(
            "imported message closure attribute inventory",
        ));
    }
    Ok(())
}

/// The reader's limit checks on the occurrences' decoded values: an MP
/// value is re-decoded under both NLRI layouts.
fn occurrence_values(update: &ImportedUpdate, limits: &Limits) -> Result<()> {
    for range in &update.occurrences {
        if !range.validation.length_valid || !matches!(range.code, 14 | 15) {
            continue;
        }
        // `AttributeRange::value` is the decoded value as retained evidence.
        let known = if range.code == 14 {
            matches!(&range.value, Json::Object(fields) if fields.iter().any(|(k, _)| *k == "next_hop"))
        } else {
            matches!(range.value, Json::Array(_))
        };
        if !known {
            continue;
        }
        let value = &update.message[range.value_start..range.end];
        for add_path in [false, true] {
            match crate::wire::source_mp_value(value, range.code, add_path, limits) {
                Err(error) if error.code == ErrorCode::LimitExceeded => return Err(error),
                _ => {}
            }
        }
    }
    Ok(())
}

fn imported_route(
    update: &ImportedUpdate,
    route: &ImportedRoute,
    closure: usize,
    limits: &Limits,
) -> Result<RouteObservation> {
    let record = &route.record;
    let prefix = prefix_identity(&record.prefix)?;
    let length = update.message.len();
    if length < 19 || length > limits.input_bytes {
        return Err(identity_attribute_mismatch(
            "imported message source extent or digest",
        ));
    }
    message_closure(update, closure, limits)?;
    occurrence_values(update, limits)?;
    let ranges = &update.occurrences;
    if route.identity.complete {
        let large = ranges
            .iter()
            .find(|range| range.code == 32)
            .filter(|range| range.disposition == AttributeDisposition::AcceptEvidenceOnly)
            .and_then(|range| range.large_communities.as_ref())
            .map_or(0, Vec::len);
        if large > limits.elements {
            return Err(Error::limit(IDENTITY));
        }
    }
    let mut ambiguous_attributes =
        record.action == RouteAction::Announce && !route.identity.complete;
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
        attributes: std::sync::Arc::new(render::imported_route_attributes(
            &record.attributes,
            update.atomic_aggregate,
        )),
        attribute_identity: std::sync::Arc::new(Json::Array(identities)),
        semantic_identity: canonical(&route.identity.json),
        field_start: 0,
        field_end: 0,
        ambiguous_attributes,
    })
}

/// Replay walkers shared by the differential tests and the `bgp_mrt` and
/// `bgp_bmp` fuzz targets ([`crate::fuzzing`]): every UPDATE, TABLE_DUMP_V2
/// RIB entry and generation boundary an MRT or BMP input replays to, under
/// `replay` limits. An input that is not a container visits nothing.
#[cfg(any(test, feature = "fuzzing"))]
pub(crate) mod differential {
    use super::{ImportedBoundary, ImportedObservation, ImportedRibEntry, ImportedUpdate};
    use super::{Observation, Result};
    use crate::import::bmp::container::{BmpBatch, BmpLimits, BmpSource};
    use crate::import::bmp::replay as bmp;
    use crate::import::event::Bgp4mpEvent;
    use crate::import::mrt::bgp4mp_replay as mrt;
    use crate::import::mrt::container::{Bgp4mpPayload, MrtBatch, MrtBody, MrtLimits, MrtSource};
    use crate::model::source::{ImportContext, ImportPartition};
    use crate::store::mrt_blob::{
        append_bgp4mp_generation_boundaries, Bgp4mpGenerationBoundaryInput,
    };
    use pcap_evidence_core::depth::Limits;
    use pcap_evidence_core::json::Json;
    use std::collections::BTreeMap;

    /// One imported observation's typed parts.
    #[derive(Clone, Copy)]
    pub(crate) enum Imported<'a> {
        Update(&'a ImportedUpdate),
        Boundary(&'a ImportedBoundary),
        RibEntry(&'a ImportedRibEntry),
    }

    impl Imported<'_> {
        pub(crate) fn kind(self) -> &'static str {
            match self {
                Self::Update(_) => "update",
                Self::Boundary(_) => "boundary",
                Self::RibEntry(_) => "rib_entry",
            }
        }
        pub(crate) fn json(&self) -> &Json {
            match self {
                Self::Update(update) => update.json(),
                Self::Boundary(boundary) => boundary.json(),
                Self::RibEntry(entry) => entry.json(),
            }
        }
        pub(crate) fn limits(&self) -> &Limits {
            match self {
                Self::Update(update) => &update.limits,
                Self::Boundary(boundary) => &boundary.limits,
                Self::RibEntry(entry) => &entry.limits,
            }
        }
        /// The typed construction.
        pub(crate) fn observation(self) -> Result<Observation> {
            match self {
                Self::Update(update) => Observation::from_imported_update(update),
                Self::Boundary(boundary) => Observation::from_imported_boundary(boundary),
                Self::RibEntry(entry) => Observation::from_imported_rib_entry(entry),
            }
        }
    }

    /// The typed construction of `imported` and the journal reader's
    /// construction from its rendered envelope, under the limits it was
    /// replayed with, as their debug forms.
    pub(crate) fn constructions(imported: Imported<'_>) -> (String, String) {
        let typed = imported.observation();
        let journal = Observation::from_normalized(imported.json(), None, imported.limits());
        (format!("{typed:?}"), format!("{journal:?}"))
    }

    /// The generation boundaries an MRT archive emits for `event`, over the
    /// partitions in `contexts`.
    fn mrt_boundaries(
        contexts: &mut BTreeMap<(String, ImportPartition), ImportContext>,
        batch: &MrtBatch,
        index: usize,
        event: &Bgp4mpEvent,
        replay: &Limits,
        visit: &mut dyn FnMut(Imported<'_>),
    ) {
        let _ = append_bgp4mp_generation_boundaries(
            Bgp4mpGenerationBoundaryInput {
                contexts,
                batch,
                record_index: index,
                record: &batch.records[index],
                event,
                limits: replay,
            },
            &mut |boundary| {
                visit(Imported::Boundary(boundary));
                Ok(())
            },
        );
    }

    pub(crate) fn mrt_replay(input: &[u8], replay: &Limits, visit: &mut dyn FnMut(Imported<'_>)) {
        let Ok(batch) = MrtBatch::parse(
            input,
            MrtSource {
                source_id: "imported-source".into(),
                checkpoint_id: "imported-checkpoint".into(),
            },
            &MrtLimits::default(),
        ) else {
            return;
        };
        let mut state = mrt::ReplayState::default();
        // The partitions an archive tracks: those of accepted UPDATEs.
        let mut contexts = BTreeMap::new();
        for (index, record) in batch.records.iter().enumerate() {
            match &record.body {
                MrtBody::Bgp4mp(outer) => match outer.payload {
                    Bgp4mpPayload::State { .. } => {
                        let Ok(event) =
                            mrt::replay_state_record(&batch, index, record, replay, &mut state)
                        else {
                            continue;
                        };
                        mrt_boundaries(&mut contexts, &batch, index, &event, replay, visit);
                    }
                    Bgp4mpPayload::Message(_) => {
                        let Ok(Some(range)) = batch.bgp4mp_message_source_range(index) else {
                            continue;
                        };
                        let Ok(replayed) = mrt::replay_message_record(
                            &batch, index, record, range, replay, &mut state,
                        ) else {
                            continue;
                        };
                        mrt_boundaries(
                            &mut contexts,
                            &batch,
                            index,
                            &replayed.event,
                            replay,
                            visit,
                        );
                        if let Some(update) = &replayed.observation {
                            visit(Imported::Update(update));
                            if Observation::from_imported_update(update).is_ok()
                                && contexts.len() < replay.elements
                            {
                                let context = update.context.clone();
                                contexts.insert(
                                    (context.session.clone(), context.partition()),
                                    context,
                                );
                            }
                        }
                    }
                },
                MrtBody::Rib(rib) => {
                    for entry in 0..rib.entries.len() {
                        if let Ok(Some(entry)) = batch.rib_entry(index, entry, replay) {
                            visit(Imported::RibEntry(&entry));
                        }
                    }
                }
                _ => {
                    let _ = mrt::replay_malformed_record(&batch, index, record, replay, &mut state);
                }
            }
        }
    }

    pub(crate) fn bmp_replay(input: &[u8], replay: &Limits, visit: &mut dyn FnMut(Imported<'_>)) {
        let Ok(batch) = BmpBatch::parse(
            input,
            BmpSource {
                source_id: "imported-source".into(),
                checkpoint_id: "imported-checkpoint".into(),
            },
            &BmpLimits::default(),
        ) else {
            return;
        };
        let mut state = bmp::ReplayState::new(None);
        for index in 0..batch.records.len() {
            let Ok(replayed) = bmp::replay_record(&batch, index, replay, 16, &mut state) else {
                continue;
            };
            for observation in &replayed.observations {
                visit(match observation {
                    ImportedObservation::Update(update) => Imported::Update(update),
                    ImportedObservation::Boundary(boundary) => Imported::Boundary(boundary),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::message_tests::{frame, mutations, open, updates};
    use super::differential::{bmp_replay, constructions, mrt_replay, Imported};
    use crate::import::mrt::container::{MrtBatch, MrtBody, MrtLimits, MrtSource};
    use pcap_evidence_core::depth::Limits;
    use pcap_evidence_core::Result;
    use std::collections::BTreeMap;

    /// Construction outcomes: compared observations per accepted/rejected
    /// field.
    #[derive(Default)]
    struct Tally {
        compared: usize,
        outcomes: BTreeMap<String, usize>,
    }

    impl Tally {
        fn record<T>(&mut self, result: &Result<T>) {
            self.compared += 1;
            let outcome = match result {
                Ok(_) => "accepted".to_string(),
                Err(error) => format!("{:?} {}", error.code, error.field),
            };
            *self.outcomes.entry(outcome).or_default() += 1;
        }

        fn accepted(&self) -> usize {
            self.outcomes.get("accepted").copied().unwrap_or(0)
        }
    }

    /// Tallies per source and observation kind.
    #[derive(Default)]
    struct Tallies(BTreeMap<String, Tally>);

    impl Tallies {
        /// Compare the typed construction of `imported` with the journal
        /// reader's construction from its rendered envelope, both under the
        /// limits it was replayed with.
        fn compare(&mut self, source: &str, imported: Imported<'_>) {
            let (typed_form, journal_form) = constructions(imported);
            assert_eq!(
                typed_form,
                journal_form,
                "{source} {} {:?}: {}",
                imported.kind(),
                imported.limits(),
                imported.json().encode()
            );
            self.0
                .entry(format!("{source} {}", imported.kind()))
                .or_default()
                .record(&imported.observation());
        }

        fn get(&self, key: &str) -> &Tally {
            self.0.get(key).unwrap_or_else(|| panic!("{key}: none"))
        }

        fn report(&self) {
            for (key, tally) in &self.0 {
                eprintln!("{key}: {} compared {:?}", tally.compared, tally.outcomes);
            }
        }
    }

    /// Replay limits tighter than the default, one dimension each.
    fn profiles() -> Vec<Limits> {
        let d = Limits::default;
        vec![
            d(),
            Limits { elements: 8, ..d() },
            Limits {
                work: 1 << 14,
                ..d()
            },
            Limits {
                retained_bytes: 1 << 13,
                ..d()
            },
            Limits {
                input_bytes: 1 << 12,
                ..d()
            },
            Limits { fields: 48, ..d() },
            Limits { spans: 1, ..d() },
            Limits { depth: 6, ..d() },
        ]
    }

    /// An OPEN with BGP identifier `id`.
    fn open_id(asn: u16, four: u32, ipv6: bool, id: [u8; 4]) -> Vec<u8> {
        let mut bytes = open(asn, four, ipv6);
        bytes[24..28].copy_from_slice(&id);
        bytes
    }

    /// One BGP4MP record of `subtype` for peer/local 198.51.100.1/.2.
    fn mrt_record(subtype: u16, tail: &[u8]) -> Vec<u8> {
        let mut body = 65001u32.to_be_bytes().to_vec();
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

    fn mrt_state(old: u16, new: u16) -> Vec<u8> {
        mrt_record(5, &[old.to_be_bytes(), new.to_be_bytes()].concat())
    }

    /// An OPEN without capabilities, with BGP identifier 192.0.2.`id`.
    fn plain_open(asn: u16, id: u8) -> Vec<u8> {
        frame(
            1,
            &[&[4][..], &asn.to_be_bytes(), &[0, 90, 192, 0, 2, id, 0]].concat(),
        )
    }

    /// Replay inputs for one session `prefix`: the corpus in one session, and
    /// each mutation in a session of its own (a malformed UPDATE quarantines
    /// the rest of its session).
    fn sessions(
        prefix: &[Vec<u8>],
        width: usize,
        wrap: impl Fn(usize, &[u8]) -> Vec<u8>,
    ) -> Vec<Vec<u8>> {
        let corpus = updates(width);
        let mutated = mutations(0x2545_f491_4f6c_dd1d ^ width as u64, &corpus, 300);
        let mut inputs = vec![prefix
            .iter()
            .cloned()
            .chain(
                corpus
                    .iter()
                    .enumerate()
                    .map(|(index, message)| wrap(index, message)),
            )
            .collect::<Vec<_>>()
            .concat()];
        for (index, message) in mutated.iter().enumerate() {
            let mut input = prefix.concat();
            input.extend(wrap(index, message));
            inputs.push(input);
        }
        inputs
    }

    /// MRT sessions: unestablished, established with AS4 and IPv6, and
    /// established with two-octet AS numbers.
    fn mrt_inputs() -> Vec<Vec<u8>> {
        let established = |peer: Vec<u8>, local: Vec<u8>| {
            vec![
                mrt_state(1, 2),
                mrt_state(2, 4),
                mrt_record(4, &peer),
                mrt_record(7, &local),
                mrt_state(4, 5),
                mrt_state(5, 6),
            ]
        };
        let mut inputs = Vec::new();
        for (prefix, width) in [
            (Vec::new(), 4),
            (
                established(
                    open_id(0xfde9, 65001, true, [192, 0, 2, 1]),
                    open_id(0xfde8, 65000, true, [192, 0, 2, 2]),
                ),
                4,
            ),
            (established(plain_open(0xfde9, 1), plain_open(0xfde8, 2)), 2),
        ] {
            inputs.extend(sessions(&prefix, width, |index, message| {
                mrt_record(if index % 5 == 4 { 7 } else { 4 }, message)
            }));
        }
        inputs
    }

    fn bmp_frame(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut bytes = vec![3];
        bytes.extend(u32::try_from(body.len() + 6).unwrap().to_be_bytes());
        bytes.push(kind);
        bytes.extend(body);
        bytes
    }

    /// A per-peer header for peer 192.0.2.1, AS 65001, identifier 10.0.0.1.
    fn bmp_peer(flags: u8) -> Vec<u8> {
        let mut bytes = vec![0, flags];
        bytes.extend([0; 20]);
        bytes.extend([192, 0, 2, 1]);
        bytes.extend(65001u32.to_be_bytes());
        bytes.extend([10, 0, 0, 1]);
        bytes.extend([0; 8]);
        bytes
    }

    /// BMP streams: route monitoring without a peer up, and pre- and
    /// post-policy route monitoring after a peer up with AS4 and IPv6.
    fn bmp_inputs() -> Vec<Vec<u8>> {
        let mut peer_up = bmp_peer(0);
        peer_up.extend([0; 12]);
        peer_up.extend([192, 0, 2, 254, 0, 179, 0, 179]);
        peer_up.extend(open_id(0xfde8, 65000, true, [192, 0, 2, 254]));
        // The received OPEN agrees with the per-peer header's AS and identifier.
        peer_up.extend(open_id(0xfde9, 65001, true, [10, 0, 0, 1]));
        let mut inputs = Vec::new();
        for prefix in [Vec::new(), vec![bmp_frame(3, &peer_up)]] {
            inputs.extend(sessions(&prefix, 4, |index, message| {
                let mut body = bmp_peer(if index % 3 == 2 { 0x40 } else { 0 });
                body.extend(message);
                bmp_frame(0, &body)
            }));
        }
        inputs
    }

    /// MRT sessions that reset after carrying UPDATEs: an Established
    /// session dropped to Idle and re-established, a NOTIFICATION, and a
    /// malformed UPDATE after accepted ones (each mutation in a session of
    /// its own).
    fn mrt_boundary_inputs() -> Vec<Vec<u8>> {
        let established = |peer: Vec<u8>, local: Vec<u8>| {
            vec![
                mrt_state(1, 2),
                mrt_state(2, 4),
                mrt_record(4, &peer),
                mrt_record(7, &local),
                mrt_state(4, 5),
                mrt_state(5, 6),
            ]
        };
        let mut inputs = Vec::new();
        for (session, width) in [
            (
                established(
                    open_id(0xfde9, 65001, true, [192, 0, 2, 1]),
                    open_id(0xfde8, 65000, true, [192, 0, 2, 2]),
                ),
                4,
            ),
            (established(plain_open(0xfde9, 1), plain_open(0xfde8, 2)), 2),
        ] {
            let corpus = updates(width);
            let wrap = |index: usize, message: &[u8]| {
                mrt_record(if index % 5 == 4 { 7 } else { 4 }, message)
            };
            let some: Vec<u8> = corpus
                .iter()
                .take(6)
                .enumerate()
                .flat_map(|(i, m)| wrap(i, m))
                .collect();
            let mut input = session.concat();
            input.extend(&some);
            input.extend(mrt_state(6, 1));
            input.extend(session.concat());
            input.extend(&some);
            input.extend(mrt_record(4, &frame(3, &[6, 2])));
            input.extend(session.concat());
            input.extend(&some);
            input.extend(mrt_state(6, 1));
            inputs.push(input);
            let mutated = mutations(0x9e37_79b9_7f4a_7c15 ^ width as u64, &corpus, 100);
            for (index, message) in mutated.iter().enumerate() {
                let mut input = session.concat();
                input.extend(&some);
                input.extend(wrap(index, message));
                input.extend(&some);
                input.extend(mrt_state(6, 1));
                inputs.push(input);
            }
        }
        inputs
    }

    /// BMP streams whose sessions reset after carrying UPDATEs: a repeated
    /// peer up, a peer down and a termination, and a malformed UPDATE after
    /// accepted ones (each mutation in a stream of its own).
    fn bmp_boundary_inputs() -> Vec<Vec<u8>> {
        let mut peer_up = bmp_peer(0);
        peer_up.extend([0; 12]);
        peer_up.extend([192, 0, 2, 254, 0, 179, 0, 179]);
        peer_up.extend(open_id(0xfde8, 65000, true, [192, 0, 2, 254]));
        peer_up.extend(open_id(0xfde9, 65001, true, [10, 0, 0, 1]));
        let peer_up = bmp_frame(3, &peer_up);
        let mut peer_down = bmp_peer(0);
        peer_down.push(4);
        let peer_down = bmp_frame(2, &peer_down);
        let termination = bmp_frame(5, &[0, 1, 0, 2, 0, 0]);
        let corpus = updates(4);
        let wrap = |index: usize, message: &[u8]| {
            let mut body = bmp_peer(if index % 3 == 2 { 0x40 } else { 0 });
            body.extend(message);
            bmp_frame(0, &body)
        };
        let some: Vec<u8> = corpus
            .iter()
            .take(6)
            .enumerate()
            .flat_map(|(i, m)| wrap(i, m))
            .collect();
        let mut input = peer_up.clone();
        input.extend(&some);
        input.extend(&peer_up);
        input.extend(&some);
        input.extend(&peer_down);
        input.extend(&peer_up);
        input.extend(&some);
        input.extend(&termination);
        let mut inputs = vec![input];
        for (index, message) in mutations(0x6a09_e667_f3bc_c908, &corpus, 100)
            .iter()
            .enumerate()
        {
            let mut input = peer_up.clone();
            input.extend(&some);
            input.extend(wrap(index, message));
            input.extend(&some);
            input.extend(&termination);
            inputs.push(input);
        }
        inputs
    }

    /// The typed construction of every UPDATE and generation boundary the
    /// MRT and BMP replays produce, over the importer corpus and its
    /// mutations, is the journal reader's construction from the rendered
    /// envelope: same observation, or same error.
    #[test]
    fn imported_observation_matches_its_journalled_envelope() {
        let mut tallies = Tallies::default();
        let mrt_inputs: Vec<_> = mrt_inputs()
            .into_iter()
            .chain(mrt_boundary_inputs())
            .collect();
        let bmp_inputs: Vec<_> = bmp_inputs()
            .into_iter()
            .chain(bmp_boundary_inputs())
            .collect();
        for limits in profiles() {
            for input in &mrt_inputs {
                mrt_replay(input, &limits, &mut |imported| {
                    tallies.compare("mrt", imported);
                });
            }
            for input in &bmp_inputs {
                bmp_replay(input, &limits, &mut |imported| {
                    tallies.compare("bmp", imported);
                });
            }
        }
        tallies.report();
        for name in ["mrt update", "bmp update"] {
            let tally = tallies.get(name);
            assert!(tally.compared > 500, "{name}: {}", tally.compared);
            assert!(
                tally.accepted() > 0 && tally.accepted() < tally.compared,
                "{name}: {} of {}",
                tally.accepted(),
                tally.compared
            );
        }
        for name in ["mrt boundary", "bmp boundary"] {
            let tally = tallies.get(name);
            assert!(tally.accepted() > 0, "{name}: none accepted");
        }
    }

    /// Limits around each check: every dimension swept from below the
    /// smallest corpus charge to above the largest, in steps of at most a
    /// quarter.
    fn sweep() -> Vec<Limits> {
        let d = Limits::default;
        let mut values = Vec::new();
        let mut value = 1usize;
        while value <= 1 << 21 {
            values.push(value);
            value += (value / 4).max(1);
        }
        let mut sweep = Vec::new();
        for &value in &values {
            sweep.push(Limits { work: value, ..d() });
            sweep.push(Limits {
                retained_bytes: value,
                ..d()
            });
            sweep.push(Limits {
                input_bytes: value,
                ..d()
            });
            sweep.push(Limits {
                output_bytes: value,
                ..d()
            });
            if value <= 4096 {
                sweep.push(Limits {
                    elements: value,
                    ..d()
                });
                sweep.push(Limits {
                    fields: value,
                    ..d()
                });
                sweep.push(Limits {
                    spans: value,
                    ..d()
                });
            }
            if value <= 64 {
                sweep.push(Limits {
                    depth: value,
                    ..d()
                });
            }
        }
        sweep
    }

    /// The unmutated corpus replayed and constructed under a sweep of each
    /// limit: where the replay produces an UPDATE or a generation boundary,
    /// both constructions accept it or refuse it with the same error.
    #[test]
    fn imported_observation_matches_its_journalled_envelope_across_limits() {
        // The first input of each session is the unmutated corpus.
        let inputs: Vec<_> = mrt_inputs()
            .into_iter()
            .step_by(301)
            .chain(mrt_boundary_inputs().into_iter().step_by(101))
            .collect();
        let bmp_inputs: Vec<_> = bmp_inputs()
            .into_iter()
            .step_by(301)
            .chain(bmp_boundary_inputs().into_iter().take(1))
            .collect();
        let mut tallies = Tallies::default();
        for limits in sweep() {
            for input in &inputs {
                mrt_replay(input, &limits, &mut |imported| {
                    tallies.compare("mrt", imported);
                });
            }
            for input in &bmp_inputs {
                bmp_replay(input, &limits, &mut |imported| {
                    tallies.compare("bmp", imported);
                });
            }
        }
        tallies.report();
        for name in ["mrt update", "bmp update"] {
            let tally = tallies.get(name);
            assert!(
                tally.accepted() > 0 && tally.accepted() < tally.compared,
                "{name}: {} of {}",
                tally.accepted(),
                tally.compared
            );
        }
        // A replay that renders a boundary under these limits has already
        // charged what its observation charges, except retention; boundary
        // refusals come from `typed_observation_matches_under_other_limits`.
        for name in ["mrt boundary", "bmp boundary"] {
            assert!(tallies.get(name).accepted() > 0, "{name}: none accepted");
        }
    }

    /// Generation boundaries and RIB entries rendered under the default
    /// limits, each constructed under every swept limit instead: both
    /// constructions accept it or refuse it with the same error. Unlike a
    /// replayed UPDATE's, their typed constructions repeat every limit check
    /// of the reader, so they agree under limits other than the rendering
    /// ones.
    #[test]
    fn typed_observation_matches_under_other_limits() {
        let mut boundaries = Vec::new();
        let mut entries = Vec::new();
        let mut keep = |imported: Imported<'_>| match imported {
            Imported::Boundary(boundary) => boundaries.push(boundary.clone()),
            Imported::RibEntry(entry) => entries.push(entry.clone()),
            Imported::Update(_) => {}
        };
        let limits = Limits::default();
        for input in mrt_boundary_inputs().into_iter().step_by(101) {
            mrt_replay(&input, &limits, &mut keep);
        }
        bmp_replay(&bmp_boundary_inputs()[0], &limits, &mut keep);
        mrt_replay(&rib_inputs()[0], &limits, &mut keep);
        let mut tallies = Tallies::default();
        for limits in sweep() {
            for boundary in &boundaries {
                let boundary = super::ImportedBoundary {
                    limits: limits.clone(),
                    ..boundary.clone()
                };
                tallies.compare("relimited", Imported::Boundary(&boundary));
            }
            for entry in &entries {
                let entry = super::ImportedRibEntry {
                    limits: limits.clone(),
                    ..entry.clone()
                };
                tallies.compare("relimited", Imported::RibEntry(&entry));
            }
        }
        tallies.report();
        for name in ["relimited boundary", "relimited rib_entry"] {
            let tally = tallies.get(name);
            assert!(
                tally.accepted() > 0 && tally.accepted() < tally.compared,
                "{name}: {} of {}",
                tally.accepted(),
                tally.compared
            );
        }
    }

    /// One TABLE_DUMP_V2 record of `subtype`.
    fn table_dump(subtype: u16, body: &[u8]) -> Vec<u8> {
        let mut raw = 1u32.to_be_bytes().to_vec();
        raw.extend(13u16.to_be_bytes());
        raw.extend(subtype.to_be_bytes());
        raw.extend(u32::try_from(body.len()).unwrap().to_be_bytes());
        raw.extend(body);
        raw
    }

    /// A PEER_INDEX_TABLE: an IPv4 peer with a four-octet AS, an IPv6 peer
    /// with a two-octet AS and an IPv6 peer with a four-octet AS.
    fn peer_table() -> Vec<u8> {
        let v6 = |last: u8| {
            let mut address = [0u8; 16];
            address[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
            address[15] = last;
            address
        };
        let mut body = vec![192, 0, 2, 1, 0, 4];
        body.extend(b"view");
        body.extend(3u16.to_be_bytes());
        body.extend([2, 192, 0, 2, 2, 203, 0, 113, 9]);
        body.extend(65551u32.to_be_bytes());
        body.extend([1, 192, 0, 2, 3]);
        body.extend(v6(1));
        body.extend(64500u16.to_be_bytes());
        body.extend([3, 192, 0, 2, 4]);
        body.extend(v6(2));
        body.extend(4_200_000_000u32.to_be_bytes());
        table_dump(1, &body)
    }

    fn attribute(flags: u8, code: u8, value: &[u8]) -> Vec<u8> {
        let mut bytes = vec![flags, code];
        if flags & 0x10 != 0 {
            bytes.extend(u16::try_from(value.len()).unwrap().to_be_bytes());
        } else {
            bytes.push(u8::try_from(value.len()).unwrap());
        }
        bytes.extend(value);
        bytes
    }

    /// AS_PATH segments with four-octet AS numbers (RFC 6396, Section 4.3.4).
    fn as_path(segments: &[(u8, Vec<u32>)]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for (kind, values) in segments {
            bytes.extend([*kind, u8::try_from(values.len()).unwrap()]);
            bytes.extend(values.iter().flat_map(|value| value.to_be_bytes()));
        }
        bytes
    }

    /// RIB entry attribute sections: complete identities, unresolved and
    /// incomplete ones, and entries without a safe semantic subset.
    fn rib_attribute_mixes() -> Vec<Vec<u8>> {
        let origin = attribute(0x40, 1, &[0]);
        let path = attribute(0x40, 2, &as_path(&[(2, vec![65551, 65000])]));
        let next_hop = attribute(0x40, 3, &[192, 0, 2, 9]);
        let communities = |values: &[u32]| {
            let value: Vec<u8> = values.iter().flat_map(|v| v.to_be_bytes()).collect();
            attribute(0xc0, 8, &value)
        };
        let large = |values: &[[u32; 3]]| {
            let value: Vec<u8> = values
                .iter()
                .flatten()
                .flat_map(|v| v.to_be_bytes())
                .collect();
            attribute(0xc0, 32, &value)
        };
        let base = [origin.clone(), path.clone(), next_hop.clone()].concat();
        let long: Vec<u32> = (1..=40).map(|n| 65000 + n).collect();
        let many: Vec<u32> = (0..20).map(|n| 0xfde9_0000 + 19 - n).collect();
        let many_large: Vec<[u32; 3]> = (0..12).map(|n| [65551, 12 - n, n % 3]).collect();
        vec![
            base.clone(),
            [
                base.clone(),
                attribute(0x80, 4, &100u32.to_be_bytes()),
                attribute(0x40, 6, &[]),
                communities(&[0xfde9_0002, 0xfde9_0001, 0xfde9_0002]),
                large(&[[65551, 2, 1], [65551, 1, 1], [65551, 2, 1]]),
            ]
            .concat(),
            [
                origin.clone(),
                attribute(
                    0x40,
                    2,
                    &as_path(&[
                        (3, vec![65010]),
                        (4, vec![65012, 65011]),
                        (2, vec![65551]),
                        (1, vec![65003, 65002, 65003]),
                    ]),
                ),
                next_hop.clone(),
            ]
            .concat(),
            [
                base.clone(),
                attribute(0x40, 5, &200u32.to_be_bytes()),
                attribute(0x80, 9, &[10, 0, 0, 1]),
                attribute(0x80, 10, &[10, 0, 0, 2, 10, 0, 0, 3]),
            ]
            .concat(),
            [
                base.clone(),
                attribute(0xe0, 8, &0xfde9_0001u32.to_be_bytes()),
            ]
            .concat(),
            [origin.clone(), path.clone()].concat(),
            [path.clone(), next_hop.clone()].concat(),
            [
                origin.clone(),
                attribute(0x50, 2, &as_path(&[(2, long)])),
                next_hop.clone(),
                communities(&many),
                large(&many_large),
            ]
            .concat(),
            [base.clone(), attribute(0x40, 1, &[2])].concat(),
            Vec::new(),
            [base.clone(), attribute(0xc0, 16, &[0, 2, 0, 0, 0, 1, 0, 1])].concat(),
            [
                origin,
                path,
                attribute(
                    0x80,
                    14,
                    &[16, 0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                ),
            ]
            .concat(),
        ]
    }

    /// TABLE_DUMP_V2 RIB subtypes with a prefix each: IPv4 unicast (a /24
    /// and the default route), IPv4 multicast, IPv6 unicast and IPv6
    /// multicast.
    fn rib_families() -> Vec<(u16, u8, Vec<u8>)> {
        vec![
            (2, 24, vec![203, 0, 113]),
            (2, 0, Vec::new()),
            (3, 8, vec![10]),
            (4, 32, vec![0x20, 0x01, 0x0d, 0xb8]),
            (5, 48, vec![0x20, 0x01, 0x0d, 0xb8, 0, 1]),
        ]
    }

    /// One RIB record: entries for peers 0, 1 and 2 with `attributes` each.
    fn rib_record(family: &(u16, u8, Vec<u8>), sequence: u32, attributes: [&[u8]; 3]) -> Vec<u8> {
        let (subtype, length, prefix) = family;
        let mut body = sequence.to_be_bytes().to_vec();
        body.push(*length);
        body.extend(prefix);
        body.extend(3u16.to_be_bytes());
        for (peer, attributes) in (0u16..).zip(attributes) {
            body.extend(peer.to_be_bytes());
            body.extend(1_700_000_000u32.to_be_bytes());
            body.extend(u16::try_from(attributes.len()).unwrap().to_be_bytes());
            body.extend(attributes);
        }
        table_dump(*subtype, &body)
    }

    /// TABLE_DUMP_V2 inputs: every family with every attribute mix (rotated
    /// across the three peers) in one archive, then seeded mutations of one
    /// entry's attribute bytes, each in an archive of its own.
    fn rib_inputs() -> Vec<Vec<u8>> {
        let mixes = rib_attribute_mixes();
        let families = rib_families();
        let mut corpus = peer_table();
        let mut sequence = 0;
        for family in &families {
            for index in 0..mixes.len() {
                let mix = |offset: usize| mixes[(index + offset) % mixes.len()].as_slice();
                corpus.extend(rib_record(family, sequence, [mix(0), mix(1), mix(2)]));
                sequence += 1;
            }
        }
        let mut inputs = vec![corpus];
        let mut x = 0x3c6e_f372_fe94_f82bu64;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        while inputs.len() < 401 {
            let mut attributes = mixes[next() as usize % mixes.len()].clone();
            if attributes.is_empty() {
                continue;
            }
            for _ in 0..1 + next() % 3 {
                let at = next() as usize % attributes.len();
                attributes[at] = match next() % 4 {
                    0 => 0,
                    1 => 0xff,
                    2 => attributes[at] ^ (1 << (next() % 8)),
                    _ => next() as u8,
                };
            }
            let family = &families[next() as usize % families.len()];
            let base = &mixes[0];
            let mut input = peer_table();
            input.extend(rib_record(family, 0, [&attributes, base, &attributes]));
            inputs.push(input);
        }
        inputs
    }

    /// Every RIB entry of `input`'s RIB records, as a parsed batch and its
    /// record and entry indices.
    fn rib_entries(input: &[u8], visit: &mut dyn FnMut(&MrtBatch, usize, usize)) {
        let Ok(batch) = MrtBatch::parse(
            input,
            MrtSource {
                source_id: "imported-source".into(),
                checkpoint_id: "imported-checkpoint".into(),
            },
            &MrtLimits::default(),
        ) else {
            return;
        };
        for (index, record) in batch.records.iter().enumerate() {
            if let MrtBody::Rib(rib) = &record.body {
                for entry in 0..rib.entries.len() {
                    visit(&batch, index, entry);
                }
            }
        }
    }

    /// The typed construction of every TABLE_DUMP_V2 RIB entry, over the
    /// RIB corpus and its mutations, is the journal reader's construction
    /// from the rendered envelope: same observation, or same error.
    #[test]
    fn rib_entry_observation_matches_its_journalled_envelope() {
        let mut tallies = Tallies::default();
        let inputs = rib_inputs();
        for limits in profiles() {
            for input in &inputs {
                mrt_replay(input, &limits, &mut |imported| {
                    tallies.compare("mrt", imported);
                });
            }
        }
        tallies.report();
        let tally = tallies.get("mrt rib_entry");
        assert!(tally.compared > 1000, "{}", tally.compared);
        // Each profile refuses entries while rendering them (see
        // `rib_entry_renders_the_patched_envelope`); refusals of a rendered
        // entry come from the sweeps.
        assert!(tally.accepted() > 0, "none accepted");
    }

    /// The unmutated RIB corpus under a sweep of each limit: where an entry
    /// renders, both constructions accept it or refuse it with the same
    /// error.
    #[test]
    fn rib_entry_observation_matches_its_journalled_envelope_across_limits() {
        let input = &rib_inputs()[0];
        let mut tallies = Tallies::default();
        for limits in sweep() {
            mrt_replay(input, &limits, &mut |imported| {
                tallies.compare("mrt", imported);
            });
        }
        tallies.report();
        let tally = tallies.get("mrt rib_entry");
        assert!(
            tally.accepted() > 0 && tally.accepted() < tally.compared,
            "{} of {}",
            tally.accepted(),
            tally.compared
        );
    }

    /// Rendering a RIB entry once renders the envelope the patched
    /// normalization rendered, under the same accept/reject decisions: over
    /// the RIB corpus, its mutations and the limit profiles, and the
    /// unmutated corpus under the limit sweep.
    #[test]
    fn rib_entry_renders_the_patched_envelope() {
        let inputs = rib_inputs();
        let mut runs: Vec<(Limits, &[u8])> = Vec::new();
        for limits in profiles() {
            runs.extend(
                inputs
                    .iter()
                    .map(|input| (limits.clone(), input.as_slice())),
            );
        }
        runs.extend(
            sweep()
                .into_iter()
                .map(|limits| (limits, inputs[0].as_slice())),
        );
        let mut outcomes = BTreeMap::<String, usize>::new();
        for (limits, input) in &runs {
            rib_entries(input, &mut |batch, record, entry| {
                let once = batch.normalize_rib_entry(record, entry, limits);
                let patched = batch.legacy_normalize_rib_entry(record, entry, limits);
                let outcome = match (&once, &patched) {
                    (Ok(Some(once)), Ok(Some(patched))) => {
                        assert_eq!(once.encode(), patched.encode(), "{limits:?}");
                        "rendered".to_string()
                    }
                    (Ok(None), Ok(None)) => "unsupported".to_string(),
                    (Err(once), Err(patched)) => {
                        if (once.code, once.field) == (patched.code, patched.field) {
                            format!("rejected {:?} {}", once.code, once.field)
                        } else {
                            format!(
                                "rejected {:?} {} (patched {:?} {})",
                                once.code, once.field, patched.code, patched.field
                            )
                        }
                    }
                    _ => panic!(
                        "{limits:?}: once {:?}, patched {:?}",
                        once.as_ref()
                            .map(|json| json.as_ref().map(|json| json.encode())),
                        patched
                            .as_ref()
                            .map(|json| json.as_ref().map(|json| json.encode()))
                    ),
                };
                *outcomes.entry(outcome).or_default() += 1;
            });
        }
        eprintln!("rib entries: {outcomes:?}");
        assert!(outcomes.get("rendered").copied().unwrap_or(0) > 500);
        assert!(outcomes.get("unsupported").copied().unwrap_or(0) > 0);
    }
}
