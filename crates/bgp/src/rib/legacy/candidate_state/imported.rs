//! The observation of a BGP4MP or BMP UPDATE replayed in this process, built
//! from its typed parts instead of being read back from its rendered
//! `route-evidence.v1` envelope.
use super::journal::{identity_attribute_mismatch, identity_label};
use super::{
    prefix_identity, Observation, ObservationKind, ObservationParts, RouteObservation, RoutePathId,
    Source,
};
use crate::budget::tree_budget;
use crate::model::attrs::AttributeRange;
use crate::model::source::ImportContext;
use crate::model::status::{AttributeDisposition, Interpretation};
use crate::render::candidate_state_v1 as render;
use crate::render::semantic_identity::RenderedIdentity;
use crate::util::{canonical_json as canonical, checked_add as add};
use crate::wire::{RouteAction, RouteRecord};
use pcap_evidence_core::depth::Limits;
use pcap_evidence_core::{json::Json, Error, ErrorCode, Result};
use std::collections::BTreeSet;
use std::ops::Range;

const IDENTITY: &str = "bgp_state_semantic_identity";

/// A replayed BGP4MP or BMP UPDATE: its rendered `route-evidence.v1`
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
    /// The rendered `route-evidence.v1` envelope.
    pub(crate) fn json(&self) -> &Json {
        &self.rendered
    }
    /// The envelope alone, dropping the typed parts.
    pub(crate) fn into_json(self) -> Json {
        self.rendered
    }
}

/// An observation a replay step produced: a replayed UPDATE, or a generation
/// boundary rendered by `import::context::normalize_boundary`, with the limits
/// the step ran under.
pub(crate) enum ImportedObservation {
    Update(Box<ImportedUpdate>),
    Boundary(Json, Limits),
}

impl ImportedObservation {
    /// The rendered `route-evidence.v1` envelope.
    pub(crate) fn json(&self) -> &Json {
        match self {
            Self::Update(update) => update.json(),
            Self::Boundary(boundary, _) => boundary,
        }
    }

    /// The observation, under the limits the replay step ran with.
    pub(crate) fn observation(&self) -> Result<Observation> {
        match self {
            Self::Update(update) => Observation::from_imported_update(update),
            Self::Boundary(boundary, limits) => {
                Observation::from_normalized(boundary, None, limits)
            }
        }
    }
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
        // `ImportContext::from_json`'s charges and checks, in its order.
        let rendered_context = context.json();
        tree_budget(&rendered_context, limits)?;
        rendered_context.encode_bounded(limits.input_bytes.min(limits.output_bytes))?;
        if context.provenance.len() > limits.spans.min(limits.elements) {
            return Err(Error::limit("bgp_import_spans"));
        }
        context.validate(limits)?;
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
        path_id: record
            .path_id
            .map_or(RoutePathId::Absent, RoutePathId::Present),
        action: record.action,
        attributes: render::imported_route_attributes(&record.attributes, update.atomic_aggregate),
        attribute_identity: Json::Array(identities),
        semantic_identity: canonical(&route.identity.json),
        field_start: 0,
        field_end: 0,
        ambiguous_attributes,
    })
}

/// Replay walkers shared by the differential tests and the `bgp_mrt` and
/// `bgp_bmp` fuzz targets ([`crate::fuzzing`]): every UPDATE an MRT or BMP
/// input replays to, under `replay` limits. An input that is not a container
/// visits nothing.
#[cfg(any(test, feature = "fuzzing"))]
pub(crate) mod differential {
    use super::{ImportedObservation, ImportedUpdate, Observation};
    use crate::import::bmp::container::{BmpBatch, BmpLimits, BmpSource};
    use crate::import::bmp::replay as bmp;
    use crate::import::mrt::bgp4mp_replay as mrt;
    use crate::import::mrt::container::{Bgp4mpPayload, MrtBatch, MrtBody, MrtLimits, MrtSource};
    use pcap_evidence_core::depth::Limits;

    /// The typed construction of `update` and the journal reader's
    /// construction from its rendered envelope, under the update's own replay
    /// limits, as their debug forms.
    pub(crate) fn constructions(update: &ImportedUpdate) -> (String, String) {
        let typed = Observation::from_imported_update(update);
        let journal = Observation::from_normalized(update.json(), None, &update.limits);
        (format!("{typed:?}"), format!("{journal:?}"))
    }

    pub(crate) fn mrt_replay(
        input: &[u8],
        replay: &Limits,
        visit: &mut dyn FnMut(&ImportedUpdate),
    ) {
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
        for (index, record) in batch.records.iter().enumerate() {
            match &record.body {
                MrtBody::Bgp4mp(outer) => match outer.payload {
                    Bgp4mpPayload::State { .. } => {
                        let _ = mrt::replay_state_record(&batch, index, record, replay, &mut state);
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
                        if let Some(update) = &replayed.observation {
                            visit(update);
                        }
                    }
                },
                _ => {
                    let _ = mrt::replay_malformed_record(&batch, index, record, replay, &mut state);
                }
            }
        }
    }

    pub(crate) fn bmp_replay(
        input: &[u8],
        replay: &Limits,
        visit: &mut dyn FnMut(&ImportedUpdate),
    ) {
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
                if let ImportedObservation::Update(update) = observation {
                    visit(update);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::message_tests::{frame, mutations, open, updates};
    use super::differential::{bmp_replay, constructions, mrt_replay};
    use super::{ImportedUpdate, Observation};
    use pcap_evidence_core::depth::Limits;
    use std::collections::BTreeMap;

    /// Construction outcomes: compared updates per accepted/rejected field.
    #[derive(Default)]
    struct Tally {
        compared: usize,
        outcomes: BTreeMap<String, usize>,
    }

    impl Tally {
        /// Compare the typed construction of `update` with the journal
        /// reader's construction from its rendered envelope, both under the
        /// limits the update was replayed with.
        fn compare(&mut self, update: &ImportedUpdate) {
            let limits = &update.limits;
            let (typed_form, journal_form) = constructions(update);
            assert_eq!(
                typed_form,
                journal_form,
                "{limits:?}: {}",
                update.json().encode()
            );
            let typed = Observation::from_imported_update(update);
            self.compared += 1;
            let outcome = match &typed {
                Ok(_) => "accepted".to_string(),
                Err(error) => format!("{:?} {}", error.code, error.field),
            };
            *self.outcomes.entry(outcome).or_default() += 1;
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

    /// The typed construction of every UPDATE the MRT and BMP replays
    /// produce, over the importer corpus and its mutations, is the journal
    /// reader's construction from the rendered envelope: same observation,
    /// or same error.
    #[test]
    fn imported_observation_matches_its_journalled_envelope() {
        let mut mrt_tally = Tally::default();
        let mut bmp_tally = Tally::default();
        let (mrt_inputs, bmp_inputs) = (mrt_inputs(), bmp_inputs());
        for limits in profiles() {
            for input in &mrt_inputs {
                mrt_replay(input, &limits, &mut |update| mrt_tally.compare(update));
            }
            for input in &bmp_inputs {
                bmp_replay(input, &limits, &mut |update| bmp_tally.compare(update));
            }
        }
        for (name, tally) in [("mrt", &mrt_tally), ("bmp", &bmp_tally)] {
            eprintln!("{name}: {} compared {:?}", tally.compared, tally.outcomes);
            let accepted = tally.outcomes.get("accepted").copied().unwrap_or(0);
            // Replay rejects an UPDATE with a malformed final attribute envelope
            // before either construction, so those mutations are not compared.
            assert!(tally.compared > 400, "{name}: {}", tally.compared);
            assert!(
                accepted > 0 && accepted < tally.compared,
                "{name}: {accepted} of {}",
                tally.compared
            );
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
    /// limit: where the replay produces an UPDATE, both constructions accept
    /// it or refuse it with the same error.
    #[test]
    fn imported_observation_matches_its_journalled_envelope_across_limits() {
        // The first input of each session is the unmutated corpus.
        let inputs: Vec<_> = mrt_inputs().into_iter().step_by(301).collect();
        let bmp_inputs: Vec<_> = bmp_inputs().into_iter().step_by(301).collect();
        let mut tally = Tally::default();
        for limits in sweep() {
            for input in &inputs {
                mrt_replay(input, &limits, &mut |update| tally.compare(update));
            }
            for input in &bmp_inputs {
                bmp_replay(input, &limits, &mut |update| tally.compare(update));
            }
        }
        eprintln!("{} compared {:?}", tally.compared, tally.outcomes);
        let accepted = tally.outcomes.get("accepted").copied().unwrap_or(0);
        assert!(
            accepted > 0 && accepted < tally.compared,
            "{accepted} of {}",
            tally.compared
        );
    }
}
