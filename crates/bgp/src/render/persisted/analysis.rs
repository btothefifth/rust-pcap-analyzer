//! The source-occurrence analysis documents of a verified store: caller
//! expectations and source-ordered changes.
use crate::persisted::analysis::{
    Change, ExpectationEvaluation, ExpectationProfile, ExpectedPresence, NativeScope,
    ScopeInventory, SelectorAvailability, SourceItem, CHANGES_SCHEMA, EXPECTATION_RESULT_SCHEMA,
};
use crate::persisted::{clock_json, observation_clock, VerifiedStore};
use crate::render::claims;
use crate::rib::adj_rib_in::PathId;
use crate::rib::legacy::candidate_state::{Observation, ObservationKind};
use crate::session::observer::PartitionKind;
use crate::wire as bgp;
use pcap_evidence_core::json::{Integer, Json};
use pcap_evidence_core::sha256;

impl NativeScope {
    pub(crate) fn json(&self) -> Json {
        Json::object([
            ("source_id", self.source.source_id.clone().into()),
            ("partition_id", self.source.partition_id.clone().into()),
            (
                "source_kind",
                if self.source.kind == PartitionKind::Captured {
                    "captured"
                } else {
                    "imported"
                }
                .into(),
            ),
            (
                "session",
                self.session.clone().map_or(Json::Null, Json::from),
            ),
            ("generation", self.generation.map_or(Json::Null, Json::int)),
            ("direction", self.direction.map_or(Json::Null, Json::from)),
            ("peer", self.peer.clone().map_or(Json::Null, Json::from)),
            (
                "checkpoint_id",
                self.checkpoint.clone().map_or(Json::Null, Json::from),
            ),
            (
                "captured_lifecycle",
                self.lifecycle.map_or(Json::Null, Json::int),
            ),
        ])
    }
}

/// The reference to one verified observation that expectation and change
/// witnesses cite.
fn observation_reference(store: &VerifiedStore, index: usize) -> Json {
    let o = &store.observations[index];
    let c = store.captured_observation_evidence().get(index);
    Json::object([
        ("observation_index", index.json()),
        ("source_occurrence_id", store.occurrence_id(index).into()),
        ("record_id", o.source().record_id.clone().into()),
        (
            "normalized_observation_sha256",
            sha256::hex(&o.sha256()).into(),
        ),
        (
            "source_record_index",
            c.map_or(Json::Null, |c| c.source_record_index.json()),
        ),
        (
            "journal_record_sha256",
            c.map_or(Json::Null, |c| sha256::hex(&c.journal_record_sha256).into()),
        ),
        (
            "source_start",
            c.map_or(Json::Null, |c| c.source_start.json()),
        ),
        ("source_end", c.map_or(Json::Null, |c| c.source_end.json())),
        ("clock", clock_json(&observation_clock(o, &store.namespace))),
        (
            "observed_at_ns",
            o.source()
                .observed_at_ns
                .map_or(Json::Null, |n| n.to_string().into()),
        ),
        (
            "import_context",
            o.import_context().map_or(Json::Null, |c| c.json()),
        ),
    ])
}
fn event_kind(o: &Observation) -> &'static str {
    match o.kind() {
        ObservationKind::Routes if o.routes().is_empty() => "route_control_or_end_of_rib",
        ObservationKind::Routes => "routes",
        ObservationKind::Open => "open",
        ObservationKind::Notification => "notification",
        ObservationKind::Keepalive => "keepalive",
        ObservationKind::RouteRefresh => "route_refresh",
        ObservationKind::Reset => "reset",
    }
}

/// The `pcap-evidence.bgp.expectations.v3` document; `full` adds the
/// witnesses' evidence.
pub(crate) fn expectation_document(
    store: &VerifiedStore,
    profile: &ExpectationProfile,
    results: &[ExpectationEvaluation],
    full: bool,
) -> Json {
    claims::object!([
        ("schema", EXPECTATION_RESULT_SCHEMA.into()),
        ("store", store.reference()),
        ("profile_sha256", profile.profile_sha256.clone().into()),
        ("profile_schema", profile.schema.into()),
        ("caller_provenance", profile.provenance.clone().into()),
        ("time_basis", "source_occurrence_order".into()),
        ("coverage_declaration", profile.coverage.name().into()),
        ("verified_source_coverage", "unknown".into()),
        (
            "expectation_semantics",
            "existence_of_matching_announced_occurrence_in_exact_scope".into(),
        ),
        (
            "results",
            Json::array(profile.expectations.iter().zip(results).map(|(e, r)| {
                Json::object([
                    ("id", e.id.clone().into()),
                    ("caller_expectation_row", e.declaration.clone().into()),
                    (
                        "expected",
                        if e.presence == ExpectedPresence::Present {
                            "present"
                        } else {
                            "absent"
                        }
                        .into(),
                    ),
                    ("status", r.status.into()),
                    ("reason", r.reason.into()),
                    ("scoped_observations", r.scoped_observations.json()),
                    ("complete_selector_mismatches", r.mismatches.json()),
                    (
                        "scope",
                        Json::object([
                            (
                                "source_id",
                                e.query.source.clone().map_or(Json::Null, Json::from),
                            ),
                            (
                                "partition_id",
                                e.query.partition.clone().map_or(Json::Null, Json::from),
                            ),
                            (
                                "session",
                                e.query.session.clone().map_or(Json::Null, Json::from),
                            ),
                            (
                                "generation",
                                e.query.generation.map_or(Json::Null, Json::int),
                            ),
                            ("direction", e.direction.map_or(Json::Null, Json::from)),
                            ("peer", e.peer.clone().map_or(Json::Null, Json::from)),
                            (
                                "checkpoint_id",
                                e.checkpoint.clone().map_or(Json::Null, Json::from),
                            ),
                            (
                                "captured_lifecycle",
                                e.lifecycle.map_or(Json::Null, Json::int),
                            ),
                            ("afi", e.query.afi.map_or(Json::Null, Json::from)),
                            ("safi", e.query.safi.map_or(Json::Null, Json::from)),
                            (
                                "prefix",
                                e.query.prefix.clone().map_or(Json::Null, Json::from),
                            ),
                            (
                                "path_id",
                                match e.query.path_id {
                                    Some(Some(PathId::Absent)) => Json::Null,
                                    Some(Some(PathId::Present(n))) => n.into(),
                                    _ => "unknown".into(),
                                },
                            ),
                        ]),
                    ),
                    (
                        "witnesses",
                        Json::array(
                            r.matched
                                .iter()
                                .map(|&(oi, ri)| expectation_witness(store, oi, Some(ri), full)),
                        ),
                    ),
                    (
                        "uncertain_witnesses",
                        Json::array(
                            r.uncertain
                                .iter()
                                .map(|&(oi, ri)| expectation_witness(store, oi, ri, full)),
                        ),
                    ),
                    (
                        "boundary_witnesses",
                        Json::array(
                            r.boundary_witnesses
                                .iter()
                                .map(|&ei| store.captured_source_events()[ei].json()),
                        ),
                    ),
                    (
                        "imported_boundary_witnesses",
                        Json::array(
                            r.imported_boundary_witnesses
                                .iter()
                                .map(|&ei| store.imported_source_events()[ei].reference.clone()),
                        ),
                    ),
                ])
            })),
        ),
        ..claims::EXPECTATIONS,
    ])
}
fn expectation_witness(store: &VerifiedStore, oi: usize, ri: Option<usize>, full: bool) -> Json {
    Json::object([
        ("reference", observation_reference(store, oi)),
        ("route_index", ri.map_or(Json::Null, Json::int)),
        (
            "evidence",
            if full {
                ri.map_or_else(
                    || store.observations[oi].normalized().clone(),
                    |ri| {
                        store.observations[oi].routes()[ri]
                            .semantic_identity()
                            .clone()
                    },
                )
            } else {
                Json::Null
            },
        ),
    ])
}

/// The `pcap-evidence.bgp.changes.v3` document; `full` adds the observations
/// and attribute identities.
pub(crate) fn changes_document(
    store: &VerifiedStore,
    inventory: &ScopeInventory,
    changes: &[Change],
    availability: &[SelectorAvailability],
    full: bool,
) -> Json {
    claims::object!([
        ("schema", CHANGES_SCHEMA.into()),
        ("store", store.reference()),
        (
            "selector_coverage",
            Json::object([
                ("coverage_scope", "selector_fields".into()),
                ("source_coverage", "unknown".into()),
                ("uncertain_occurrences", availability.len().json()),
                (
                    "witnesses",
                    Json::array(availability.iter().map(|a| {
                        Json::object([
                            (
                                "reference",
                                observation_reference(store, a.observation_index),
                            ),
                            ("route_index", a.route_index.json()),
                            ("match_disposition", a.match_disposition.into()),
                            (
                                "unavailable_fields",
                                Json::array(a.causes.iter().map(|s| (*s).into())),
                            ),
                        ])
                    })),
                ),
            ]),
        ),
        ("order", "verified_source_record_occurrence_order".into()),
        (
            "checkpoint_semantics",
            "independent_native_partitions_no_state_concatenation".into(),
        ),
        (
            "events",
            Json::array(changes.iter().enumerate().map(|(ordinal, c)| match c.item {
                SourceItem::Observation(oi) => {
                    let o = &store.observations[oi];
                    Json::object([
                        ("ordinal", ordinal.json()),
                        (
                            "kind",
                            c.route_index
                                .map_or(
                                    if o.kind() == ObservationKind::Routes {
                                        match &c.eor {
                                            Some(f) if !f.is_empty() => "end_of_rib",
                                            Some(_) => "route_control",
                                            None => "route_control_eor_unresolved",
                                        }
                                    } else {
                                        event_kind(o)
                                    },
                                    |ri| {
                                        if o.routes()[ri].action() == bgp::RouteAction::Announce {
                                            "announce"
                                        } else {
                                            "withdraw"
                                        }
                                    },
                                )
                                .into(),
                        ),
                        ("difference", c.difference.into()),
                        ("selector_disposition", c.selector.into()),
                        (
                            "end_of_rib_families",
                            c.eor.as_ref().map_or(Json::Null, |f| {
                                Json::array(f.iter().map(|f| {
                                    Json::object([("afi", f.afi.into()), ("safi", f.safi.into())])
                                }))
                            }),
                        ),
                        ("native_scope", inventory.scope(oi).json()),
                        ("reference", observation_reference(store, oi)),
                        ("route_index", c.route_index.map_or(Json::Null, Json::int)),
                        (
                            "normalized_observation",
                            if full {
                                o.normalized().clone()
                            } else {
                                Json::Null
                            },
                        ),
                        (
                            "before_reference",
                            c.before.map_or(Json::Null, |(bo, br)| {
                                Json::object([
                                    ("observation", observation_reference(store, bo)),
                                    ("route_index", br.json()),
                                ])
                            }),
                        ),
                        (
                            "before_attributes",
                            if full {
                                c.before.map_or(Json::Null, |(bo, br)| {
                                    store.observations[bo].routes()[br]
                                        .attribute_identity()
                                        .clone()
                                })
                            } else {
                                Json::Null
                            },
                        ),
                        (
                            "after_attributes",
                            if full {
                                c.route_index.map_or(Json::Null, |ri| {
                                    o.routes()[ri].attribute_identity().clone()
                                })
                            } else {
                                Json::Null
                            },
                        ),
                        (
                            "difference_semantics",
                            "complete_validated_attribute_identity_only".into(),
                        ),
                    ])
                }
                SourceItem::CapturedBoundary(ei) => Json::object([
                    ("ordinal", ordinal.json()),
                    (
                        "kind",
                        store.captured_source_events()[ei].kind.name().into()
                    ),
                    ("difference", c.difference.into()),
                    ("native_partition_id", store.namespace.clone().into()),
                    ("reference", store.captured_source_events()[ei].json()),
                ]),
                SourceItem::ImportedBoundary(ei) => {
                    let e = &store.imported_source_events()[ei];
                    Json::object([
                        ("ordinal", ordinal.json()),
                        ("kind", format!("{:?}", e.kind).into()),
                        ("source_record_index", e.source_record_index.json()),
                        ("difference", c.difference.into()),
                        ("reference", e.reference.clone()),
                        ("source_id", e.source_id.clone().into()),
                        ("checkpoint_id", e.checkpoint_id.clone().into()),
                        (
                            "native_effect_classification",
                            if e.native_continuity.iter().any(|effect| effect.is_reset())
                                && e.native_continuity.iter().any(|effect| !effect.is_reset())
                            {
                                "applied_native_reset_and_gap"
                            } else if e.native_continuity.iter().any(|effect| effect.is_reset()) {
                                "applied_native_reset"
                            } else if !e.native_continuity.is_empty() {
                                "applied_native_gap"
                            } else {
                                "no_applied_native_effect"
                            }
                            .into(),
                        ),
                        (
                            "native_continuity",
                            Json::array(e.native_continuity.iter().map(|effect| effect.json())),
                        ),
                        (
                            "import_context",
                            e.context.as_ref().map_or(Json::Null, |c| c.json()),
                        ),
                        (
                            "continuity_cuts",
                            Json::array(e.continuity_cuts.iter().map(|cut| {
                                Json::object([
                                    ("context", cut.context.json()),
                                    ("record_id", cut.record_id.clone().into()),
                                    ("reason", cut.reason.clone().into()),
                                ])
                            })),
                        ),
                    ])
                }
            })),
        ),
        ..claims::CHANGES,
    ])
}
