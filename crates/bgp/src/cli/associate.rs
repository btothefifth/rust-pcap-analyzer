//! `bgp associate STORE --with-store STORE --comparison-namespace ID
//! --clock-policy same-clock|ignore [--clock-basis BASIS] --output NEW_FILE`:
//! associate the route evidence of two loaded stores.
use super::stored::{Loaded, StoreArgs};
use crate::analysis::association::{
    ClockRelation, DimensionRule, DirectionRule, MissingClockHandling, Policy, SpatialRule,
    TimePolicy, WindowSemantics,
};
use crate::persisted::VerifiedStore;
use crate::store::mrt_blob::MrtReplayOptions;
use pcap_evidence_core::Result;

pub(super) fn encode(loaded: &Loaded, args: &StoreArgs) -> Result<String> {
    let usage = args.usage;
    let time = match args.clock_policy.as_deref().ok_or_else(usage)? {
        "same-clock" if args.clock_basis.is_none() => TimePolicy::Window {
            max_distance_ns: 0,
            clocks: ClockRelation::SamePolicyAndId,
            missing: MissingClockHandling::Unresolved,
            semantics: WindowSemantics::AllReportedBounds,
        },
        "ignore" => TimePolicy::Ignore {
            reason: args
                .clock_basis
                .clone()
                .filter(|v| !v.trim().is_empty())
                .ok_or_else(usage)?,
        },
        _ => return Err(usage()),
    };
    let other = VerifiedStore::load(
        args.other_store.as_ref().ok_or_else(usage)?,
        args.maximum,
        loaded.mrt_limits.clone(),
        loaded.load_limits.clone(),
        MrtReplayOptions {
            peer_relationship: args.other_peer_relationship,
            session_context: args.other_session_context.unwrap_or_default(),
            ..MrtReplayOptions::default()
        },
    )?;
    let namespace = args.namespace.as_deref().ok_or_else(usage)?;
    let policy = Policy {
        policy_id: "persisted-route-evidence-association-v1".into(),
        session: DimensionRule::Ignore,
        generation: DimensionRule::Ignore,
        flow: DimensionRule::Ignore,
        direction: DirectionRule::Ignore,
        spatial: SpatialRule::EqualPrefix,
        time,
    };
    if args.full_evidence {
        loaded
            .store
            .associate_evidence(&other, namespace, &policy, &loaded.limits)
    } else {
        loaded
            .store
            .associate(&other, namespace, &policy, &loaded.limits)
    }
}
