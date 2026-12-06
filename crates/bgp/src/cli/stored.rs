//! The flags shared by the stored-source verbs and which verb accepts which.
//!
//! A verb runs on one of two paths. The analysis path loads the store as a
//! `VerifiedStore` (route rows, policy, association, changes, expectations,
//! full evidence, selector queries). The replay path replays it and writes
//! the replay document, one session, or the export (`replay`, `state`,
//! `export`, `query --session`). Which flags a verb accepts depends on the
//! path, and is listed in [`ANALYSIS`] and [`REPLAY`].
use super::selectors::{unsigned, SelectorFlags};
use super::{parse_peer_relationship, parse_session_context, publish::publish, Flags};
use crate::budget::Profile;
use crate::import::mrt::container::MrtLimits;
use crate::persisted::{Query, VerifiedStore};
use crate::store::mrt_blob::MrtReplayOptions;
use crate::wire::{PeerRelationship, SessionContext};
use pcap_evidence_core::depth::Limits;
use pcap_evidence_core::{Error, Result};
use std::path::PathBuf;

/// Optional flags that only some verbs accept.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Group {
    /// `--prefix --afi --safi --peer --source --checkpoint --status` and the
    /// rich selectors.
    Selectors,
    /// `--session`.
    Session,
    /// `--evidence legacy|full`.
    Evidence,
    /// `--policy-profile`.
    PolicyProfile,
    /// `--profile`, the expectation profile.
    ExpectationProfile,
    /// `--with-store --comparison-namespace --clock-policy --clock-basis
    /// --other-peer-relationship --other-session-context`.
    Association,
}

use Group::*;

/// Groups accepted on the analysis path. `--output`, `--peer-relationship`,
/// `--session-context`, `--max-journal-bytes` and `--max-output-bytes` are
/// always accepted.
const ANALYSIS: &[(&str, &[Group])] = &[
    ("query", &[Selectors, Session, Evidence]),
    ("state", &[Evidence]),
    ("policy", &[Selectors, Session, Evidence, PolicyProfile]),
    ("associate", &[Evidence, Association]),
    ("changes", &[Selectors, Session, Evidence]),
    ("expectations", &[ExpectationProfile]),
];

/// Groups accepted on the replay path. `query` reaches it only with
/// `--session`.
const REPLAY: &[(&str, &[Group])] = &[
    ("replay", &[]),
    ("state", &[]),
    ("export", &[]),
    ("query", &[Session]),
];

pub(super) struct StoreArgs {
    pub command: String,
    pub store: PathBuf,
    pub output: PathBuf,
    pub session: Option<String>,
    pub filters: Query,
    pub rich_query: bool,
    pub evidence: Option<bool>,
    pub full_evidence: bool,
    pub policy_profile: Option<PathBuf>,
    pub expectation_profile: Option<PathBuf>,
    pub other_store: Option<PathBuf>,
    pub namespace: Option<String>,
    pub clock_policy: Option<String>,
    pub clock_basis: Option<String>,
    pub peer_relationship: Option<PeerRelationship>,
    pub other_peer_relationship: Option<PeerRelationship>,
    pub session_context: SessionContext,
    pub other_session_context: Option<SessionContext>,
    pub maximum: u64,
    pub max_output: u64,
    pub usage: fn() -> Error,
}

impl StoreArgs {
    fn present(&self) -> impl Iterator<Item = Group> + '_ {
        [
            (Selectors, self.rich_query),
            (Session, self.session.is_some()),
            (Evidence, self.evidence.is_some()),
            (PolicyProfile, self.policy_profile.is_some()),
            (ExpectationProfile, self.expectation_profile.is_some()),
            (
                Association,
                self.other_store.is_some()
                    || self.namespace.is_some()
                    || self.clock_policy.is_some()
                    || self.clock_basis.is_some()
                    || self.other_peer_relationship.is_some()
                    || self.other_session_context.is_some(),
            ),
        ]
        .into_iter()
        .filter_map(|(group, present)| present.then_some(group))
    }

    fn admitted_by(&self, table: &[(&str, &[Group])]) -> bool {
        table
            .iter()
            .find(|(verb, _)| *verb == self.command)
            .is_some_and(|(_, accepted)| self.present().all(|group| accepted.contains(&group)))
    }

    /// `--session-context mrt-subtype` is admitted only where the output
    /// repeats each observation's issues and capability basis, so its
    /// `session_state_not_observed` label cannot be lost. The summary rows of
    /// `query` and `policy` without `--evidence full`, and `expectations`,
    /// cite witnesses without those issues and refuse the mode.
    fn session_context_labelled(&self) -> bool {
        self.session_context == SessionContext::Observed
            || self.full_evidence
            || matches!(self.command.as_str(), "associate" | "changes")
    }

    fn on_analysis_path(&self) -> bool {
        matches!(
            self.command.as_str(),
            "policy" | "associate" | "changes" | "expectations"
        ) || self.full_evidence
            || self.command == "query" && (self.rich_query || self.session.is_none())
    }
}

pub(super) fn run(v: &[String], usage: fn() -> Error) -> Result<()> {
    let args = parse(v, usage)?;
    if args.on_analysis_path() {
        if !args.admitted_by(ANALYSIS) || !args.session_context_labelled() {
            return Err(usage());
        }
        return analyze(&args);
    }
    if !args.admitted_by(REPLAY) {
        return Err(usage());
    }
    super::replay::run(&args)
}

fn parse(v: &[String], usage: fn() -> Error) -> Result<StoreArgs> {
    let command = v[1].clone();
    let store = PathBuf::from(&v[2]);
    let mut output = None;
    let mut session = None;
    let mut filters = Query::default();
    let mut rich_query = false;
    let mut selectors = SelectorFlags::default();
    let mut evidence = None;
    let mut policy_profile = None;
    let mut expectation_profile = None;
    let mut other_store = None;
    let mut namespace = None;
    let mut clock_policy = None;
    let mut clock_basis = None;
    let mut peer_relationship = None;
    let mut other_peer_relationship = None;
    let mut session_context = SessionContext::default();
    let mut other_session_context = None;
    // AD-9: no default above 1 GiB; `--max-journal-bytes` and
    // `--max-output-bytes` raise them.
    let mut maximum = 1024u64 * 1024 * 1024;
    let mut max_output = 1024u64 * 1024 * 1024;
    let mut flags = Flags::after(v, 3, usage);
    while let Some((flag, value)) = flags.next()? {
        match flag.as_str() {
            "--output" => output = Some(PathBuf::from(value)),
            "--evidence" => {
                evidence = Some(match value.as_str() {
                    "full" => true,
                    "legacy" => false,
                    _ => return Err(usage()),
                })
            }
            "--session" => {
                session = Some(value.clone());
                filters.session = Some(value);
            }
            "--prefix" => {
                filters.prefix = Some(value);
                rich_query = true;
            }
            "--afi" => {
                filters.afi = Some(unsigned(&value)?);
                rich_query = true;
            }
            "--safi" => {
                filters.safi = Some(unsigned(&value)?);
                rich_query = true;
            }
            "--peer" => {
                filters.peer = Some(value);
                rich_query = true;
            }
            "--source" => {
                filters.source = Some(value);
                rich_query = true;
            }
            "--checkpoint" => {
                filters.checkpoint = Some(value);
                rich_query = true;
            }
            "--status" => {
                filters.status = Some(value);
                rich_query = true;
            }
            "--policy-profile" => policy_profile = Some(PathBuf::from(value)),
            "--profile" => expectation_profile = Some(PathBuf::from(value)),
            "--with-store" => other_store = Some(PathBuf::from(value)),
            "--comparison-namespace" => namespace = Some(value),
            "--clock-policy" => clock_policy = Some(value),
            "--clock-basis" => clock_basis = Some(value),
            "--peer-relationship" => {
                peer_relationship = Some(parse_peer_relationship(&value, usage)?)
            }
            "--other-peer-relationship" => {
                other_peer_relationship = Some(parse_peer_relationship(&value, usage)?)
            }
            "--session-context" => session_context = parse_session_context(&value, usage)?,
            "--other-session-context" => {
                other_session_context = Some(parse_session_context(&value, usage)?)
            }
            "--max-journal-bytes" => maximum = value.parse().map_err(|_| usage())?,
            "--max-output-bytes" => max_output = value.parse().map_err(|_| usage())?,
            other if selectors.take(&mut filters, other, &value)? => rich_query = true,
            _ => return Err(usage()),
        }
    }
    selectors.finish(&mut filters)?;
    if evidence == Some(false) && (filters.is_v2() || command == "changes") {
        return Err(usage());
    }
    if filters.is_observation_event() && command != "query" {
        return Err(usage());
    }
    let full_evidence = evidence == Some(true) || filters.is_v2();
    if full_evidence
        && !matches!(
            command.as_str(),
            "query" | "policy" | "state" | "associate" | "changes"
        )
    {
        return Err(usage());
    }
    let output = output.ok_or_else(usage)?;
    if maximum < 128 || max_output == 0 {
        return Err(usage());
    }
    Ok(StoreArgs {
        command,
        store,
        output,
        session,
        filters,
        rich_query,
        evidence,
        full_evidence,
        policy_profile,
        expectation_profile,
        other_store,
        namespace,
        clock_policy,
        clock_basis,
        peer_relationship,
        other_peer_relationship,
        session_context,
        other_session_context,
        maximum,
        max_output,
        usage,
    })
}

/// A store loaded on the analysis path. `limits` bounds the consumer's
/// output; `load_limits` is what the store was loaded with.
pub(super) struct Loaded {
    pub store: VerifiedStore,
    pub mrt_limits: MrtLimits,
    pub load_limits: Limits,
    pub limits: Limits,
}

fn analyze(args: &StoreArgs) -> Result<()> {
    let profile = Profile::default();
    let (mrt_limits, mut limits) = (profile.mrt()?, profile.state()?);
    let consumer_output_limit = limits
        .output_bytes
        .min(bounded_usize(args.max_output, "bgp_output")?);
    let store = VerifiedStore::load(
        &args.store,
        args.maximum,
        mrt_limits.clone(),
        limits.clone(),
        MrtReplayOptions {
            peer_relationship: args.peer_relationship,
            session_context: args.session_context,
            ..MrtReplayOptions::default()
        },
    )?;
    let load_limits = limits.clone();
    limits.output_bytes = consumer_output_limit;
    let loaded = Loaded {
        store,
        mrt_limits,
        load_limits,
        limits,
    };
    let encoded = match args.command.as_str() {
        "changes" => super::changes::encode(&loaded, args)?,
        "expectations" => super::expectations::encode(&loaded, args)?,
        "policy" => super::policy::encode(&loaded, args)?,
        "associate" => super::associate::encode(&loaded, args)?,
        "state" => super::state::encode(&loaded)?,
        _ => super::query::encode(&loaded, args)?,
    };
    let line_bytes = encoded
        .len()
        .checked_add(1)
        .ok_or_else(|| Error::limit("bgp_output"))?;
    if line_bytes as u64 > args.max_output {
        return Err(Error::limit("bgp_output"));
    }
    publish(&args.output, args.max_output, |writer| {
        writer.write_all(encoded.as_bytes())?;
        writer.write_all(b"\n")?;
        Ok(())
    })
}

pub(super) fn bounded_usize(value: u64, field: &'static str) -> Result<usize> {
    usize::try_from(value).map_err(|_| Error::limit(field))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The tables restate the conditions the command line used to spell out
    /// inline. Check every combination of groups against those conditions.
    #[test]
    fn tables_match_the_inline_conditions_they_replace() {
        let groups = [
            Selectors,
            Session,
            Evidence,
            PolicyProfile,
            ExpectationProfile,
            Association,
        ];
        for command in [
            "replay",
            "state",
            "query",
            "export",
            "policy",
            "associate",
            "changes",
            "expectations",
        ] {
            for mask in 0u32..(1 << groups.len()) {
                let has =
                    |g: Group| mask & (1 << groups.iter().position(|x| *x == g).unwrap()) != 0;
                let analysis_rejects = command != "expectations" && has(ExpectationProfile)
                    || command == "expectations"
                        && (has(Selectors) || has(Session) || has(Evidence))
                    || command == "state" && (has(Selectors) || has(Session))
                    || command != "policy" && has(PolicyProfile)
                    || command != "associate" && has(Association)
                    || command == "associate" && (has(Selectors) || has(Session));
                let replay_rejects = has(Selectors)
                    || has(Evidence)
                    || has(ExpectationProfile)
                    || has(PolicyProfile)
                    || has(Association)
                    || (command == "query") != has(Session);
                let args = StoreArgs {
                    command: command.into(),
                    store: PathBuf::new(),
                    output: PathBuf::new(),
                    session: has(Session).then(String::new),
                    filters: Query::default(),
                    rich_query: has(Selectors),
                    evidence: has(Evidence).then_some(true),
                    full_evidence: false,
                    policy_profile: has(PolicyProfile).then(PathBuf::new),
                    expectation_profile: has(ExpectationProfile).then(PathBuf::new),
                    other_store: has(Association).then(PathBuf::new),
                    namespace: None,
                    clock_policy: None,
                    clock_basis: None,
                    peer_relationship: None,
                    other_peer_relationship: None,
                    session_context: SessionContext::default(),
                    other_session_context: None,
                    maximum: 128,
                    max_output: 1,
                    usage: || Error::limit("usage"),
                };
                // Only verbs that can reach a path are listed in its table;
                // `replay` and `export` never reach the analysis path, and
                // the analysis-only verbs never reach the replay path.
                if ANALYSIS.iter().any(|(verb, _)| *verb == command) {
                    assert_eq!(
                        args.admitted_by(ANALYSIS),
                        !analysis_rejects,
                        "{command} {mask:#b}"
                    );
                }
                // `query` without `--session` always takes the analysis path.
                let reaches_replay = command != "query" || has(Session);
                if reaches_replay && REPLAY.iter().any(|(verb, _)| *verb == command) {
                    assert_eq!(
                        args.admitted_by(REPLAY),
                        !replay_rejects,
                        "{command} {mask:#b}"
                    );
                }
            }
        }
    }
}
