//! `pcap-depth bgp …` subcommands, one file each.
//!
//! The executable owns its usage text and exit codes; [`run`] takes the
//! executable's usage error as `usage` and returns it for any command-line
//! mistake. Flags are read with `core::cli::ArgCursor`.
//!
//! The stored-source verbs (`replay`, `state`, `query`, `export`, `policy`,
//! `associate`, `changes`, `expectations`) share one flag set; `stored`
//! parses it and holds the table of which flags each verb accepts.
mod associate;
mod changes;
mod expectations;
mod import_bmp;
mod import_mrt;
mod import_mrt_stream;
mod policy;
mod publish;
mod query;
mod replay;
pub mod selectors;
mod sequence;
mod state;
mod stored;
mod stream;

use crate::wire::{PeerRelationship, SessionContext};
use pcap_evidence_core::cli::ArgCursor;
use pcap_evidence_core::{Error, Result};
use std::collections::BTreeSet;

/// Run `pcap-depth bgp …`; `args` starts with `"bgp"`.
pub fn run(args: &[String], usage: fn() -> Error) -> Result<()> {
    if args.len() < 4 || args[0] != "bgp" {
        return Err(usage());
    }
    match args[1].as_str() {
        "import-mrt-stream" => import_mrt_stream::run(args, usage),
        "chronology" | "window" => sequence::run(args, usage),
        "import-bmp" => import_bmp::run(args, usage),
        "import-mrt" => import_mrt::run(args, usage),
        "replay" | "state" | "query" | "export" | "policy" | "associate" | "changes"
        | "expectations" => stored::run(args, usage),
        _ => Err(usage()),
    }
}

pub fn parse_peer_relationship(value: &str, usage: fn() -> Error) -> Result<PeerRelationship> {
    match value {
        "unknown" => Ok(PeerRelationship::Unknown),
        "internal" => Ok(PeerRelationship::Internal),
        "external" => Ok(PeerRelationship::External),
        _ => Err(usage()),
    }
}

/// `--session-context observed|mrt-subtype`: whether imported BGP4MP replay
/// decodes an UPDATE of a session with no state or OPEN evidence by its MRT
/// subtype's declared grammar. The default, `observed`, quarantines it.
pub fn parse_session_context(value: &str, usage: fn() -> Error) -> Result<SessionContext> {
    match value {
        "observed" => Ok(SessionContext::Observed),
        "mrt-subtype" => Ok(SessionContext::MrtSubtype),
        _ => Err(usage()),
    }
}

/// `--flag value` pairs after the positional arguments. Every flag takes a
/// value; a flag may appear once unless it is `repeatable`.
struct Flags {
    cursor: ArgCursor,
    seen: BTreeSet<String>,
    repeatable: Option<&'static str>,
    usage: fn() -> Error,
}

impl Flags {
    fn after(args: &[String], positionals: usize, usage: fn() -> Error) -> Self {
        Self {
            cursor: ArgCursor::new(args.iter().skip(positionals)),
            seen: BTreeSet::new(),
            repeatable: None,
            usage,
        }
    }

    fn repeatable(mut self, flag: &'static str) -> Self {
        self.repeatable = Some(flag);
        self
    }

    /// The next flag and its value: a repeated flag is refused before its
    /// value is looked for, and a missing value is refused.
    fn next(&mut self) -> Result<Option<(String, String)>> {
        let usage = self.usage;
        let Some(flag) = self.cursor.next_text("option").map_err(|_| usage())? else {
            return Ok(None);
        };
        if self.repeatable != Some(flag.as_str()) && !self.seen.insert(flag.clone()) {
            return Err(usage());
        }
        let value = self
            .cursor
            .next_text("value")
            .map_err(|_| usage())?
            .ok_or_else(usage)?;
        Ok(Some((flag, value)))
    }
}
