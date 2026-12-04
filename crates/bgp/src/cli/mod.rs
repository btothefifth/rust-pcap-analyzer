//! `pcap-depth bgp …` subcommands.
//!
//! The executable owns its usage text and exit codes; every function here
//! takes the executable's usage error as `usage` and returns it for any
//! command-line mistake.
pub mod selectors;
pub mod stream;

use crate::wire::PeerRelationship;
use pcap_evidence_core::{Error, Result};

pub fn parse_peer_relationship(value: &str, usage: fn() -> Error) -> Result<PeerRelationship> {
    match value {
        "unknown" => Ok(PeerRelationship::Unknown),
        "internal" => Ok(PeerRelationship::Internal),
        "external" => Ok(PeerRelationship::External),
        _ => Err(usage()),
    }
}
