#![forbid(unsafe_code)]
//! Offline extraction and replay of verified packet records.
use pcap_evidence_core::{Error, ErrorCode};

pub mod retrieval;
pub mod source;
pub mod writer;
pub type Digest = [u8; 32];

fn bad(field: &'static str) -> Error {
    Error::new(
        ErrorCode::InvalidIndex,
        0,
        field,
        "inconsistent session export",
    )
}

/// Applied across all selected sessions and members, including the intervening
/// bytes fetched with a coalesced range and all candidate-fragment reads.
#[derive(Clone, Debug)]
pub struct Limits {
    pub max_packets: usize,
    pub max_ranges: usize,
    pub max_bytes: u64,
    pub coalesce_bytes: u64,
    pub max_fragment_candidates: usize,
    pub max_metadata_records: usize,
    pub max_document_bytes: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_packets: 65_536,
            max_ranges: 65_536,
            max_bytes: 64 << 20,
            coalesce_bytes: 0,
            max_fragment_candidates: 1024,
            max_metadata_records: 65_536,
            max_document_bytes: 64 << 20,
        }
    }
}
mod edges;
mod fragments;
mod later;
pub mod packets;
pub mod parts;
pub mod ports;
pub mod selection;

mod manifest;
pub use manifest::{export_session, retrieval_plan};
mod replay;
pub use replay::{input as replay_input, replay_session};
