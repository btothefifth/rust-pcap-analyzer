#![forbid(unsafe_code)]
//! Local search projections over sealed capture receipts.
use pcap_evidence_core::{hex, sha256, Error, ErrorCode};

pub type Digest = [u8; 32];
fn conflict(field: &'static str) -> Error {
    Error::new(
        ErrorCode::OutputExists,
        0,
        field,
        "conditional publication lost its comparison",
    )
}
fn bad(field: &'static str) -> Error {
    Error::new(
        ErrorCode::InvalidIndex,
        0,
        field,
        "invalid projection state or transition",
    )
}
fn hash(bytes: &[u8]) -> Digest {
    sha256::digest(bytes)
}
fn name(digest: &Digest) -> String {
    hex::encode(digest)
}
pub type Documents = std::collections::BTreeMap<String, String>;

#[derive(Clone, Debug)]
pub struct Limits {
    pub max_document_bytes: usize,
    pub max_documents: usize,
    pub max_projection_bytes: usize,
    pub max_indices: usize,
    pub max_shards: usize,
    pub max_members: u32,
    pub max_attempts: usize,
    pub max_source_bytes: u64,
    pub grace_seconds: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_document_bytes: 1 << 20,
            max_documents: 65536,
            max_projection_bytes: 64 << 20,
            max_indices: 2048,
            max_shards: 2048,
            max_members: 4096,
            max_attempts: 4,
            max_source_bytes: 1 << 30,
            grace_seconds: 86400,
        }
    }
}
pub mod document;
mod manifest;
pub mod native;
pub mod source;
pub use manifest::Manifest;
mod catalog;
mod prepared;
pub use catalog::{Catalog, Pin, View};
pub use prepared::Prepared;
