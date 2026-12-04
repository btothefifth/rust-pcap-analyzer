//! Disk-retained TCP observations and explicit reconstruction policies.
//! No endpoint truth, automatic attack verdict, or unbounded protocol history is
//! inferred. See docs/history/CONTRACT.md for the exact supported subset.
#![forbid(unsafe_code)]
pub mod application;
pub mod codec;
pub mod generation;
pub mod index;
pub mod journal;
pub mod model;
pub mod notice;
pub mod pipeline;
pub mod query;
pub mod state;
pub mod workspace;

pub use generation::{GenerationId, InvalidGenerationId};
pub use model::{
    CaptureLimits, Config, EpochPolicy, Key, ReplayProfile, SourceIdentity, TcpInput, WalkLimits,
    Witness,
};
pub use pcap_evidence_core::{Error, ErrorCode, Result};
pub use pipeline::{analyze_file, recover_file, verify_file, Cancellation, Summary};

pub(crate) fn bad(field: &'static str, detail: impl Into<String>) -> Error {
    Error::new(ErrorCode::Invariant, 0, field, detail)
}
