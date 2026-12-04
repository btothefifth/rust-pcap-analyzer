//! Dependency-free kernel shared by every analyzer crate: errors, limits, exact
//! time, hashing, the output-only JSON encoder, source provenance, capture
//! containers, link/network/transport decoding and no-clobber publication.
//!
//! This crate depends on nothing but `std`. Drivers and sinks build on it; it
//! never depends on them.
#![forbid(unsafe_code)]

pub mod capture;
pub mod checksum;
pub mod claims;
pub mod cli;
pub mod codec;
pub mod depth;
pub mod error;
pub mod fragment;
pub mod hex;
pub mod json;
pub mod layers;
pub mod limits;
pub mod pipeline;
pub mod provenance;
pub mod publish;
pub mod reassembly;
pub mod sealed;
pub mod sha256;
pub mod status;
pub mod tcp;
pub mod time;
pub mod tunnel;
pub mod wire;
pub mod writer;

pub use error::{Error, ErrorCode, Result};
pub use limits::Limits;
