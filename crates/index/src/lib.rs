#![forbid(unsafe_code)]
//! Indexes sealed captures into compact session records. A declared
//! [chain] carries session identities across file rotations.
//!
//! One pass reads the capture through the shared packet walk and keeps a
//! fixed-size ledger of open sessions; nothing in it decodes an application
//! protocol or reassembles a stream. The pass publishes a range index of every
//! record, the session records, the frames of every session, the frames that
//! belong to none, and a receipt that binds them to the source bytes and the
//! settings that shaped them. See [`mod@build`] for the layout.
pub mod build;
pub mod chain;
pub mod cli_options;
pub mod community_id;
pub mod config;
pub mod ledger;
pub mod partition;
mod probe;
pub mod range;
pub mod receipt;
pub mod sort;
pub mod survey;

pub use build::{build, Built};
pub use config::{IndexConfig, LedgerFull, ObjectIdentity, TcpPolicy};
pub use pcap_evidence_core::{Error, ErrorCode, Result};
