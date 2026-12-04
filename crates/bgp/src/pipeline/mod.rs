//! Captured-session pipelines: the join from decoded BGP messages through the
//! session observer into Adj-RIB-In state, and their bounded owner.
pub mod captured;
pub mod manager;

/// The documents a depth run writes for the records it applies.
pub use crate::render::pipeline::{
    apply_receipt, boundary_receipt, failed_decode, rejected_receipt, unscoped_receipt,
};
