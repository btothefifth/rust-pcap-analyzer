//! Bounded BGP route evidence above the framing layer: wire decoding, the
//! offline session observer and Adj-RIB-In reduction, MRT and BMP import,
//! sealed source stores, persisted queries and offline analysis.
//!
//! Everything here is an interpretation of supplied evidence. Nothing claims
//! that a route was installed, selected or propagated by a real speaker.
//!
//! This crate depends only on `pcap-evidence-core`.
#![forbid(unsafe_code)]

pub mod analysis;
pub mod budget;
pub mod cli;
#[cfg(feature = "fuzzing")]
pub mod fuzzing;
pub mod import;
pub mod model;
pub mod persisted;
pub mod pipeline;
mod render;
pub mod rib;
pub mod session;
pub mod store;
mod util;
pub mod wire;

// The Rust examples in the BGP guides compile as doctests.
#[cfg(doctest)]
#[doc = include_str!("../../../docs/product/BGP_ASSOCIATION.md")]
mod bgp_association_guide {}
#[cfg(doctest)]
#[doc = include_str!("../../../docs/product/BGP_IMPORT.md")]
mod bgp_import_guide {}
#[cfg(doctest)]
#[doc = include_str!("../../../docs/product/BGP_STATE.md")]
mod bgp_state_guide {}
