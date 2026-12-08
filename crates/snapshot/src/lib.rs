//! Auditable offline network reconstruction. No unsafe Rust or runtime dependencies.
//!
//! Start with [`engine::analyze`] for an end-to-end report; container reading,
//! transport reconstruction and the shared vocabulary are in `pcap-evidence-core`,
//! and the DNP3/Modbus decoders in `pcap-evidence-protocols`. An analysis is evidence, not an intrusion verdict.
#![forbid(unsafe_code)]

pub mod correlate;
pub mod datagram;
pub mod engine;
pub mod index;
pub mod protocol;
pub mod report;

// Shared with the stream engine: content detection and the common CLI options.
pub mod cli_options;
pub mod detection;

// The Rust examples in the API guide compile as doctests.
#[cfg(doctest)]
#[doc = include_str!("../../../docs/API.md")]
mod api_guide {}
