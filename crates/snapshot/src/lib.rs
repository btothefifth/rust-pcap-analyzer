//! Auditable offline network reconstruction. No unsafe Rust or runtime dependencies.
//!
//! Start with [`capture::CaptureIter`] for borrowed, zero-copy container records,
//! [`capture::CaptureReader`] for bounded streaming, or [`engine::analyze`] for an
//! end-to-end report. An analysis is evidence, not an intrusion verdict.
#![forbid(unsafe_code)]

pub mod correlate;
pub mod datagram;
pub mod dnp3;
pub mod engine;
pub mod index;
pub mod modbus;
pub mod protocol;
pub mod report;
pub mod semantics;

// The kernel modules live in `pcap-evidence-core`; they stay reachable under their
// original paths here.
pub use pcap_evidence_core::{
    capture, checksum, error, fragment, json, limits, provenance, publish, sha256, tcp, time, wire,
    writer,
};
pub use pcap_evidence_core::{Error, ErrorCode, Limits, Result};

// Streaming handoff: content dispatch and shared CLI parsing.
pub mod cli_ports;
pub mod detection;
