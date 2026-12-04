//! Protocol dissectors over source-bound evidence bytes.
//!
//! Each protocol is one module exposing the parts of the model in [`api`]: an
//! advisory [`Probe`], a [`Framer`] from stream bytes to units, a [`Decoder`]
//! from a unit to a typed message, an optional [`Session`], an optional
//! [`Correlator`] and a [`Projection`] to output JSON. [`ProtocolId`] names the
//! protocols, and every driver keeps its protocol entries in one [`registry::Registry`]. Drivers (snapshot, stream, history) and sinks are adapters over this
//! crate and contain no protocol field offsets.
//!
//! Decoded results that carry a validated claim are opaque: their fields are
//! private and only the decoder that validated them constructs them, so no
//! consumer re-derives what a type already guarantees.
#![forbid(unsafe_code)]

pub mod api;
pub mod bacnet;
pub mod ber;
pub mod cip;
pub mod claims;
pub mod depth;
pub mod dnp3;
pub mod fieldbus;
pub mod framing;
pub mod iec104;
pub mod iec61850;
pub mod industrial;
pub mod iso;
pub mod it;
pub mod modbus;
pub mod opcua;
pub mod registry;
pub mod stp;
pub mod transaction;
pub mod zigbee;

pub use api::report;
// Moved modules name these through `crate::`.
use pcap_evidence_core::{json, provenance, sha256, tcp, Error, ErrorCode, Limits, Result};

pub use api::probe::{
    Probe, ProbeInput, ProbeObservation, ProbeResult, ProbeStrength, ProbeTransport,
};
pub use api::reader::{Reader, Short};
pub use api::traits::{Correlator, Decoder, Framer, Framing, Projection, Session};
pub use api::ProtocolId;
pub use pcap_evidence_core::status::EvidenceStatus;
