//! The depth sink over the protocol-depth decoders in `pcap_evidence_protocols`.
//! These are interpretations of captured evidence, never device-effect claims.
pub mod sink;

pub use pcap_evidence_protocols::depth::{
    continuation, decode, model, Context, Field, Limits, Report, Status,
};
