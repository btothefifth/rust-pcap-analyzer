//! Offline TCP generations and sequence-space reconstruction. These policies are
//! explicit interpretations; none claims to emulate every endpoint OS TCP stack.
mod apart;
mod assembler;
pub mod ending;
mod generation;
mod loss;
pub mod ownership;

pub use apart::Apart;
pub use assembler::{
    sequence_delta, Conflict, OverlapPolicy, StreamAssembler, StreamChunk, StreamGap, StreamResult,
};
pub use generation::{
    decide, Acknowledgement, Assignment, Capacity, Cut, Decision, FlowKey, FlowResult,
    GenerationState, Missing, Moment, OwnershipRules, SequenceWindow, TcpTracker,
};
pub use loss::HeaderDisposition;
