//! The candidate-state reducer and its read-only projection into `AdjRibIn`.
//! Sealed stores embed its snapshot hash, so it stays until a store-format
//! bump retires it.
pub mod candidate_state;
pub mod projection;
