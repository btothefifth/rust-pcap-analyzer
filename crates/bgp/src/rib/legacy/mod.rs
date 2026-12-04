//! The candidate-state reducer. Sealed stores embed its snapshot hash, so it
//! stays until a store-format bump retires it.
pub mod candidate_state;
