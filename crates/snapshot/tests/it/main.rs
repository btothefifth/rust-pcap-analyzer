//! One integration-test binary for this crate; each file is a module.

mod common;

mod capture_contract;
mod cli;
mod correlation_capture_scope;
mod dnp3_confirmations;
mod dnp3_semantic_guards;
mod dnp3_workflow;
mod hardening;
mod hostile_inputs;
mod integrity;
mod json_bounded_allocation;
mod protocols;
mod reconstruction;
mod semantic_pipeline;
mod semantic_subset;
mod streaming_handoff;
mod wire;
