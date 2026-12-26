//! One integration-test binary for this crate; each file is a module.

mod common;

mod capture_contract;
mod cli;
mod cli_options;
mod correlation_capture_scope;
mod dnp3_confirmations;
mod dnp3_requests;
mod dnp3_semantic_guards;
mod dnp3_workflow;
mod exit_status;
mod fragment_admission;
mod hostile_inputs;
mod integrity;
mod internet_checksum;
mod json_bounded_allocation;
mod protocol_probes;
mod protocol_selection;
mod protocols;
mod reconstruction;
mod semantic_pipeline;
mod semantic_subset;
mod udp_dnp3;
mod wire;
