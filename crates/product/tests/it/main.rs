//! One integration-test binary for this crate; each file is a module.

#[cfg(feature = "industrial")]
mod bacnet_fields;
mod bgp_association;
mod bgp_attribute_context;
mod bgp_bmp;
mod bgp_comparison_fields;
mod bgp_eor_projection;
mod bgp_evidence;
mod bgp_import;
mod bgp_imported_analysis;
mod bgp_imported_route_refresh;
mod bgp_manager;
mod bgp_mrt;
mod bgp_mrt_bgp4mp_replay;
mod bgp_mrt_scaling_contracts;
mod bgp_mrt_session_context;
mod bgp_mrt_stream;
mod bgp_persisted_analysis;
mod bgp_persisted_cli;
mod bgp_persisted_evidence;
mod bgp_persisted_selectors;
mod bgp_pipeline;
mod bgp_producer;
mod bgp_profile_properties;
mod bgp_replay;
mod bgp_semantic_parity;
mod bgp_session_rib_policy;
mod bgp_state;
mod bgp_stream_cli;
mod bgp_wire_grammar;
mod bounded_events;
#[cfg(feature = "industrial")]
mod cip_fields;
mod continuation_parser;
#[cfg(feature = "extensions")]
mod control_fields;
mod deep_contracts;
mod deep_sessions;
mod depth_cli_arguments;
mod dnp3_workflow;
mod dns_fields;
mod exit_status;
mod extensions;
#[cfg(feature = "industrial-full")]
mod fieldbus_fields;
#[cfg(feature = "standard")]
mod flow_fields;
mod framing;
mod framing_stream;
#[cfg(feature = "industrial-full")]
mod industrial_fields;
mod link_hook;
#[cfg(feature = "standard")]
mod lldp_fields;
#[cfg(feature = "extensions")]
mod mqtt_fields;
#[cfg(feature = "extensions")]
mod mqtt_properties;
#[cfg(feature = "industrial-full")]
mod opcua_fields;
#[cfg(feature = "industrial-full")]
mod opcua_stream;
mod overlay;
mod pcap_depth_cli;
mod protocol_matrix;
#[cfg(feature = "standard")]
mod ptp_fields;
mod refusal;
mod rendered_claims;
mod research_properties;
#[cfg(feature = "extensions")]
mod rtp_fields;
#[cfg(feature = "industrial-full")]
mod s7_fields;
mod service_fields;
#[cfg(feature = "extensions")]
mod sip_fields;
#[cfg(feature = "extensions")]
mod smtp_fields;
#[cfg(feature = "extensions")]
mod snmp_fields;
#[cfg(feature = "standard")]
mod socketcan_fields;
mod source_budget;

#[cfg(any(feature = "industrial-full", feature = "extensions"))]
mod wire_profiles;

#[cfg(feature = "industrial-full")]
mod powerlink_fields;
#[cfg(feature = "standard")]
mod stp_fields;

#[cfg(feature = "industrial-full")]
mod cotp_controls;
#[cfg(feature = "industrial")]
mod mms_services;

#[cfg(feature = "industrial")]
mod bacnet_mstp_fields;
#[cfg(feature = "standard")]
mod mac154_fields;
