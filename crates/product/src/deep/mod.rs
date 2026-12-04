//! Independent, bounded protocol-depth observations above the capture engine.
//! These are interpretations of captured evidence, never device-effect claims.
pub mod bacnet;
pub mod ber;
pub mod cip;
pub mod continuation;
pub mod dnp;
pub mod dnp_file;
pub mod fieldbus;
pub mod iec104;
pub mod iec61850;
pub mod iso;
pub mod maps;
pub mod model;
pub mod opcua;
pub mod reassembly;
pub mod sink;
pub mod zigbee;

// The BGP modules moved to `pcap-evidence-bgp`. These aliases keep the old
// `deep::bgp_*` paths working for `pcap-depth` and the integration tests until
// P6.9 removes them.
pub use pcap_evidence_bgp::analysis::association as bgp_association;
pub use pcap_evidence_bgp::analysis::policy as bgp_policy;
pub use pcap_evidence_bgp::analysis::replay as bgp_replay;
pub use pcap_evidence_bgp::import::bmp::container as bgp_bmp;
pub use pcap_evidence_bgp::import::mrt::container as bgp_mrt;
pub use pcap_evidence_bgp::persisted as bgp_persisted;
pub use pcap_evidence_bgp::persisted::evidence as bgp_evidence;
pub use pcap_evidence_bgp::pipeline::captured as bgp_pipeline;
pub use pcap_evidence_bgp::pipeline::manager as bgp_manager;
pub use pcap_evidence_bgp::rib::adj_rib_in as bgp_rib;
pub use pcap_evidence_bgp::rib::legacy::candidate_state as bgp_state;
pub use pcap_evidence_bgp::session::observer as bgp_session;
pub use pcap_evidence_bgp::store::bmp_blob as bgp_bmp_store;
pub use pcap_evidence_bgp::store::captured as bgp_store;
pub use pcap_evidence_bgp::store::mrt_blob as bgp_mrt_store;
pub use pcap_evidence_bgp::store::mrt_stream as bgp_mrt_stream_store;
pub use pcap_evidence_bgp::store::mrt_stream_visit as bgp_mrt_stream;
pub mod bgp {
    pub use pcap_evidence_bgp::import::context::normalize_imported;
    pub use pcap_evidence_bgp::session::decode::decode_pcap;
    pub use pcap_evidence_bgp::session::layout::SessionState;
    pub use pcap_evidence_bgp::wire::*;
}
pub mod bgp_import {
    pub use pcap_evidence_bgp::import::context::*;
    pub use pcap_evidence_bgp::model::source::*;
}

pub use model::{Context, Field, Limits, Report, Status};
use pcap_evidence_core::{provenance::EvidenceBytes, Result};

/// Decode one *already framed* protocol unit. Segmentation belongs to Session.
/// The caller supplies the protocol hypothesis; selection is not a port verdict.
pub fn decode(
    protocol: &str,
    bytes: &EvidenceBytes,
    context: &Context,
    limits: &Limits,
) -> Result<Report> {
    limits.validate()?;
    match protocol {
        "dnp3.objects" => dnp::objects(bytes, context.function, limits),
        "modbus.registers" => maps::raw_registers(bytes, limits),
        "bacnet_ip" => bacnet::decode(bytes, limits),
        "enip_cip" => cip::decode(bytes, limits),
        "iec104" => iec104::decode(bytes, limits),
        "iso_cotp" | "s7" => iso::tpkt(bytes, limits),
        "mms" => iso::mms(bytes, limits),
        "goose" | "sampled_values" => iec61850::decode(protocol, bytes, limits),
        "opcua_tcp" => opcua::decode(bytes, context.ua_security_none, limits),
        "ethercat" | "profinet_rt" | "powerlink" | "stp" => {
            fieldbus::decode(protocol, bytes, limits)
        }
        "zigbee" | "ieee802154" => zigbee::decode(bytes, context.fcs_present, limits),
        _ => {
            let mut r = Report::new("unknown", bytes, limits)?;
            r.note(Status::Unsupported, "no_depth_decoder", 0, bytes.len())?;
            Ok(r)
        }
    }
}
