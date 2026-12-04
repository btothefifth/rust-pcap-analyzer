//! Independent, bounded protocol-depth observations above the capture engine.
//! These are interpretations of captured evidence, never device-effect claims.
pub mod continuation;
pub mod model;
pub mod reassembly;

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
        "dnp3.objects" => crate::dnp3::depth::objects(bytes, context.function, limits),
        "modbus.registers" => crate::modbus::registers::raw_registers(bytes, limits),
        "modbus.modelled" => crate::modbus::registers::modelled(bytes, context, limits),
        "bacnet_ip" => crate::bacnet::depth::decode(bytes, limits),
        "enip_cip" => crate::cip::depth::decode(bytes, limits),
        "iec104" => crate::iec104::depth::decode(bytes, limits),
        "iso_cotp" | "s7" => crate::iso::depth::tpkt(bytes, limits),
        "mms" => crate::iso::depth::mms(bytes, limits),
        "goose" | "sampled_values" => crate::iec61850::depth::decode(protocol, bytes, limits),
        "opcua_tcp" => crate::opcua::depth::decode(bytes, context.ua_security_none, limits),
        "stp" => crate::stp::depth::decode(bytes, limits),
        "ethercat" | "profinet_rt" | "powerlink" => {
            crate::fieldbus::depth::decode(protocol, bytes, limits)
        }
        "zigbee" | "ieee802154" => crate::zigbee::decode(bytes, context.fcs_present, limits),
        _ => {
            let mut r = Report::new("unknown", bytes, limits)?;
            r.note(Status::Unsupported, "no_depth_decoder", 0, bytes.len())?;
            Ok(r)
        }
    }
}
