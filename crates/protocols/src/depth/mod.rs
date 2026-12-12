//! Independent, bounded protocol-depth observations above the capture engine.
//! These are interpretations of captured evidence, never device-effect claims.
pub mod continuation;
pub mod model;
pub mod reassembly;

pub use model::{Context, Field, Limits, Report, Status};
use pcap_evidence_core::{provenance::EvidenceBytes, Result};

type Decoder = fn(&str, &EvidenceBytes, &Context, &Limits) -> Result<Report>;

/// The protocol hypotheses `decode` accepts, each with its decoder. A name
/// outside this table gets an `Unsupported` report.
const DECODERS: &[(&str, Decoder)] = &[
    ("dnp3.objects", |_, b, c, l| {
        crate::dnp3::depth::objects(b, c.function, l)
    }),
    ("modbus.registers", |_, b, _, l| {
        crate::modbus::registers::raw_registers(b, l)
    }),
    ("modbus.modelled", |_, b, c, l| {
        crate::modbus::registers::modelled(b, c, l)
    }),
    ("bacnet_ip", |_, b, _, l| crate::bacnet::depth::decode(b, l)),
    ("bacnet_mstp", |_, b, _, l| crate::bacnet::depth::mstp(b, l)),
    ("enip_cip", |_, b, _, l| crate::cip::depth::decode(b, l)),
    ("iec104", |_, b, _, l| crate::iec104::depth::decode(b, l)),
    ("iso_cotp", |_, b, _, l| crate::iso::depth::tpkt(b, l)),
    ("s7", |_, b, _, l| crate::iso::depth::tpkt(b, l)),
    ("mms", |_, b, _, l| crate::iso::depth::mms_message(b, l)),
    ("goose", |p, b, _, l| {
        crate::iec61850::depth::decode(p, b, l)
    }),
    ("sampled_values", |p, b, _, l| {
        crate::iec61850::depth::decode(p, b, l)
    }),
    ("opcua_tcp", |_, b, c, l| {
        crate::opcua::depth::decode(b, c.ua_security_none, l)
    }),
    ("stp", |_, b, _, l| crate::stp::depth::decode(b, l)),
    ("ethercat", |p, b, _, l| {
        crate::fieldbus::depth::decode(p, b, l)
    }),
    ("profinet_rt", |p, b, _, l| {
        crate::fieldbus::depth::decode(p, b, l)
    }),
    ("powerlink", |p, b, _, l| {
        crate::fieldbus::depth::decode(p, b, l)
    }),
    ("zigbee", |_, b, c, l| {
        crate::zigbee::decode(b, c.fcs_present, l)
    }),
    ("ieee802154", |_, b, c, l| {
        crate::mac154::depth(b, c.fcs_present, l)
    }),
];

/// The protocol hypotheses [`decode`] has a decoder for, in table order.
pub fn decoders() -> impl Iterator<Item = &'static str> {
    DECODERS.iter().map(|(name, _)| *name)
}

/// Decode one *already framed* protocol unit. Segmentation belongs to Session.
/// The caller supplies the protocol hypothesis; selection is not a port verdict.
pub fn decode(
    protocol: &str,
    bytes: &EvidenceBytes,
    context: &Context,
    limits: &Limits,
) -> Result<Report> {
    limits.validate()?;
    match DECODERS.iter().find(|(name, _)| *name == protocol) {
        Some((_, decoder)) => decoder(protocol, bytes, context, limits),
        None => {
            let mut r = Report::new("unknown", bytes, limits)?;
            r.note(Status::Unsupported, "no_depth_decoder", 0, bytes.len())?;
            Ok(r)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_listed_decoder_is_dispatched_and_others_are_unsupported() {
        let names: Vec<&str> = decoders().collect();
        let mut unique = names.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), names.len());
        let bytes = EvidenceBytes::default();
        let (context, limits) = (Context::default(), Limits::default());
        let unsupported = |result: Result<Report>| {
            result.is_ok_and(|report| report.json().encode().contains("no_depth_decoder"))
        };
        for name in names {
            assert!(
                !unsupported(decode(name, &bytes, &context, &limits)),
                "{name}"
            );
        }
        assert!(unsupported(decode("nonesuch", &bytes, &context, &limits)));
    }
}
