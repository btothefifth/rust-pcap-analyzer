//! The fixed claims of the protocol renderings ([`pcap_evidence_core::claims`]).
//! Each renderer places its table's members where the object states them.
pub use pcap_evidence_core::claims::members;
use pcap_evidence_core::claims::Claims;

/// A depth report (`pcap-evidence.depth.v2`) and a protocol report
/// ([`crate::api::report`]).
pub const REPORT: Claims = &[
    ("device_effect_established", false),
    ("normative_conformance_certified", false),
];
/// An object that describes a request or a transfer but not its effect: a
/// failed report, a CIP service, a DNP3 file reconciliation, a Modbus field
/// alternative set.
pub const DEVICE_EFFECT: Claims = &[("device_effect_established", false)];
/// A DNP3 control relay output block: the command, not its physical result.
pub const CONTROL_OPERATION: Claims = &[("physical_operation_verified", false)];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_claim_is_false_and_made_once_per_object() {
        assert!(pcap_evidence_core::claims::all_false_and_unique(&[
            REPORT,
            DEVICE_EFFECT,
            CONTROL_OPERATION
        ]));
    }
}
