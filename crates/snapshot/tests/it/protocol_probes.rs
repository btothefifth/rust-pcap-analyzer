//! Content probes and the probe registry.
use crate::common::*;
use pcap_evidence::protocol::*;
use pcap_evidence_core::ErrorCode;
use pcap_evidence_testkit::dnp3::user_data_frame as dnp_frame;

#[test]
fn dnp_probe_checks_all_crcs_and_does_not_require_a_standard_port() {
    let mut frame = dnp_frame(&[0xc0, 0xc0, 1], 1, 2);
    let inspect = |bytes: &[u8]| {
        Dnp3Probe.probe(&ProbeInput {
            transport: ProbeTransport::Tcp,
            source_port: 1234,
            destination_port: 4321,
            prefix: bytes,
        })
    };
    assert!(matches!(
        inspect(&frame),
        ProbeResult::Match {
            strength: ProbeStrength::CompleteFrameChecksums,
            ..
        }
    ));
    frame[10] ^= 1;
    assert_eq!(inspect(&frame), ProbeResult::NoMatch);
}

#[test]
fn modbus_probe_is_explicitly_weak_and_tcp_only() {
    let bytes = adu(&[3, 0, 0, 0, 1]);
    let input = ProbeInput {
        transport: ProbeTransport::Tcp,
        source_port: 1234,
        destination_port: 4321,
        prefix: &bytes,
    };
    assert!(matches!(
        ModbusProbe.probe(&input),
        ProbeResult::Match {
            strength: ProbeStrength::HeaderStructure,
            ..
        }
    ));
    assert_eq!(
        ModbusProbe.probe(&ProbeInput {
            transport: ProbeTransport::Udp,
            ..input
        }),
        ProbeResult::NoMatch
    );
}

#[test]
fn probe_registry_bounds_and_duplicate_names_are_explicit() {
    let mut registry = ProbeRegistry::new(1, 1).unwrap();
    registry.register(Box::new(Dnp3Probe)).unwrap();
    assert!(registry.register(Box::new(Dnp3Probe)).is_err());
    assert!(registry
        .inspect(&ProbeInput {
            transport: ProbeTransport::Tcp,
            source_port: 0,
            destination_port: 0,
            prefix: &[5, 0x64]
        })
        .is_err());
}

#[test]
fn probe_request_for_unreachable_prefix_is_a_budget_error() {
    let mut registry = ProbeRegistry::new(1, 1).unwrap();
    registry.register(Box::new(Dnp3Probe)).unwrap();
    let error = registry
        .inspect(&ProbeInput {
            transport: ProbeTransport::Tcp,
            source_port: 0,
            destination_port: 0,
            prefix: &[5],
        })
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::LimitExceeded);
}
