use pcap_evidence_core::provenance::{EvidenceBytes, PacketId};
use pcap_evidence_protocols::dnp3::{workflow, FunctionCode, MessageClass};
use pcap_evidence_protocols::report::{Limits, Status};

fn apdu(bytes: &[u8]) -> EvidenceBytes {
    EvidenceBytes::from_packet(
        bytes,
        PacketId {
            capture: [1; 32],
            frame: 1,
            record_offset: 24,
        },
        54,
    )
}

#[test]
fn every_wire_value_round_trips_through_the_one_table() {
    for wire in 0..=u8::MAX {
        let code = FunctionCode::from_wire(wire);
        assert_eq!(code.to_wire(), wire);
        let defined = matches!(wire, 0x00..=0x21 | 0x81..=0x83);
        assert_eq!(!matches!(code, FunctionCode::Unknown(_)), defined, "{wire}");
        assert_eq!(code.as_str() == "unknown", !defined, "{wire}");
        assert_eq!(code.is_request(), matches!(wire, 0x01..=0x1f), "{wire}");
        assert_eq!(code.is_response(), matches!(wire, 0x81..=0x83), "{wire}");
        assert_eq!(
            code.is_authentication(),
            matches!(wire, 0x1d | 0x20 | 0x21 | 0x83),
            "{wire}"
        );
        assert_eq!(code.suppresses_response(), matches!(wire, 6 | 8 | 10 | 12));
        assert_eq!(code.is_header_only(), matches!(wire, 0 | 23 | 24));
    }
    assert_eq!(FunctionCode::from_wire(0x81).as_str(), "response");
    assert_eq!(FunctionCode::from_wire(0x14).as_str(), "enable_unsolicited");
}

/// IEEE 1815-2012 Table 4-1 assigns 0x1F (31) to ACTIVATE_CONFIG, a request
/// answered by an ordinary response; the Step Function I/O `FunctionCode` listing
/// in `docs/SOURCES.md` agrees. The reassembler therefore classes it as a
/// request, while the workflow subset reports it as typed unsupported rather than
/// reserved (`docs/DNP3_WORKFLOWS.md`). Before P5.2 the root decoder and the
/// workflow verifier each had their own range for this code.
#[test]
fn function_31_is_activate_configuration_a_request_outside_the_workflow_subset() {
    let code = FunctionCode::from_wire(31);
    assert_eq!(code, FunctionCode::ActivateConfiguration);
    assert_eq!(code.as_str(), "activate_configuration");
    assert!(code.is_request());
    assert!(!code.is_authentication());
    assert_eq!(code.class(false), MessageClass::Request);
    assert_eq!(code.class(true), MessageClass::Unknown);
    let raw = apdu(&[0xc0, 31]);
    assert_eq!(workflow::header(&raw).unwrap().function(), 31);
    let report = workflow::application(&raw, Limits::default()).unwrap();
    assert_eq!(report.status(), Status::Unsupported);
    assert_eq!(
        report.issues().last().unwrap().code,
        "dnp3_workflow_outside_subset"
    );
}

#[test]
fn reassembly_classes_follow_the_function_and_uns_bit() {
    assert_eq!(FunctionCode::Confirm.class(true), MessageClass::Confirm);
    assert_eq!(FunctionCode::Read.class(false), MessageClass::Request);
    assert_eq!(FunctionCode::Response.class(false), MessageClass::Response);
    assert_eq!(FunctionCode::Response.class(true), MessageClass::Unknown);
    assert_eq!(
        FunctionCode::UnsolicitedResponse.class(true),
        MessageClass::Unsolicited
    );
    assert_eq!(
        FunctionCode::UnsolicitedResponse.class(false),
        MessageClass::Unknown
    );
    for code in [0x20, 0x21, 0x83, 0x22, 0x80, 0xff] {
        assert_eq!(
            FunctionCode::from_wire(code).class(false),
            MessageClass::Unknown
        );
    }
}
