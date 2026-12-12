//! Every public whole-unit framer refuses an empty unit as truncated and a
//! unit above `framing::MAX_FRAME` as over budget, before it scans.
use pcap_evidence_core::{ErrorCode, Result};
use pcap_evidence_protocols::framing::{Frame, MAX_FRAME};
use pcap_evidence_protocols::it::TextProtocol;
use pcap_evidence_protocols::{
    bacnet, cip, fieldbus, iec104, iec61850, industrial, iso, it, mac154, opcua, stp,
};

type Framer = fn(&[u8]) -> Result<Frame>;

fn framers() -> Vec<(&'static str, Framer)> {
    vec![
        ("goose", |b| iec61850::frame::iec61850(true, b)),
        ("sv", |b| iec61850::frame::iec61850(false, b)),
        ("hart", industrial::hart),
        ("fins_udp", industrial::fins_udp),
        ("fins_tcp", industrial::fins_tcp),
        ("ads", industrial::ads),
        ("melsec", industrial::melsec),
        ("phasor", industrial::phasor),
        ("bgp", it::bgp),
        ("netflow", it::netflow),
        ("ipfix", it::ipfix),
        ("mqtt", |b| {
            pcap_evidence_protocols::mqtt::Direction::default().decode(b)
        }),
        ("ptp", pcap_evidence_protocols::ptp::decode),
        ("smtp", pcap_evidence_protocols::smtp::decode),
        ("socketcan", pcap_evidence_protocols::socketcan::decode),
        ("mac154", |b| mac154::decode(b, false)),
        ("mac154_fcs", |b| mac154::decode(b, true)),
        ("lldp", pcap_evidence_protocols::lldp::decode),
        ("snmp", it::snmp),
        ("ftp", |b| it::text_protocol(TextProtocol::Ftp, b)),
        ("pop3", |b| it::text_protocol(TextProtocol::Pop3, b)),
        ("imap", |b| it::text_protocol(TextProtocol::Imap, b)),
        ("tftp", it::tftp),
        ("telnet", it::telnet),
        ("sip", it::sip),
        ("sip_datagram", it::sip_datagram),
        ("rtp", it::rtp),
        ("pptp", it::pptp),
        ("bacnet_ip", bacnet::frame::bacnet_ip),
        ("mstp", bacnet::frame::mstp),
        ("mms", iso::frame::mms),
        ("s7", iso::frame::s7),
        ("iec104", iec104::frame::iec104),
        ("ethercat", fieldbus::frame::ethercat),
        ("profinet", fieldbus::frame::profinet),
        ("powerlink", fieldbus::frame::powerlink),
        ("opc", opcua::frame::opc),
        ("enip", cip::frame::enip),
        ("stp", stp::frame::stp),
    ]
}

#[test]
fn empty_units_are_truncated() {
    for (name, framer) in framers() {
        let error = framer(&[]).unwrap_err();
        assert_eq!(error.code, ErrorCode::Truncated, "{name}");
    }
}

#[test]
fn units_above_the_frame_cap_exceed_the_input_budget() {
    let big = vec![0u8; MAX_FRAME + 1];
    for (name, framer) in framers() {
        let error = framer(&big).unwrap_err();
        assert_eq!(
            (error.code, error.field),
            (ErrorCode::LimitExceeded, "protocol_input"),
            "{name}"
        );
    }
}
