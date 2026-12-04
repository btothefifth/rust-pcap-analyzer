//! DNP3 carried in single UDP datagrams.
use crate::common::*;
use pcap_evidence::datagram;
use pcap_evidence::engine::{self, Config, Disposition};
use pcap_evidence_core::Limits;
use pcap_evidence_testkit::capture::{Pcap, LINKTYPE_IPV4};
use pcap_evidence_testkit::dnp3::user_data_frame as dnp_frame;
use pcap_evidence_testkit::packet::{Ipv4, Udp, PROTOCOL_UDP};

fn udp_capture(payloads: &[Vec<u8>]) -> Vec<u8> {
    // Raw IPv4 link type, one UDP datagram per second, UDP checksum absent.
    let packets: Vec<Vec<u8>> = payloads
        .iter()
        .map(|payload| {
            Ipv4::new([10, 0, 0, 1], [10, 0, 0, 2], PROTOCOL_UDP)
                .packet(&Udp::new(12000, 20000).datagram(payload))
        })
        .collect();
    Pcap::new(LINKTYPE_IPV4)
        .packets(&packets, |index| (index as u32 + 1, 0))
        .bytes()
}

#[test]
fn udp_dnp3_reaches_engine_and_report_with_original_contributors() {
    let capture = udp_capture(&[dnp_frame(&[0xc0, 0xc0, 1, 0x3c, 2, 6], 1, 2)]);
    let parsed = engine::analyze(&capture, Config::default()).unwrap();
    assert_eq!(parsed.datagrams.len(), 1);
    assert!(parsed.flows().is_empty());
    assert!(matches!(parsed.packets[0].disposition, Disposition::Udp));
    assert_eq!(parsed.datagrams[0].packets, vec![parsed.packets[0].id]);
    let dnp = parsed.datagrams[0].data.as_ref().unwrap();
    assert_eq!(dnp.messages().len(), 1);
    assert!(dnp.messages()[0].complete());
    let json = pcap_evidence::report::analysis(&parsed, true).encode();
    assert!(json.contains("udp_applications"));
    assert!(json.contains("single_udp_datagram_no_cross_datagram_state"));
}

#[test]
fn independent_udp_datagrams_never_supply_a_reliable_byte_stream() {
    let first = evidence(&dnp_frame(&[0x40, 0xc0, 1], 1, 2), 1);
    let last = evidence(&dnp_frame(&[0x81, 0x3c, 2, 6], 1, 2), 2);
    for bytes in [&first, &last] {
        let parsed = datagram::decode_dnp3_datagram(bytes, &Limits::default()).unwrap();
        assert!(parsed.messages().iter().all(|m| !m.complete()));
        assert!(!parsed.issues().is_empty());
    }
}

#[test]
fn crc_failure_in_udp_is_a_diagnostic_not_a_clean_application() {
    let mut frame = dnp_frame(&[0xc0, 0xc0, 1], 1, 2);
    frame[10] ^= 1;
    let analysis = engine::analyze(&udp_capture(&[frame]), Config::default()).unwrap();
    assert_eq!(analysis.datagrams.len(), 1);
    assert!(analysis.has_diagnostics());
    assert!(analysis.datagrams[0]
        .data
        .as_ref()
        .unwrap()
        .messages()
        .is_empty());
}
