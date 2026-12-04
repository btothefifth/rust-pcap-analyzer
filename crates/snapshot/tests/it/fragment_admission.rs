//! Fragment reassembly identity, source order, deadlines and budget admission.
use crate::common::*;
use pcap_evidence_core::fragment::{FragmentOutcome, FragmentReassembler};
use pcap_evidence_core::provenance::EvidenceBytes;
use pcap_evidence_core::wire::{Checksum, Datagram, FragmentInfo};
use pcap_evidence_core::Limits;

fn fragment(frame: u64, offset: usize, more: bool, protocol: u8, bytes: &[u8]) -> Datagram {
    Datagram {
        scope: scope(),
        source: "2001:db8::1".parse().unwrap(),
        destination: "2001:db8::2".parse().unwrap(),
        protocol,
        ipv6: true,
        network_header_len: 48,
        declared_payload_len: bytes.len(),
        fragment: Some(FragmentInfo {
            id: 123,
            offset,
            more,
        }),
        payload: EvidenceBytes::from_packet(bytes, id(frame), 0),
        ip_checksum: Checksum::NotPresent,
        checksum_context: pcap_evidence_core::wire::ChecksumContext::BaseAddresses,
    }
}

#[test]
fn ipv6_nonzero_next_header_does_not_split_reassembly_identity() {
    let mut r = FragmentReassembler::new(Limits::default()).unwrap();
    assert!(matches!(
        r.push(fragment(1, 8, false, 6, b"ijklmnop"), 1).unwrap(),
        FragmentOutcome::Pending
    ));
    match r.push(fragment(2, 0, true, 17, b"abcdefgh"), 2).unwrap() {
        FragmentOutcome::Complete(d, ids) => {
            assert_eq!(d.protocol, 17);
            assert_eq!(d.payload.data(), b"abcdefghijklmnop");
            assert_eq!(ids.len(), 2);
        }
        _ => panic!("offset-zero Next Header must govern one complete datagram"),
    }
}

#[test]
fn ipv6_next_header_variation_cannot_hide_an_overlap() {
    let mut r = FragmentReassembler::new(Limits::default()).unwrap();
    r.push(fragment(1, 0, true, 17, b"abcdefgh"), 1).unwrap();
    match r.push(fragment(2, 0, true, 6, b"XXXXXXXX"), 2).unwrap() {
        FragmentOutcome::Rejected(n) => assert_eq!(n.code, "ipv6_overlapping_fragments"),
        _ => panic!("overlap must not create a separate protocol-keyed set"),
    }
}

#[test]
fn identical_ipv4_overlap_uses_offset_order_for_source_spans() {
    let data = (0..40u8).collect::<Vec<_>>();
    for order in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let mut r = FragmentReassembler::new(Limits::default()).unwrap();
        let ranges = [0..16, 16..32, 8..32, 32..40];
        for i in order.into_iter().chain([3]) {
            let range = ranges[i].clone();
            let mut part = fragment(i as u64 + 1, range.start, i != 3, 17, &data[range]);
            part.ipv6 = false;
            part.source = "192.0.2.1".parse().unwrap();
            part.destination = "192.0.2.2".parse().unwrap();
            if let FragmentOutcome::Complete(d, _) = r.push(part, i as u64 + 1).unwrap() {
                assert_eq!(i, 3);
                assert_eq!(d.payload.data(), &data);
                let spans: Vec<_> = d
                    .payload
                    .spans()
                    .iter()
                    .map(|s| (s.start, s.end, s.packet.frame, s.packet_start))
                    .collect();
                assert_eq!(spans, [(0, 16, 1, 0), (16, 32, 3, 8), (32, 40, 4, 0)]);
            } else {
                assert_ne!(i, 3);
            }
        }
    }
}

#[test]
fn fragment_deadline_keeps_original_strict_boundary() {
    let limits = Limits {
        fragment_frame_lifetime: 2,
        ..Limits::default()
    };
    let mut r = FragmentReassembler::new(limits).unwrap();
    r.push(fragment(10, 0, true, 17, b"abcdefgh"), 10).unwrap();
    assert!(r.expire(12).is_empty());
    assert_eq!(r.expire(13)[0].code, "fragment_expired");
    assert!(r.expire(14).is_empty());
}

#[test]
fn rejected_fragment_admission_does_not_leave_state_or_contributors() {
    let mut r = FragmentReassembler::new(Limits {
        max_retained_payload: 4,
        ..Limits::default()
    })
    .unwrap();
    assert!(r.push(fragment(1, 0, true, 17, b"abcdefgh"), 1).is_err());
    assert!(r.finish().is_empty());
    let mut valid = FragmentReassembler::new(Limits {
        max_retained_payload: 8,
        ..Limits::default()
    })
    .unwrap();
    assert!(matches!(
        valid
            .push(fragment(1, 0, true, 17, b"abcdefgh"), 1)
            .unwrap(),
        FragmentOutcome::Pending
    ));
    assert_eq!(valid.finish()[0].packets, vec![id(1)]);
}

#[test]
fn fragment_budget_failure_does_not_change_existing_terminal_length() {
    let mut r = FragmentReassembler::new(Limits {
        max_retained_payload: 12,
        ..Limits::default()
    })
    .unwrap();
    r.push(fragment(1, 0, true, 17, b"abcdefgh"), 1).unwrap();
    assert!(r.push(fragment(2, 8, false, 17, b"ijklmnop"), 2).is_err());
    match r.push(fragment(3, 8, false, 17, b"ijkl"), 3).unwrap() {
        FragmentOutcome::Complete(d, contributors) => {
            assert_eq!(d.payload.data(), b"abcdefghijkl");
            assert_eq!(contributors, vec![id(1), id(3)]);
        }
        _ => {
            panic!("rejected 16-byte terminal candidate must not poison a valid 12-byte completion")
        }
    }
}
