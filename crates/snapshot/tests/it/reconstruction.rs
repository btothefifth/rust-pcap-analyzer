use crate::common;
use common::*;
use pcap_evidence_core::fragment::{FragmentOutcome, FragmentReassembler, PrefixInspector};
use pcap_evidence_core::provenance::EvidenceBytes;
use pcap_evidence_core::provenance::PacketId;
use pcap_evidence_core::tcp::*;
use pcap_evidence_core::wire::*;
use pcap_evidence_core::{ErrorCode, Limits};
use pcap_evidence_testkit::tiny_capture as small_tcp;

#[test]
fn sequence_wrap_and_half_space_ambiguity() {
    assert_eq!(sequence_delta(3, u32::MAX - 2).unwrap(), 6);
    assert_eq!(sequence_delta(u32::MAX - 2, 3).unwrap(), -6);
    assert_eq!(
        sequence_delta(0x8000_0000, 0).unwrap_err().code,
        ErrorCode::SequenceAmbiguous
    );
}
#[test]
fn out_of_order_and_identical_retransmission_do_not_duplicate_stream() {
    let mut s = StreamAssembler::new(Some(1000), Limits::default()).unwrap();
    s.push(1004, evidence(b"def", 1)).unwrap();
    s.push(1001, evidence(b"abc", 2)).unwrap();
    s.push(1001, evidence(b"abc", 3)).unwrap();
    let r = s.finish(OverlapPolicy::RejectConflict).unwrap();
    assert_eq!(r.chunks.len(), 1);
    assert_eq!(r.chunks[0].bytes.data(), b"abcdef");
    assert_eq!(r.duplicate_observed_bytes, 3);
    assert!(r.gaps.is_empty());
    assert_eq!(r.chunks[0].bytes.spans()[0].packet.frame, 2);
    assert!(r.chunks[0].bytes.validate());
}
#[test]
fn conflicting_overlap_is_an_explicit_gap_not_fabricated_payload() {
    let mut s = StreamAssembler::new(Some(1000), Limits::default()).unwrap();
    s.push(1001, evidence(b"abcdef", 1)).unwrap();
    s.push(1004, evidence(b"XYZ", 2)).unwrap();
    let r = s.finish(OverlapPolicy::RejectConflict).unwrap();
    assert_eq!(r.chunks[0].bytes.data(), b"abc");
    assert_eq!(r.chunks.len(), 1);
    assert_eq!((r.gaps[0].start, r.gaps[0].end), (3, 6));
    assert_eq!(r.gaps[0].reason, "conflicting_capture_bytes");
    assert_eq!(r.conflicts[0].packets, vec![id(1), id(2)]);
}
#[test]
fn explicit_first_last_policies_preserve_conflict_diagnostics() {
    for (policy, expected) in [
        (OverlapPolicy::FirstObserved, &b"abcdef"[..]),
        (OverlapPolicy::LastObserved, &b"abcXYZ"[..]),
    ] {
        let mut s = StreamAssembler::new(Some(1000), Limits::default()).unwrap();
        s.push(1001, evidence(b"abcdef", 1)).unwrap();
        s.push(1004, evidence(b"XYZ", 2)).unwrap();
        let r = s.finish(policy).unwrap();
        assert_eq!(r.chunks[0].bytes.data(), expected);
        assert_eq!(r.conflicts.len(), 1);
        assert!(r.gaps.is_empty());
    }
}
#[test]
fn missing_middle_keeps_two_contiguous_chunks() {
    let mut s = StreamAssembler::new(Some(1000), Limits::default()).unwrap();
    s.push(1001, evidence(b"abc", 1)).unwrap();
    s.push(1007, evidence(b"ghi", 2)).unwrap();
    let r = s.finish(OverlapPolicy::RejectConflict).unwrap();
    assert_eq!(r.chunks.len(), 2);
    assert_eq!(r.chunks[1].offset, 6);
    assert_eq!((r.gaps[0].start, r.gaps[0].end), (3, 6));
}
#[test]
fn syn_and_fin_expose_missing_edges() {
    let mut s = StreamAssembler::new(Some(1000), Limits::default()).unwrap();
    s.push(1004, evidence(b"def", 1)).unwrap();
    s.end_at(1010).unwrap();
    let r = s.finish(OverlapPolicy::RejectConflict).unwrap();
    assert_eq!(r.gaps.len(), 2);
    assert_eq!((r.gaps[0].start, r.gaps[0].end), (0, 3));
    assert_eq!((r.gaps[1].start, r.gaps[1].end), (6, 9));
}
#[test]
fn no_payload_with_observed_syn_fin_still_reports_missing_bytes() {
    let mut s = StreamAssembler::new(Some(10), Limits::default()).unwrap();
    s.end_at(20).unwrap();
    let r = s.finish(OverlapPolicy::RejectConflict).unwrap();
    assert!(r.chunks.is_empty());
    assert_eq!((r.gaps[0].start, r.gaps[0].end), (0, 9));
}
#[test]
fn bytes_the_other_side_acknowledged_are_missing_if_nothing_holds_them() {
    // The SYN position, what is captured, the acknowledged range, the FIN, the gaps.
    type Case<'a> = (
        Option<u32>,
        &'a [(u32, &'a [u8])],
        (u32, u32),
        Option<u32>,
        &'a [(i64, i64)],
    );
    let data: &[(u32, &[u8])] = &[(1001, b"abcd")];
    let cases: [Case<'_>; 12] = [
        // Everything acknowledged was captured.
        (Some(1000), data, (1001, 1005), None, &[]),
        // The end is missing.
        (Some(1000), data, (1001, 1010), None, &[(4, 9)]),
        // One more number is the FIN, which was not captured either.
        (Some(1000), data, (1001, 1006), None, &[]),
        (Some(1000), data, (1001, 1006), Some(1005), &[]),
        // The FIN says where the stream ends.
        (Some(1000), data, (1001, 1010), Some(1007), &[(4, 6)]),
        // No byte of this direction was captured, with and without its SYN.
        (Some(1000), &[], (1001, 1010), None, &[(0, 9)]),
        (Some(1000), &[], (1001, 1002), None, &[]),
        (None, &[], (5000, 5012), None, &[(0, 12)]),
        (None, &[], (5000, 5000), None, &[]),
        // The capture began within the connection. The other side was behind.
        (None, data, (991, 1005), None, &[(-10, 0)]),
        (None, data, (1001, 1005), None, &[]),
        // A number that is too far away belongs to something else.
        (None, data, (1001, 900_000_000), None, &[]),
    ];
    for (n, (syn, segments, (from, to), fin, gaps)) in cases.into_iter().enumerate() {
        let mut s = StreamAssembler::new(syn, Limits::default()).unwrap();
        for (at, bytes) in segments {
            s.push(*at, evidence(bytes, 1)).unwrap();
        }
        if let Some(fin) = fin {
            s.end_at(fin).unwrap();
        }
        s.acknowledged(from, to);
        let found = s.finish(OverlapPolicy::RejectConflict).unwrap();
        let found: Vec<_> = found.gaps.iter().map(|gap| (gap.start, gap.end)).collect();
        assert_eq!(found, gaps, "case {n}");
    }
}
#[test]
fn a_capture_of_one_direction_does_not_claim_that_nothing_was_answered() {
    let poll = |id: u16| pcap_evidence_testkit::modbus::adu(id, 1, &[3, 0, 100, 0, 1]);
    let run = |acknowledged: [u32; 2]| {
        let frames = [
            small_tcp::tcp(false, 100, acknowledged[0], 0x18, &poll(1)),
            small_tcp::tcp(false, 112, acknowledged[1], 0x18, &poll(2)),
        ];
        let config = pcap_evidence::engine::Config {
            modbus_ports: vec![2000],
            ..Default::default()
        };
        let analysis =
            pcap_evidence::engine::analyze(&small_tcp::capture(&frames), config).unwrap();
        let reasons = analysis.transactions.iter().map(|t| t.verdict.reason());
        reasons.collect::<Vec<_>>()
    };
    // The client goes on to acknowledge an answer that the capture does not hold.
    assert_eq!(run([500, 511]), ["response_may_lie_in_transport_loss"; 2]);
    assert_eq!(run([500, 500]), ["response_not_observed"; 2]);
}
#[test]
fn a_reset_tells_what_its_sender_had_only_if_it_goes_on_in_its_own_stream() {
    let gaps = |sequence: u32| {
        let frames = [
            small_tcp::tcp(false, 100, 500, 0x18, &[7; 12]),
            small_tcp::tcp(true, 500, 112, 0x10, &[]),
            small_tcp::tcp(false, sequence, 511, 0x14, &[]),
        ];
        let analysis =
            pcap_evidence::engine::analyze(&small_tcp::capture(&frames), Default::default())
                .unwrap();
        let streams = analysis.flows()[0].streams.iter().flatten();
        let gaps = streams.flat_map(|s| &s.gaps);
        gaps.map(|gap| (gap.start, gap.end)).collect::<Vec<_>>()
    };
    assert_eq!(gaps(112), [(0, 11)]);
    assert_eq!(gaps(90), []);
}
#[test]
fn acknowledgements_from_around_the_capture_prove_no_loss() {
    // The server sends 11 bytes at 520, in a capture that begins within the connection.
    // Then the client acknowledges these numbers.
    let gaps = |numbers: &[u32]| {
        let mut frames = vec![small_tcp::tcp(true, 520, 100, 0x18, &[7; 11])];
        frames.extend(
            numbers
                .iter()
                .map(|&n| small_tcp::tcp(false, 100, n, 0x10, &[])),
        );
        let analysis =
            pcap_evidence::engine::analyze(&small_tcp::capture(&frames), Default::default())
                .unwrap();
        let streams = analysis.flows()[0].streams.iter().flatten();
        let gaps = streams.flat_map(|s| &s.gaps);
        gaps.map(|gap| (gap.start, gap.end)).collect::<Vec<_>>()
    };
    assert_eq!(gaps(&[520, 531]), []);
    // The bytes from 500 to 520 were on their way when the capture began.
    assert_eq!(gaps(&[500, 510, 520, 531]), []);
    assert_eq!(gaps(&[500]), []);
    assert_eq!(gaps(&[531, 542]), [(11, 22)]);
    // Numbers never go back, so three lower ones after it show that one is wrong.
    assert_eq!(gaps(&[900, 531, 531, 531]), []);
    assert_eq!(gaps(&[900, 531, 542, 531, 531]), [(11, 22)]);
    // One that is too far away does not hide the loss.
    assert_eq!(gaps(&[531, 542, 500_000_000]), [(11, 22)]);
}
#[test]
fn only_bytes_can_answer_what_their_sender_had_got() {
    let frames = [
        small_tcp::tcp(false, 100, 500, 0x18, &[7; 12]),
        small_tcp::tcp(true, 500, 112, 0x18, &[8; 11]),
        small_tcp::tcp(false, 112, 511, 0x18, &[7; 12]),
        small_tcp::tcp(true, 511, 124, 0x10, &[]),
    ];
    let capture = small_tcp::capture(&frames);
    let analysis = pcap_evidence::engine::analyze(&capture, Default::default()).unwrap();
    let mut answered = [0, 1].map(|direction| analysis.flows()[0].answered(direction));
    answered.sort_unstable();
    assert_eq!(answered, [Some(11), Some(12)]);
}
#[test]
fn a_keep_alive_is_no_other_version_of_the_last_byte() {
    let mut s = StreamAssembler::new(Some(1000), Limits::default()).unwrap();
    // Before the first byte it has the number of the SYN, which no byte of the stream has.
    assert!(s.is_keep_alive(1000, b"x", Some(1001)) && s.is_keep_alive(1000, b"x", None));
    assert!(!s.is_keep_alive(1000, b"xy", Some(1002)) && !s.is_keep_alive(1001, b"x", Some(1002)));
    s.push(1001, evidence(b"abc", 1)).unwrap();
    s.push(1002, evidence(b"b", 2)).unwrap();
    assert!(s.is_keep_alive(1003, b"x", Some(1004)));
    // The other side may not have the byte, or it is not the last one, or there is more.
    assert!(!s.is_keep_alive(1003, b"x", Some(1003)));
    assert!(!s.is_keep_alive(1003, b"x", None));
    assert!(!s.is_keep_alive(1002, b"x", Some(1003)));
    assert!(!s.is_keep_alive(1002, b"xy", Some(1004)));
    // The same byte is a copy, as any other.
    assert!(!s.is_keep_alive(1003, b"c", Some(1004)));
    // A byte that nobody captured stays missing.
    s.push(1006, evidence(b"f", 3)).unwrap();
    assert!(!s.is_keep_alive(1004, b"x", Some(1005)));
    assert!(s.is_keep_alive(1006, b"x", Some(1007)));
}
#[test]
fn data_after_fin_position_cannot_be_called_a_valid_stream() {
    let mut s = StreamAssembler::new(Some(1000), Limits::default()).unwrap();
    s.push(1001, evidence(b"abcdef", 1)).unwrap();
    s.end_at(1004).unwrap();
    assert_eq!(
        s.finish(OverlapPolicy::RejectConflict).unwrap_err().code,
        ErrorCode::SequenceAmbiguous
    );
}
#[test]
fn payload_before_syn_and_excessive_span_rejected() {
    let mut s = StreamAssembler::new(Some(1000), Limits::default()).unwrap();
    assert!(s.push(999, evidence(b"x", 1)).is_err());
    assert_eq!(
        s.push(1001 + 5 * 1024 * 1024, evidence(b"x", 2))
            .unwrap_err()
            .code,
        ErrorCode::LimitExceeded
    );
}
#[test]
fn omitted_handshake_checks_all_provisional_fin_positions_across_wrap() {
    let first = u32::MAX - 3;
    for (offset, survives) in [(0u32, true), (8, true), (9, false)] {
        for reverse_fins in [false, true] {
            let witness = |omitted: &[u8]| {
                let mut tracker = TcpTracker::new(
                    Limits {
                        max_stream_span: 8,
                        ..Limits::default()
                    },
                    100,
                )
                .unwrap();
                let reverse = |mut segment: TcpSegment| {
                    std::mem::swap(&mut segment.source, &mut segment.destination);
                    segment
                };
                let mut fins = [first - 1, first.wrapping_add(offset)];
                if reverse_fins {
                    fins.reverse();
                }
                let packets = [
                    segment(100, 0, 2, b"", 1),
                    reverse(segment(first.wrapping_add(4), 101, 0x10, b"", 2)),
                    reverse(segment(fins[0], 101, 0x11, b"", 3)),
                    reverse(segment(fins[1], 101, 0x11, b"", 4)),
                    segment(101, 0, 0x11, b"", 5),
                ];
                for (i, packet) in packets.into_iter().enumerate() {
                    let assigned = tracker
                        .ingest(scope(), id(i as u64 + 1), None, packet)
                        .unwrap();
                    assert!(matches!(assigned, Assignment::Assigned { flow_id: 0, .. }));
                }
                let header = reverse(segment(first - 1, 101, 0x12, omitted, 6)).header();
                tracker
                    .observe_header(scope(), id(6), None, header, HeaderDisposition::Omitted)
                    .unwrap();
                let flows = tracker.finish(OverlapPolicy::RejectConflict).unwrap();
                flows[0].uncertain_payload
            };
            assert_eq!(witness(b"x"), (!survives).then_some(id(6)));
            assert_eq!(witness(b""), None);
        }
    }
}

#[test]
fn failed_handshake_reconciliation_preserves_retained_inputs() {
    let mut tracker = TcpTracker::new(
        Limits {
            max_correlation_checks: 1,
            ..Limits::default()
        },
        100,
    )
    .unwrap();
    tracker
        .ingest(scope(), id(1), Some(1), segment(1000, 0, 2, b"", 1))
        .unwrap();
    let reverse = |mut s: TcpSegment| {
        std::mem::swap(&mut s.source, &mut s.destination);
        s
    };
    for (frame, sequence) in [(2, 450), (3, 454)] {
        tracker
            .ingest(
                scope(),
                id(frame),
                Some(i128::from(frame)),
                reverse(segment(sequence, 1001, 0x18, b"data", frame)),
            )
            .unwrap();
    }
    let correction = reverse(segment(500, 1001, 0x12, b"", 4));
    let err = tracker
        .ingest(scope(), id(4), Some(4), correction)
        .unwrap_err();
    assert_eq!(err.field, "unretained_tcp_generation_checks");
    assert_eq!(tracker.retained_payload_bytes(), 8);
    let flows = tracker.finish(OverlapPolicy::RejectConflict).unwrap();
    assert_eq!(flows.len(), 1);
    assert_eq!(flows[0].syn, [Some(1000), None]);
    assert!(flows[0].outside_syn_span.is_empty());
    assert_eq!(
        flows[0].streams[1].as_ref().unwrap().chunks[0].bytes.data(),
        b"datadata"
    );
}

#[test]
fn connection_reuse_creates_generation_and_same_syn_is_not_recounted() {
    let mut t = TcpTracker::new(Limits::default(), 120_000_000_000).unwrap();
    let first = t
        .ingest(scope(), id(1), Some(0), segment(1000, 0, 2, b"", 1))
        .unwrap();
    let repeat = t
        .ingest(scope(), id(2), Some(1), segment(1000, 0, 2, b"", 2))
        .unwrap();
    assert!(matches!(first, Assignment::Assigned { flow_id: 0, .. }));
    assert!(matches!(repeat, Assignment::Assigned { flow_id: 0, .. }));
    let next = t
        .ingest(scope(), id(3), Some(2), segment(20_000_000, 0, 2, b"", 3))
        .unwrap();
    assert!(matches!(next, Assignment::Assigned { flow_id: 1, .. }));
    let flows = t.finish(OverlapPolicy::RejectConflict).unwrap();
    assert_eq!(flows.len(), 2);
    assert_eq!(flows[1].generation, 2);
}
#[test]
fn closed_generation_does_not_absorb_post_close_non_syn() {
    let mut t = TcpTracker::new(Limits::default(), 120_000_000_000).unwrap();
    t.ingest(scope(), id(1), Some(0), segment(1000, 0, 2, b"", 1))
        .unwrap();
    t.ingest(scope(), id(2), Some(1), segment(1001, 0, 0x14, b"", 2))
        .unwrap();

    let after_close = t
        .ingest(scope(), id(3), Some(2), segment(1001, 0, 0x10, b"late", 3))
        .unwrap();
    assert!(matches!(
        after_close,
        Assignment::Unassigned {
            reason: "closed_generation_requires_syn"
        }
    ));

    let next = t
        .ingest(scope(), id(4), Some(3), segment(9000, 0, 2, b"", 4))
        .unwrap();
    assert!(matches!(next, Assignment::Assigned { flow_id: 1, .. }));
    let flows = t.finish(OverlapPolicy::RejectConflict).unwrap();
    assert_eq!(flows.len(), 2);
    assert!(flows[0].closed);
    assert_eq!(flows[1].generation, 2);
    assert_eq!(
        flows[0].packets.iter().map(|p| p.frame).collect::<Vec<_>>(),
        vec![1, 2]
    );
}
#[test]
fn exact_final_ack_stays_with_two_sided_fin_generation() {
    let mut t = TcpTracker::new(Limits::default(), 120_000_000_000).unwrap();
    t.ingest(scope(), id(1), Some(0), segment(1000, 0, 2, b"", 1))
        .unwrap();

    let mut server_syn_ack = segment(5000, 1001, 0x12, b"", 2);
    server_syn_ack.source = endpoint("10.0.0.2", 20000);
    server_syn_ack.destination = endpoint("10.0.0.1", 40000);
    t.ingest(scope(), id(2), Some(1), server_syn_ack).unwrap();
    t.ingest(scope(), id(3), Some(2), segment(1001, 5001, 0x10, b"", 3))
        .unwrap();
    t.ingest(scope(), id(4), Some(3), segment(1001, 5001, 0x11, b"", 4))
        .unwrap();

    let mut server_fin = segment(5001, 1002, 0x11, b"", 5);
    server_fin.source = endpoint("10.0.0.2", 20000);
    server_fin.destination = endpoint("10.0.0.1", 40000);
    t.ingest(scope(), id(5), Some(4), server_fin).unwrap();

    let final_ack = t
        .ingest(scope(), id(6), Some(5), segment(1002, 5002, 0x10, b"", 6))
        .unwrap();
    assert!(matches!(final_ack, Assignment::Assigned { flow_id: 0, .. }));

    let unrelated_ack = t
        .ingest(scope(), id(7), Some(6), segment(1002, 9000, 0x10, b"", 7))
        .unwrap();
    assert!(matches!(
        unrelated_ack,
        Assignment::Unassigned {
            reason: "closed_generation_requires_syn"
        }
    ));
    let flows = t.finish(OverlapPolicy::RejectConflict).unwrap();
    assert_eq!(
        flows[0].packets.iter().map(|p| p.frame).collect::<Vec<_>>(),
        vec![1, 2, 3, 4, 5, 6]
    );
}
#[test]
fn nearby_generations_leave_ambiguous_segment_unassigned() {
    let mut t = TcpTracker::new(Limits::default(), 100).unwrap();
    t.ingest(scope(), id(1), Some(0), segment(1000, 0, 2, b"", 1))
        .unwrap();
    t.ingest(scope(), id(2), Some(1), segment(2000, 0, 2, b"", 2))
        .unwrap();
    let a = t
        .ingest(scope(), id(3), Some(2), segment(2100, 0, 0x10, b"x", 3))
        .unwrap();
    assert!(
        matches!(a, Assignment::Ambiguous { candidate_flow_ids } if candidate_flow_ids == vec![0, 1])
    );
}
#[test]
fn interface_and_vlan_identity_do_not_merge_flows() {
    let mut t = TcpTracker::new(Limits::default(), 100).unwrap();
    let scopes = [
        scope(),
        Scope {
            interface: 1,
            ..scope()
        },
        Scope {
            vlans: vec![7],
            ..scope()
        },
    ];
    for (i, scope) in scopes.into_iter().enumerate() {
        t.ingest(
            scope,
            id(i as u64 + 1),
            Some(0),
            segment(1000, 0, 2, b"", i as u64 + 1),
        )
        .unwrap();
    }
    assert_eq!(t.finish(OverlapPolicy::RejectConflict).unwrap().len(), 3);
}
#[test]
fn unknown_time_does_not_trigger_idle_expiry_or_time_zero() {
    let mut t = TcpTracker::new(Limits::default(), 100).unwrap();
    t.ingest(scope(), id(1), None, segment(1000, 0, 2, b"", 1))
        .unwrap();
    t.ingest(
        scope(),
        id(2),
        Some(i128::MAX),
        segment(1001, 0, 0x10, b"x", 2),
    )
    .unwrap();
    let flows = t.finish(OverlapPolicy::RejectConflict).unwrap();
    assert_eq!(flows.len(), 1);
    assert!(flows[0].anomalies.contains(&"packet_time_unavailable"));
}
fn fragment(start: usize, more: bool, data: &[u8], frame: u64, ipv6: bool) -> Datagram {
    Datagram {
        scope: scope(),
        source: if ipv6 {
            "::1".parse().unwrap()
        } else {
            "10.0.0.1".parse().unwrap()
        },
        destination: if ipv6 {
            "::2".parse().unwrap()
        } else {
            "10.0.0.2".parse().unwrap()
        },
        protocol: 17,
        ipv6,
        network_header_len: if ipv6 { 48 } else { 20 },
        declared_payload_len: data.len(),
        fragment: Some(FragmentInfo {
            id: 7,
            offset: start,
            more,
        }),
        payload: evidence(data, frame),
        ip_checksum: Checksum::Valid,
        checksum_context: pcap_evidence_core::wire::ChecksumContext::BaseAddresses,
    }
}
#[test]
fn fragment_out_of_order_assembly_conserves_every_packet_reference() {
    let mut r = FragmentReassembler::new(Limits::default()).unwrap();
    assert!(matches!(
        r.push(fragment(8, false, b"ijklmnop", 1, false), 1)
            .unwrap(),
        FragmentOutcome::Pending
    ));
    match r.push(fragment(0, true, b"abcdefgh", 2, false), 2).unwrap() {
        FragmentOutcome::Complete(d, packets) => {
            assert_eq!(d.payload.data(), b"abcdefghijklmnop");
            assert_eq!(packets, vec![id(1), id(2)]);
            assert!(d.payload.validate());
            assert_eq!(d.payload.spans()[0].packet.frame, 2);
        }
        _ => panic!("expected completed datagram"),
    }
}
#[test]
fn conflicting_ipv4_fragments_quarantine_set() {
    let mut r = FragmentReassembler::new(Limits::default()).unwrap();
    r.push(fragment(0, true, b"abcdefgh", 1, false), 1).unwrap();
    assert!(matches!(
        r.push(fragment(0, true, b"ABCDEFGH", 2, false), 2).unwrap(),
        FragmentOutcome::Rejected(_)
    ));
    assert!(matches!(
        r.push(fragment(8, false, b"ijklmnop", 3, false), 3)
            .unwrap(),
        FragmentOutcome::Rejected(_)
    ));
    assert_eq!(r.finish()[0].code, "fragment_quarantine_at_eof");
}
/// A prefix inspector made of a classifier closure and a closure that sees
/// each agreed prefix of a quarantined set.
struct Inspect<F, G>(F, G);
impl<F, G> PrefixInspector<()> for Inspect<F, G>
where
    F: FnMut(&Datagram, &[PacketId]) -> (Option<usize>, Option<()>),
    G: FnMut(&Datagram) -> Option<usize>,
{
    fn inspect(&mut self, prefix: &Datagram, ids: &[PacketId]) -> (Option<usize>, Option<()>) {
        (self.0)(prefix, ids)
    }
    fn inspect_disputed(&mut self, agreed: &Datagram, _: &[PacketId]) -> Option<usize> {
        (self.1)(agreed)
    }
}

#[test]
fn quarantine_exposes_only_the_contiguous_agreed_prefix() {
    // An opaque record spells the alphabet. The two suffix observations
    // disagree at 'l'. Identify the agreed bytes independently of admission.
    let pieces = [
        (0, &b"abcd"[..]),
        (4, &b"efghijkLm"[..]),
        (8, &b"ijklm"[..]),
        (0, &b"abc"[..]),
    ];
    for (order, capacity, expected) in [
        ([0, 2, 1], 3, Some(&b"abcdefghijk"[..])),
        ([0, 2, 1], 2, Some(&b"abcdefghijk"[..])),
        ([2, 1, 0], 3, Some(&b"abcdefghijk"[..])),
        ([1, 2, 0], 3, Some(&b"abcdefghijk"[..])),
        ([3, 2, 1], 3, None),
        ([3, 2, 1], 2, None),
    ] {
        let mut sets = FragmentReassembler::<()>::with_prefix_cache(Limits {
            max_fragments_per_set: capacity,
            ..Limits::default()
        })
        .unwrap();
        let mut observed = None;
        for (index, piece) in order.into_iter().enumerate() {
            let (offset, bytes) = pieces[piece];
            let frame = index as u64 + 1;
            let outcome = sets
                .admit(
                    fragment(offset, true, bytes, frame, false),
                    frame,
                    &[],
                    &mut Inspect(
                        |_: &Datagram, _: &[PacketId]| (Some(5), None),
                        |prefix: &Datagram| {
                            assert!(prefix.fragment.is_some());
                            assert!(prefix.declared_payload_len > prefix.payload.len());
                            for span in prefix.payload.spans() {
                                let (_, source) = pieces[order[span.packet.frame as usize - 1]];
                                let source_start = span.packet_start - 54;
                                let stop = source_start + span.end - span.start;
                                assert_eq!(
                                    &prefix.payload.data()[span.start..span.end],
                                    &source[source_start..stop]
                                );
                            }
                            assert!(prefix.payload.validate());
                            observed = Some(prefix.payload.data().to_vec());
                            None
                        },
                    ),
                )
                .outcome;
            if index >= capacity {
                assert!(matches!(outcome, Err(e) if e.code == ErrorCode::LimitExceeded));
            } else {
                assert!(matches!(
                    outcome.unwrap(),
                    FragmentOutcome::Pending | FragmentOutcome::Rejected(_)
                ));
            }
        }
        assert_eq!(
            observed.as_deref(),
            expected,
            "{order:?} capacity {capacity}"
        );
        assert_eq!(sets.finish()[0].code, "fragment_quarantine_at_eof");
    }
}

#[test]
fn quarantine_charges_only_retained_bytes_and_schedules_only_retained_progress() {
    fn neighbor(offset: usize, more: bool, bytes: &[u8], frame: u64) -> Datagram {
        let mut d = fragment(offset, more, bytes, frame, false);
        d.fragment.as_mut().unwrap().id += 1;
        d
    }
    for next in [5, 10] {
        let limits = Limits {
            max_retained_payload: 13,
            ..Limits::default()
        };
        let mut sets = FragmentReassembler::<()>::with_prefix_cache(limits).unwrap();
        let mut inspect = |_: &Datagram, _: &[PacketId]| (Some(next), None);
        for (i, d) in [
            fragment(0, true, b"abcd", 1, false),
            fragment(8, true, b"ijkl", 2, false),
            neighbor(0, true, b"1234", 3),
        ]
        .into_iter()
        .enumerate()
        {
            assert!(matches!(
                sets.admit(
                    d,
                    i as u64 + 1,
                    &[],
                    &mut Inspect(&mut inspect, |_: &Datagram| None),
                )
                .outcome
                .unwrap(),
                FragmentOutcome::Pending
            ));
        }
        let mut previews = Vec::new();
        let mut disputed = |sets: &mut FragmentReassembler<()>, bytes: &[u8], frame| {
            sets.admit(
                fragment(4, true, bytes, frame, false),
                frame,
                &[],
                &mut Inspect(&mut inspect, |d: &Datagram| {
                    previews.push(d.payload.data().to_vec());
                    None
                }),
            )
            .outcome
        };
        let first = disputed(&mut sets, b"efghX", 4);
        if next == 5 {
            assert!(matches!(first, Err(e) if e.field == "fragment_payload"));
        } else {
            // The new disagreement is before the scheduled inspector. It
            // costs nothing even though the input exceeds the free byte.
            assert!(matches!(first.unwrap(), FragmentOutcome::Rejected(_)));
            assert!(matches!(
                disputed(&mut sets, b"efghY", 5).unwrap(),
                FragmentOutcome::Rejected(_)
            ));
        }
        let FragmentOutcome::Complete(d, _) = sets.push(neighbor(4, false, b"5", 6), 6).unwrap()
        else {
            panic!("independent set must complete at the cap")
        };
        assert_eq!(d.payload.data(), b"12345");
        assert!(matches!(
            disputed(&mut sets, b"EFGHZ", 7).unwrap(),
            FragmentOutcome::Rejected(_)
        ));
        if next == 5 {
            assert_eq!(previews, [b"abcdefgh", b"abcdEFGH"]);
        } else {
            assert!(previews.is_empty());
        }
    }
}

#[test]
fn identical_ipv6_overlaps_are_still_rejected() {
    let mut r = FragmentReassembler::new(Limits::default()).unwrap();
    r.push(fragment(0, true, b"abcdefgh", 1, true), 1).unwrap();
    assert!(
        matches!(r.push(fragment(0, true, b"abcdefgh", 2, true), 2).unwrap(), FragmentOutcome::Rejected(n) if n.code == "ipv6_overlapping_fragments")
    );
}
#[test]
fn identical_ipv4_fragment_duplicate_is_preserved_as_observation() {
    let mut r = FragmentReassembler::new(Limits::default()).unwrap();
    r.push(fragment(0, true, b"abcdefgh", 1, false), 1).unwrap();
    r.push(fragment(0, true, b"abcdefgh", 2, false), 2).unwrap();
    assert!(
        matches!(r.push(fragment(8, false, b"ijklmnop", 3, false), 3).unwrap(),
        FragmentOutcome::Complete(_, packets) if packets == vec![id(1), id(2), id(3)])
    );
}
#[test]
fn fragment_expiry_is_explicit_and_uses_capture_progress_not_wall_clock() {
    let limits = Limits {
        fragment_frame_lifetime: 2,
        ..Limits::default()
    };
    let mut r = FragmentReassembler::new(limits).unwrap();
    r.push(fragment(0, true, b"abcdefgh", 1, false), 1).unwrap();
    assert!(r.expire(3).is_empty());
    assert_eq!(r.expire(4)[0].packets, vec![id(1)]);
    assert!(r.finish().is_empty());
}
#[test]
fn provenance_clipping_and_append_are_exact_and_nonmutating_on_rejection() {
    let mut bytes = evidence(b"abcdefgh", 1);
    let sliced = bytes.slice(2..6).unwrap();
    assert_eq!(sliced.data(), b"cdef");
    assert_eq!(sliced.spans()[0].packet_start, 56);
    let before = bytes.clone();
    assert!(bytes.append(&sliced, 9).is_err());
    assert_eq!(bytes, before);
    bytes.append(&evidence(b"ijkl", 2), 12).unwrap();
    assert!(bytes.validate());
    assert_eq!(bytes.slice(6..10).unwrap().packets(), vec![id(1), id(2)]);
    let invalid_start = 5usize;
    let invalid_end = 4usize;
    assert!(bytes.slice(invalid_start..invalid_end).is_err());
    assert!(EvidenceBytes::default().validate());
}

#[test]
fn prefix_decoding_cannot_admit_partial_transport_or_fragment_bytes() {
    let frame = small_tcp::tcp(false, 101, 501, 0x18, b"12345678");
    let first = small_tcp::ipv4_fragment(&frame, 0..24, true);
    for full in [&frame, &first] {
        let prefix = &full[..56];
        assert!(decode_packet(1, prefix, id(1), scope()).is_err());
        let partial = decode_packet_extent(1, prefix, id(1), scope(), true).unwrap();
        assert!(tcp_loss_header(&partial).is_some());
        assert!(decode_transport(&partial, ChecksumPolicy::Observe).is_err());
        let mut assembly = FragmentReassembler::new(Limits::default()).unwrap();
        assert!(assembly.push(partial, 1).is_err());
        assert!(assembly.finish().is_empty());
    }
    let full = decode_packet(1, &frame, id(1), scope()).unwrap();
    let Transport::Tcp(segment) = decode_transport(&full, ChecksumPolicy::RequireValid).unwrap()
    else {
        panic!("expected TCP");
    };
    assert_eq!(segment.payload.data(), b"12345678");
}

#[test]
fn evidence_slices_and_appends_preserve_every_source_offset() {
    let mut bytes = EvidenceBytes::default();
    for frame in 1..=1000 {
        bytes
            .append(
                &EvidenceBytes::from_packet(&[frame as u8], id(frame), 10),
                1000,
            )
            .unwrap();
    }
    assert!(bytes.validate());
    let view = bytes.slice(990..1000).unwrap();
    assert_eq!(view.spans().len(), 10);
    assert_eq!(view.spans()[0].packet.frame, 991);
    assert_eq!(view.spans()[0].packet_start, 10);
    assert!(view.validate());
}

#[test]
fn invalid_source_offset_cannot_be_laundered_by_empty_slice() {
    let invalid = EvidenceBytes::from_packet(b"X", id(1), usize::MAX);
    assert!(!invalid.validate());
    assert!(invalid.slice(0..0).is_err());
    assert!(EvidenceBytes::default().append(&invalid, 10).is_err());
}

#[test]
fn failed_evidence_append_preserves_bytes_and_spans() {
    let mut bytes = EvidenceBytes::from_packet(b"A", id(1), 0);
    let before = bytes.clone();
    assert!(bytes
        .append(&EvidenceBytes::from_packet(b"BC", id(2), 0), 2)
        .is_err());
    assert_eq!(bytes, before);
}

#[test]
fn fin_seen_before_payload_cannot_be_forgotten() {
    let mut s = StreamAssembler::new(None, Limits::default()).unwrap();
    s.end_at(1010).unwrap();
    s.push(1011, evidence(b"X", 2)).unwrap();
    assert_eq!(
        s.finish(OverlapPolicy::RejectConflict).unwrap_err().code,
        ErrorCode::SequenceAmbiguous
    );
}

#[test]
fn earlier_payload_after_fin_observation_is_still_reconstructible() {
    let mut s = StreamAssembler::new(None, Limits::default()).unwrap();
    s.end_at(1010).unwrap();
    s.push(1000, evidence(b"0123456789", 2)).unwrap();
    let result = s.finish(OverlapPolicy::RejectConflict).unwrap();
    assert_eq!(result.chunks[0].offset, -10);
    assert_eq!(result.chunks[0].bytes.data(), b"0123456789");
}

#[test]
fn expired_identical_syn_creates_new_generation_but_live_retransmission_does_not() {
    for (second_time, expected) in [(Some(10), 0), (Some(11), 1), (None, 0)] {
        let mut tracker = TcpTracker::new(Limits::default(), 10).unwrap();
        tracker
            .ingest(scope(), id(1), Some(0), segment(100, 0, 2, b"", 1))
            .unwrap();
        let result = tracker
            .ingest(scope(), id(2), second_time, segment(100, 0, 2, b"", 2))
            .unwrap();
        assert!(matches!(result, Assignment::Assigned { flow_id, .. } if flow_id == expected));
    }
}

#[test]
fn payload_budget_error_does_not_leave_a_phantom_tcp_generation() {
    let limits = Limits {
        max_retained_payload: 1,
        ..Limits::default()
    };
    let mut tracker = TcpTracker::new(limits, 10).unwrap();
    assert!(tracker
        .ingest(scope(), id(1), Some(0), segment(100, 0, 2, b"AB", 1))
        .is_err());
    assert!(tracker
        .finish(OverlapPolicy::RejectConflict)
        .unwrap()
        .is_empty());
}
