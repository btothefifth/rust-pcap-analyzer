//! The index's TCP sessions against the TCP tracker, packet by packet: the
//! same walk, once with the tracker as its policy and once through the index.
use crate::support::*;
use pcap_evidence_core::capture::{CaptureReader, ParseMode};
use pcap_evidence_core::pipeline::{
    Arrival, Contexts, Decoder, Diagnostic, LayerWalk, Layered, LinkFrame, NeverEvict, OnError,
    Overflow, Packet, PacketObserver, PacketStart, TcpOutcome, Transports, WalkConfig,
};
use pcap_evidence_core::tcp::{Assignment, Cut, FlowResult, OverlapPolicy};
use pcap_evidence_core::{Limits, Result};
use pcap_evidence_index::TcpPolicy;
use pcap_evidence_testkit::capture::{Pcap, PcapNg};
use pcap_evidence_testkit::scratch;
use std::collections::BTreeMap;

#[derive(Default)]
struct Owners {
    flows: BTreeMap<usize, Vec<u64>>,
    unassigned: Vec<u64>,
}

impl PacketObserver for Owners {
    fn packet(&mut self, _: &PacketStart<'_>) -> Result<()> {
        Ok(())
    }
    fn diagnostic(&mut self, _: Diagnostic) -> Result<()> {
        Ok(())
    }
    fn link_frame(&mut self, _: LinkFrame<'_>) -> Result<()> {
        Ok(())
    }
    fn tcp_segment(&mut self, arrival: Arrival<'_>, segment: TcpOutcome) -> Result<()> {
        if !matches!(segment.assignment, Some(Assignment::Assigned { .. })) {
            self.unassigned.push(arrival.frame);
        }
        Ok(())
    }
    fn flow_result(&mut self, result: FlowResult) -> Result<()> {
        self.flows
            .insert(result.id, result.packets.iter().map(|p| p.frame).collect());
        self.unassigned
            .extend(result.outside_syn_span.iter().map(|p| p.frame));
        Ok(())
    }
}

/// The tracker's partition of `capture`'s TCP frames, by flow, in birth order.
fn tracker(capture: &[u8], idle_ns: i128) -> (Vec<Vec<u64>>, Vec<u64>) {
    tracker_with_limits(capture, idle_ns, Limits::default())
}

fn tracker_with_limits(capture: &[u8], idle_ns: i128, limits: Limits) -> (Vec<Vec<u64>>, Vec<u64>) {
    let mut walk = LayerWalk::new(WalkConfig {
        capture: [0; 32],
        checksum_policy: pcap_evidence_core::wire::ChecksumPolicy::Observe,
        decoder: Decoder::Layered(Layered {
            max_tunnel_depth: 4,
            max_scope_hops: None,
            rejected_tunnel_udp: true,
            transports: Transports::MetadataFirst,
        }),
        loss_witnesses: false,
        contexts: Contexts {
            limits: limits.clone(),
            outer: None,
            max: 32,
            overflow: Overflow::EvictOldest,
            fragments_only: false,
            on_error: OnError::Reset,
        },
    });
    let mut policy =
        NeverEvict::new(limits.clone(), idle_ns, OverlapPolicy::FirstObserved).unwrap();
    let mut owners = Owners::default();
    let mut reader = CaptureReader::new(capture, limits, ParseMode::Strict).unwrap();
    while let Some(record) = reader.next_record().unwrap() {
        if let Some(packet) = Packet::of(&record) {
            walk.packet(&packet, &mut owners, &mut policy).unwrap();
        }
    }
    policy
        .finish_observing(&mut owners, |_, _| Cut::default(), |_, _, _, _| Ok(()))
        .unwrap();
    owners.unassigned.sort_unstable();
    let mut flows: Vec<Vec<u64>> = owners.flows.into_values().collect();
    flows.sort();
    (flows, owners.unassigned)
}

#[track_caller]
fn same_as_tracker(label: &str, frames: Vec<Vec<u8>>) -> Indexed {
    let root = scratch!(label);
    let capture = pcap(&frames);
    let indexed = run(&root, label, &capture, &config("v1")).unwrap();
    let (flows, unassigned) = tracker(&capture, config("v1").idle_timeout_ns);
    let mut sessions = indexed.partition();
    sessions.sort();
    assert_eq!(
        sessions, flows,
        "{label}: sessions differ from tracker flows"
    );
    let reasons: Vec<u64> = indexed.reasons().into_iter().map(|(f, _)| f).collect();
    assert_eq!(reasons, unassigned, "{label}: unassigned frames differ");
    indexed
}

const C: End = (A, 40_000);
const S: End = (B, 80);

/// Both generations have the same source, capture point and scope key.
/// Only the birth frame distinguishes their identity inputs.
#[track_caller]
fn assert_reuse(indexed: &Indexed, second_birth: u64) {
    let sessions = &indexed.sessions;
    assert_eq!(sessions.len(), 2);
    let (first, second) = (&sessions[0], &sessions[1]);
    assert!(first.bool_at("tcp.closed"));
    assert_eq!(first.dec_at("birth_frame"), 1);
    assert_eq!(second.dec_at("birth_frame"), second_birth);
    for field in ["scope", "initiator", "responder", "community_id"] {
        assert_eq!(first.at(field), second.at(field), "{field}");
    }
    assert_ne!(first.str_at("identity"), second.str_at("identity"));
}

#[test]
fn tuple_reuse_after_fin_is_a_new_session_as_the_tracker_decides() {
    let mut frames = connection(C, S, 1_000, 3);
    frames.extend(connection(C, S, 100_000_000, 2));
    let indexed = same_as_tracker("reuse-fin", frames);
    assert_eq!(
        indexed.partition(),
        [(1..=9).collect::<Vec<_>>(), (10..=17).collect()]
    );
    assert_reuse(&indexed, 10);
}

/// A reused tuple whose new sequence numbers fall inside the old
/// connection's streams is ambiguous to the tracker after its handshake, and so
/// to the index: those frames are unassigned with the tracker's reason.
#[test]
fn reuse_inside_the_old_streams_is_ambiguous_as_the_tracker_decides() {
    let mut frames = connection(C, S, 1_000, 3);
    frames.extend(connection(C, S, 1_001, 2));
    let indexed = same_as_tracker("reuse-inside", frames);
    // Only the last ACK is past the end of the old connection.
    assert_eq!(
        indexed.partition(),
        [(1..=9).collect::<Vec<_>>(), vec![10, 11, 17]]
    );
    assert!(indexed
        .reasons()
        .iter()
        .all(|(_, reason)| reason == "ambiguous_tcp_generation"));
}

/// A client that uses a port again takes a number after its last one (RFC 9293, section
/// 3.4.1). Nothing of the old connection can lie there, however near it is.
#[test]
fn reuse_after_the_end_of_the_old_streams_is_a_session_of_its_own() {
    for isn in [1_005, 900_000] {
        let mut frames = connection(C, S, 1_000, 3);
        frames.extend(connection(C, S, isn, 2));
        let indexed = same_as_tracker("reuse-after", frames);
        assert_eq!(
            indexed.partition(),
            [(1..=9).collect::<Vec<_>>(), (10..=17).collect()],
            "{isn}"
        );
    }
}

/// One tap of two lags, so the capture holds the answer before the SYN.
#[test]
fn a_syn_after_its_answer_belongs_to_the_same_session() {
    let mut frames = connection(C, S, 1_000, 3);
    frames.swap(0, 1);
    let indexed = same_as_tracker("syn-late", frames.clone());
    assert_eq!(indexed.partition(), [(1..=9).collect::<Vec<_>>()]);
    assert!(!indexed.sessions[0].bool_at("tcp.midstream"));
    // A SYN that the SYN-ACK did not answer opens a connection of its own.
    frames[1] = tcp(C, S, 999, 0, SYN, b"");
    let indexed = same_as_tracker("syn-other", frames);
    assert_eq!(indexed.sessions.len(), 2);
}

#[test]
fn tuple_reuse_after_reset_is_a_new_session_as_the_tracker_decides() {
    let mut frames = connection(C, S, 1_000, 3);
    frames.truncate(5);
    frames.push(tcp(S, C, 11_001, 1_003, RST, b""));
    frames.extend(connection(C, S, 500_000, 1));
    let indexed = same_as_tracker("reuse-rst", frames);
    assert_reuse(&indexed, 7);
    assert!(indexed.sessions[0].bool_at("tcp.reset_observed"));
}

#[test]
fn simultaneous_open_is_one_session_as_the_tracker_decides() {
    let frames = vec![
        tcp(C, S, 100, 0, SYN, b""),
        tcp(S, C, 700, 0, SYN, b""),
        tcp(C, S, 100, 701, SYN_ACK, b""),
        tcp(S, C, 700, 101, SYN_ACK, b""),
        tcp(C, S, 101, 701, PSH_ACK, b"a"),
        tcp(S, C, 701, 102, PSH_ACK, b"b"),
    ];
    let indexed = same_as_tracker("simultaneous", frames);
    assert_eq!(indexed.partition(), [(1..=6).collect::<Vec<_>>()]);
}

#[test]
fn midstream_and_far_sequences_follow_the_tracker() {
    let frames = vec![
        tcp(C, S, 5_000, 9_000, PSH_ACK, b"a"),
        tcp(S, C, 9_000, 5_001, PSH_ACK, b"b"),
        tcp(C, S, 5_001, 9_001, PSH_ACK, b"c"),
        // Far outside the stream span: the tracker starts another generation.
        tcp(C, S, 3_000_000_000, 9_001, PSH_ACK, b"d"),
        tcp(C, S, 5_002, 9_001, PSH_ACK, b"e"),
    ];
    let indexed = same_as_tracker("midstream", frames);
    assert!(indexed.sessions[0].bool_at("tcp.midstream"));
}

#[test]
fn a_new_syn_after_close_and_interleaved_tuples_follow_the_tracker() {
    let other: End = (A, 40_001);
    let mut frames = Vec::new();
    let one = connection(C, S, 10, 2);
    let two = connection(other, S, 20, 2);
    for (a, b) in one.iter().zip(two.iter()) {
        frames.push(a.clone());
        frames.push(b.clone());
    }
    frames.extend(connection(C, S, 2_000_000, 1));
    frames.push(tcp(C, S, 10, 0, SYN, b""));
    same_as_tracker("interleaved", frames);
}

/// The server's handshake is captured late: its data and its FIN come first,
/// so the FIN position is provisional until the SYN-ACK supplies an origin.
/// Once with an open generation, once after the client closed too, and once
/// with the server's sequence numbers wrapping past zero.
#[test]
fn a_delayed_syn_ack_after_provisional_fins_follows_the_tracker() {
    for (label, server_isn, client_closes) in [
        ("delayed-open", 9_000u32, false),
        ("delayed-closed", 9_000, true),
        ("delayed-wrap", u32::MAX - 4, true),
    ] {
        let data = server_isn.wrapping_add(1);
        let mut frames = vec![
            tcp(C, S, 1_000, 0, SYN, b""),
            tcp(S, C, data, 1_001, PSH_ACK, b"abcdefgh"),
            tcp(S, C, data.wrapping_add(8), 1_001, FIN_ACK, b""),
        ];
        if client_closes {
            frames.push(tcp(C, S, 1_001, data.wrapping_add(9), FIN_ACK, b""));
        }
        frames.push(tcp(S, C, server_isn, 1_001, SYN_ACK, b""));
        frames.push(tcp(C, S, 1_001, data, ACK, b""));
        same_as_tracker(label, frames);
    }
}

#[test]
fn retained_tcp_generations_obey_the_clock_at_each_arrival() {
    let root = scratch!("tracker-idle");
    let other = (A, 40_001);
    let frames = [
        tcp(C, S, 1000, 0, SYN, b""),
        tcp(other, S, 500, 0, SYN, b""),
        tcp(other, S, 501, 0, ACK, b""),
        tcp(C, S, 1001, 0, PSH_ACK, b"a"),
    ];
    let mut cfg = config("v1");
    cfg.idle_timeout_ns = 10_000_000_000;
    for (label, times, expected) in [
        ("only-frames", [1, 2, 3, 4], vec![vec![1, 4], vec![2, 3]]),
        ("reverse", [1, 20, 21, 11], vec![vec![1, 4], vec![2, 3]]),
        (
            "expired",
            [1, 20, 21, 12],
            vec![vec![1], vec![2, 3], vec![4]],
        ),
    ] {
        cfg.idle_frames = if label == "only-frames" { 1 } else { 100 };
        let capture = Pcap::new(1).packets(&frames, |i| (times[i], 0)).bytes();
        let (owners, rejected) = tracker(&capture, cfg.idle_timeout_ns);
        assert_eq!(owners, expected);
        assert!(rejected.is_empty());
        cfg.tcp_policy = TcpPolicy::Frontier;
        let legacy = run(&root, label, &capture, &cfg).unwrap();
        // Frames do not count, because every packet has a time. Nor do the times of a few others.
        assert_eq!(legacy.partition(), owners);
        cfg.tcp_policy = TcpPolicy::Tracker;
        let indexed = run(&root, label, &capture, &cfg).unwrap();
        assert_ne!(legacy.built.directory, indexed.built.directory);
        assert_eq!(indexed.partition(), owners);
        assert!(indexed.reasons().is_empty());
        let reused = run(&root, label, &capture, &cfg).unwrap();
        assert_eq!(reused.built.receipt, indexed.built.receipt);
    }
}

/// One packet of a talk: its side, its two numbers, its flags and its bytes.
type Said = (bool, u32, u32, u8, &'static [u8]);

/// Two hours without a packet. TCP has no limit for that, so only the numbers of the next packet
/// say whether it is the same connection.
#[test]
fn silence_ends_no_connection_that_is_open() {
    const FAR: u32 = 1 << 24;
    const RST_ACK: u8 = RST | ACK;
    let open: &[Said] = &[
        (true, 1000, 0, SYN, b""),
        (false, 5000, 1001, SYN_ACK, b""),
        (true, 1001, 5001, ACK, b""),
    ];
    let asked: &[Said] = &[(true, 1001, 5001, PSH_ACK, b"ask")];
    let closed: &[Said] = &[
        (true, 1001, 5001, FIN_ACK, b""),
        (false, 5001, 1002, FIN_ACK, b""),
        (true, 1002, 5002, ACK, b""),
    ];
    let reset: &[Said] = &[(false, 5001, 1001, RST_ACK, b"")];
    let again: &[Said] = &[
        (true, FAR, 0, SYN, b""),
        (false, 3 * FAR, FAR + 1, SYN_ACK, b""),
    ];
    // Less than the largest distance from the first number, but more from the last one.
    let moved: &[Said] = &[
        (true, FAR, 5001, PSH_ACK, b"ask"),
        (true, FAR + 4_000_000, 5001, PSH_ACK, b"ask"),
    ];
    let behind: Said = (true, FAR - 4_000_000, 5001, PSH_ACK, b"ask");
    let reply: Said = (false, 5001, 1004, PSH_ACK, b"tell");
    let next: Said = (false, 3 * FAR + 1, FAR + 1, PSH_ACK, b"tell");
    let root = scratch!("silence");
    let cases: &[(&str, &[&[Said]], Said, bool)] = &[
        ("reply", &[open, asked], reply, true),
        ("no-start", &[asked], reply, true),
        ("no-data-yet", &[open], asked[0], true),
        (
            "sign-of-life",
            &[open, asked],
            (true, 1003, 5001, ACK, b""),
            true,
        ),
        (
            "after-a-hole",
            &[open, asked],
            (false, 9001, 1004, PSH_ACK, b"tell"),
            true,
        ),
        (
            "reset",
            &[open, asked],
            (false, 5001, 1004, RST_ACK, b""),
            true,
        ),
        (
            "end",
            &[open, asked],
            (true, 1004, 5001, FIN_ACK, b""),
            true,
        ),
        (
            "far-sequence",
            &[open, asked],
            (false, 5001 + FAR, 1004, PSH_ACK, b"tell"),
            false,
        ),
        (
            "far-acknowledgment",
            &[open, asked],
            (false, 5001, 1004 + FAR, PSH_ACK, b"tell"),
            false,
        ),
        ("syn", &[open, asked], (true, FAR, 0, SYN, b""), false),
        (
            "syn-with-the-number-of-before",
            &[open, asked],
            (true, 1000, 0, SYN, b""),
            false,
        ),
        (
            "syn-ack",
            &[open, asked],
            (false, 5000, 1001, SYN_ACK, b""),
            false,
        ),
        ("closed", &[open, asked, closed], reply, false),
        ("was-reset", &[open, asked, reset], reply, false),
        (
            "one-first-packet",
            &[&open[..1]],
            (true, 1001, 5001, ACK, b""),
            false,
        ),
        ("only-an-acknowledgment", &[&open[2..]], asked[0], false),
        ("far-behind", &[moved], behind, false),
        ("goes-on-after-another", &[open, asked, again], next, true),
        ("another-since", &[open, asked, again], reply, false),
    ];
    for (label, before, after, same) in cases {
        let before = before.concat();
        let said = before.iter().chain([after]);
        // The numbers begin again at zero after the last one, also within a talk.
        for shift in [0, u32::MAX - 1002, u32::MAX - 5001] {
            let number = |n: u32| if n == 0 { 0 } else { n.wrapping_add(shift) };
            let frames: Vec<_> = said
                .clone()
                .map(|&(client, sequence, acknowledgment, flags, bytes)| {
                    let (from, to) = if client { (C, S) } else { (S, C) };
                    tcp(
                        from,
                        to,
                        number(sequence),
                        number(acknowledgment),
                        flags,
                        bytes,
                    )
                })
                .collect();
            let last = before.len();
            let time = |i| (if i == last { 7200 } else { i as u32 }, 0);
            let capture = Pcap::new(1).packets(&frames, time).bytes();
            let mut cfg = config("v1");
            let (flows, rejected) = tracker(&capture, cfg.idle_timeout_ns);
            let label = format!("{label}-{shift}");
            assert!(rejected.is_empty(), "{label}");
            let frame = last as u64 + 1;
            let owner = flows.iter().find(|f| f.contains(&frame)).unwrap();
            assert_eq!(owner.len() > 1, *same, "{label}: {flows:?}");
            for policy in [TcpPolicy::Frontier, TcpPolicy::Tracker] {
                cfg.tcp_policy = policy;
                let indexed = run(&root, &label, &capture, &cfg).unwrap();
                assert_eq!(indexed.partition(), flows, "{label} {policy:?}");
                assert!(indexed.reasons().is_empty());
                // All before the last connection have ended.
                let ends = indexed.sessions.iter().map(|s| s.str_at("end.reason"));
                let idle = ends.filter(|&end| end == "idle_time").count();
                let expected = usize::from(policy == TcpPolicy::Frontier) * (flows.len() - 1);
                assert_eq!(idle, expected, "{label} {policy:?}");
            }
        }
    }
}

#[test]
fn late_syn_displacement_refuses_publication_in_tracker_mode() {
    let root = scratch!("late-syn");
    let mut cfg = config("v1");
    cfg.tcp_policy = TcpPolicy::Tracker;
    let span = cfg.max_stream_span as u32;
    for (label, start, bad, flags) in [
        ("before", 10_000, 9_999, PSH_ACK),
        ("before-fin", 10_000, 9_999, FIN_ACK),
        ("past", 10_000, 10_001 + span, PSH_ACK),
        ("wrap", 0, u32::MAX, PSH_ACK),
    ] {
        let capture = pcap(&[
            tcp(C, S, 100, 0, SYN, b""),
            tcp(S, C, start + 1, 101, PSH_ACK, b"r"),
            tcp(
                S,
                C,
                bad,
                101,
                flags,
                if flags == FIN_ACK { b"" } else { b"x" },
            ),
            tcp(S, C, start.wrapping_sub(1), 101, SYN_ACK, b""),
        ]);
        let (flows, excluded) = tracker(&capture, cfg.idle_timeout_ns);
        assert_eq!(flows, [vec![1, 2, 4]], "{label}");
        assert_eq!(excluded, [3]);
        let error = run(&root, label, &capture, &cfg).err().unwrap();
        assert_eq!(
            (error.field, error.offset),
            ("index_tcp_late_syn_displacement", 4)
        );
        assert_nothing_published(&root.join(label));
    }
}

#[test]
fn a_late_syn_accepts_inclusive_wrapped_extremes_in_either_order() {
    let root = scratch!("late-syn-edges");
    let mut cfg = config("v1");
    cfg.tcp_policy = TcpPolicy::Tracker;
    let start = u32::MAX - 8;
    let end = start.wrapping_add(cfg.max_stream_span as u32);
    for (label, seq) in [
        ("earliest-first", [start, end]),
        ("latest-first", [end, start]),
    ] {
        let capture = pcap(&[
            tcp(C, S, 100, 0, SYN, b""),
            tcp(S, C, seq[0], 101, PSH_ACK, b"x"),
            tcp(S, C, seq[1], 101, PSH_ACK, b"y"),
            tcp(S, C, start - 1, 101, SYN_ACK, b""),
        ]);
        let (owners, rejected) = tracker(&capture, cfg.idle_timeout_ns);
        assert_eq!(owners, [vec![1, 2, 3, 4]]);
        assert!(rejected.is_empty());
        let indexed = run(&root, label, &capture, &cfg).unwrap();
        assert_eq!(indexed.partition(), owners);
        assert_eq!(
            indexed.receipt.dec_at("sessions.tcp_late_syn_after_data"),
            1
        );
    }
}

#[test]
fn fixed_span_and_rolling_frontier_are_distinct_profiles() {
    let root = scratch!("window-policy");
    let bytes = pcap(&[
        tcp(C, S, 100, 0, SYN, b""),
        tcp(C, S, 101, 0, PSH_ACK, b"abcdefgh"),
        tcp(C, S, 109, 0, PSH_ACK, b"a"),
        tcp(C, S, 110, 0, PSH_ACK, b"b"),
    ]);
    let mut cfg = config("v1");
    cfg.max_stream_span = 8;
    let (owners, rejected) = tracker_with_limits(
        &bytes,
        cfg.idle_timeout_ns,
        Limits {
            max_stream_span: cfg.max_stream_span,
            ..Limits::default()
        },
    );
    let frontier = run(&root, "index", &bytes, &cfg).unwrap();
    assert_eq!(frontier.partition(), [vec![1, 2, 3, 4]]);
    cfg.tcp_policy = TcpPolicy::Tracker;
    let tracked = run(&root, "index", &bytes, &cfg).unwrap();
    assert_ne!(frontier.partition(), tracked.partition());
    assert_eq!(tracked.partition(), owners);
    assert_eq!(
        tracked
            .reasons()
            .into_iter()
            .map(|(n, _)| n)
            .collect::<Vec<_>>(),
        rejected
    );
}

#[test]
fn tracker_retention_is_charged_and_other_protocols_still_expire() {
    let root = scratch!("tracker-budget");
    let mut cfg = config("v1");
    cfg.idle_frames = 1;
    cfg.tcp_policy = TcpPolicy::Tracker;
    cfg.max_sessions = 2;
    let mut frames = PcapNg::new().interface(1, 0);
    for frame in [
        tcp(C, S, 100, 0, SYN, b""),
        udp(C, S, b"x"),
        tcp(C, S, 101, 0, ACK, b""),
        udp(C, S, b"y"),
        tcp(C, S, 101, 0, ACK, b""),
    ] {
        frames = frames.simple_packet(frame.len() as u32, &frame);
    }
    let indexed = run(&root, "mixed", &frames.bytes(), &cfg).unwrap();
    assert_eq!(indexed.partition(), [vec![1, 3, 5], vec![2], vec![4]]);
    assert_eq!(indexed.sessions[1].str_at("end.reason"), "idle_frames");
    let over = pcap(&[
        tcp(C, S, 100, 0, SYN, b""),
        tcp((A, 40001), S, 100, 0, SYN, b""),
        tcp((A, 40002), S, 100, 0, SYN, b""),
    ]);
    assert_eq!(
        run(&root, "over", &over, &cfg).err().unwrap().field,
        "index_sessions"
    );
    assert_nothing_published(&root.join("over"));
}
