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

/// A packet that can be a late one of the old connection, or one that was sent before what
/// the new one is known to have sent.
#[test]
fn a_late_packet_after_reuse_is_ambiguous_as_the_tracker_decides() {
    let indexed = same_as_tracker("reuse-late", reused(C, S));
    let second: Vec<u64> = (10..=18).filter(|f| *f != 15).collect();
    assert_eq!(indexed.partition(), [(1..=9).collect(), second]);
    assert_eq!(
        indexed.reasons(),
        [(15, "ambiguous_tcp_generation".to_owned())]
    );
}

/// A client that uses a port again takes a number after its last one (RFC 9293, section
/// 3.4.1). Nothing of the old connection can lie there, however near it is. One that takes a
/// number within the old connection goes on exactly where its own packets had come to.
#[test]
fn reuse_after_the_end_of_the_old_streams_is_a_session_of_its_own() {
    for isn in [1_001, 1_005, 900_000] {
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

/// Before its first question a client can ask if the server is still there. That packet has one
/// byte at the number of the SYN, which is no byte of the stream.
#[test]
fn a_sign_of_life_before_the_first_byte_is_of_the_connection() {
    let mut frames = vec![
        tcp(C, S, 1_000, 0, SYN, b""),
        tcp(S, C, 5_000, 1_001, SYN_ACK, b""),
        tcp(
            C,
            S,
            1_001,
            5_001,
            PSH_ACK,
            b"\0\x01\0\0\0\x06\x01\x03\0\0\0\x01",
        ),
    ];
    let without = same_as_tracker("no-sign", frames.clone());
    let probe = without.sessions[0].at("application_probe");
    assert_eq!(probe.str_at("status"), "candidate");
    frames.insert(2, tcp(C, S, 1_000, 5_001, ACK, b"\0"));
    let indexed = same_as_tracker("sign", frames.clone());
    assert_eq!(indexed.partition(), [(1..=4).collect::<Vec<_>>()]);
    assert_eq!(indexed.sessions[0].at("application_probe"), probe);
    // Two bytes there are none, and so is one further back.
    for (sequence, bytes) in [(1_000, &b"\0\0"[..]), (999, b"\0")] {
        frames[2] = tcp(C, S, sequence, 5_001, ACK, bytes);
        let indexed = same_as_tracker("no-sign-of-life", frames.clone());
        assert_eq!(indexed.reasons().len(), 1);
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

const RST_ACK: u8 = RST | ACK;

/// One packet of a talk: its side, its two numbers, its flags and its bytes.
type Said = (bool, u32, u32, u8, &'static [u8]);

/// Two hours without a packet. TCP has no limit for that, so only the numbers of the next packet
/// say whether it is the same connection.
#[test]
fn silence_ends_no_connection_that_is_open() {
    const FAR: u32 = 1 << 24;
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
    let talked: &[Said] = &[(true, FAR + 1, 3 * FAR + 1, PSH_ACK, b"ask")];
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
        (
            "goes-on-after-its-data",
            &[open, asked, again, talked],
            next,
            true,
        ),
        // The opening packets of the other one can be copies, but not its data.
        ("another-opened", &[open, asked, again], reply, true),
        ("another-since", &[open, asked, again, talked], reply, false),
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
                // All before the last connection have ended. An opening packet alone can be a
                // copy of an old one, which ends nothing.
                let ends = indexed.sessions.iter().map(|s| s.str_at("end.reason"));
                let idle = ends.filter(|&end| end == "idle_time").count();
                let ends = policy == TcpPolicy::Frontier && after.3 & SYN == 0;
                let owner = flows.iter().position(|f| f.contains(&frame)).unwrap();
                let expected = usize::from(ends) * owner;
                assert_eq!(idle, expected, "{label} {policy:?}");
            }
        }
    }
}

/// The opening packets of a new connection can be copies of old ones. Its data cannot.
/// The packets of others show that a connection without times was silent for long. Then the
/// same decides as after a silence by time.
#[test]
fn without_times_a_connection_goes_on_only_where_it_was() {
    let root = scratch!("untimed-silence");
    let mut cfg = config("v1");
    cfg.idle_frames = 10;
    let cases = [
        ("goes on", [103, 504], vec![vec![1, 2, 33, 34]]),
        (
            "another",
            [900_000_000, 700_000_000],
            vec![vec![1, 2], vec![33, 34]],
        ),
        (
            "half near",
            [2_000, 700_000_000],
            vec![vec![1, 2], vec![33, 34]],
        ),
    ];
    for (name, [client, server], expected) in cases {
        let mut frames = vec![
            tcp(C, S, 100, 500, PSH_ACK, b"ask"),
            tcp(S, C, 500, 103, PSH_ACK, b"tell"),
        ];
        frames.extend((0..30).map(|_| udp((A, 7), (B, 9), b"x")));
        frames.push(tcp(C, S, client, server, PSH_ACK, b"ask"));
        frames.push(tcp(S, C, server, client + 3, PSH_ACK, b"tell"));
        let start = PcapNg::new().interface(1, 0);
        let capture = frames
            .iter()
            .fold(start, |file, f| file.simple_packet(f.len() as u32, f));
        let indexed = run(&root, name, &capture.bytes(), &cfg).unwrap();
        let tcp: Vec<_> = indexed
            .partition()
            .into_iter()
            .filter(|frames| !frames.contains(&3))
            .collect();
        assert_eq!(tcp, expected, "{name}");
        assert!(indexed.reasons().is_empty(), "{name}");
    }
}

/// A side that said it was done sends nothing more, so later bytes are of another connection.
#[test]
fn after_a_silence_nothing_follows_the_end_of_a_side() {
    let frames = [
        (0, tcp(C, S, 1000, 5000, PSH_ACK, b"ask")),
        (0, tcp(S, C, 5000, 1003, PSH_ACK, b"tell")),
        (0, tcp(C, S, 1003, 5004, FIN_ACK, b"")),
        (0, tcp(S, C, 5004, 1004, ACK, b"")),
        // The other side is not done.
        (8000, tcp(S, C, 5004, 1004, PSH_ACK, b"more")),
        (16000, tcp(C, S, 3000, 7000, PSH_ACK, b"ask")),
        (16000, tcp(S, C, 7000, 3003, PSH_ACK, b"tell")),
    ];
    let mut capture = Pcap::new(1);
    for (n, (second, frame)) in (0..).zip(&frames) {
        capture = capture.packet(1000 + second, n, frame);
    }
    let root = scratch!("silence-after-fin");
    let cfg = config("v1");
    let indexed = run(&root, "fin", &capture.bytes(), &cfg).unwrap();
    let expected = [vec![1, 2, 3, 4, 5], vec![6, 7]];
    assert_eq!(indexed.partition(), expected);
    assert_eq!(tracker(&capture.bytes(), cfg.idle_timeout_ns).0, expected);
}

#[test]
fn a_new_connection_ends_the_silent_one_before_it_with_its_first_data() {
    let root = scratch!("superseded");
    let old = connection(C, S, 1_000, 2);
    let new = connection(C, S, 1 << 24, 2);
    for (packets, ends) in [
        (1, ["capture_end", "capture_end"]),
        (3, ["capture_end", "capture_end"]),
        (4, ["idle_time", "capture_end"]),
    ] {
        // Without the packets that close it, the old one is only silent.
        let frames = [&old[..5], &new[..packets]].concat();
        let time = |i| (if i < 5 { 0 } else { 7200 }, i as u32);
        let capture = Pcap::new(1).packets(&frames, time).bytes();
        let indexed = run(&root, &packets.to_string(), &capture, &config("v1")).unwrap();
        let found: Vec<_> = (indexed.sessions.iter())
            .map(|s| s.str_at("end.reason"))
            .collect();
        assert_eq!(found, ends, "{packets}");
    }
}

/// A SYN is said again until somebody answers, each time after a longer pause. One that nobody
/// answered is over after a long silence, and the connection before it is not.
#[test]
fn an_attempt_waits_for_its_answer_and_then_ends() {
    let root = scratch!("attempt");
    let [syn, answer, ack] = [0, 1, 2].map(|n| connection(C, S, 1_000, 2)[n].clone());
    let old = tcp(C, S, 1 << 24, 9_000_000, PSH_ACK, b"x");
    let again = tcp(C, S, (1 << 24) + 1, 9_000_000, PSH_ACK, b"x");
    let run = |name, packets: &[(u32, &Vec<u8>)]| {
        let mut capture = Pcap::new(1);
        for &(second, frame) in packets {
            capture = capture.packet(second, 0, frame);
        }
        let indexed = run(&root, name, &capture.bytes(), &config("v1")).unwrap();
        let ends = indexed.sessions.iter().map(|s| s.str_at("end.reason"));
        (
            indexed.partition(),
            ends.map(str::to_owned).collect::<Vec<_>>(),
        )
    };
    let answered = [
        (0, &syn),
        (1, &syn),
        (3, &syn),
        (7, &syn),
        (8, &answer),
        (8, &ack),
    ];
    assert_eq!(run("answered", &answered).0, [[1, 2, 3, 4, 5, 6]]);
    // The SYN can have the first request with it.
    let asks = tcp(C, S, 1_000, 0, SYN, b"ask");
    let answer = tcp(S, C, 9_000, 1_004, SYN_ACK, b"");
    let tells = tcp(S, C, 9_001, 1_004, PSH_ACK, b"tell");
    let with_data = [
        (0, &asks),
        (3, &asks),
        (3, &answer),
        (6, &asks),
        (6, &answer),
        (6, &tells),
    ];
    assert_eq!(run("data", &with_data).0, [[1, 2, 3, 4, 5, 6]]);
    let (sessions, ends) = run("over", &[(0, &old), (1, &syn), (7200, &again)]);
    assert_eq!(sessions, [vec![1, 3], vec![2]]);
    assert_eq!(ends, ["capture_end", "idle_time"]);
}

/// Somebody opens connections without end from the ports of an open one. Only a few are followed
/// at a time, and the open one stays.
#[test]
fn attempts_without_end_do_not_end_a_connection() {
    let root = scratch!("attempts");
    let old = connection(C, S, 1_000, 2);
    let attempt = |n: u32| tcp(C, S, (1 << 24) + 1_000 * n, 0, SYN, b"");
    let mut frames = old[..5].to_vec();
    frames.extend((0..200).map(attempt));
    frames.push(old[5].clone());
    let capture = Pcap::new(1).packets(&frames, |i| (0, i as u32)).bytes();
    let indexed = run(&root, "many", &capture, &config("v1")).unwrap();
    assert!(indexed.unassigned.is_empty(), "{:?}", indexed.reasons());
    assert_eq!(indexed.partition()[0], [1, 2, 3, 4, 5, 206]);
    let ends = indexed.sessions.iter().map(|s| s.str_at("end.reason"));
    assert_eq!(ends.filter(|end| *end == "ledger_cut").count(), 201 - 64);
}

/// Which connection a packet is of if its numbers are near those of two. The old one had
/// 1001 to 1100 and 5001 to 5200, and the new one starts within that.
#[test]
fn the_numbers_of_a_packet_tell_which_connection_it_is_of() {
    let old: &[Said] = &[
        (true, 1000, 0, SYN, b""),
        (false, 5000, 1001, SYN_ACK, b""),
        (true, 1001, 5001, PSH_ACK, &[1; 100]),
        (false, 5001, 1101, PSH_ACK, &[2; 200]),
    ];
    let reset: &[Said] = &[(false, 5201, 1101, RST_ACK, b"")];
    let over: &[Said] = &[
        (true, 1101, 5201, FIN_ACK, b""),
        (false, 5201, 1102, FIN_ACK, b""),
    ];
    let syn: &[Said] = &[(true, 1050, 0, SYN, b"")];
    let answered: &[Said] = &[syn[0], (false, 5100, 1051, SYN_ACK, b"")];
    let begun: &[Said] = &[
        answered[0],
        answered[1],
        (true, 1051, 5101, PSH_ACK, &[3; 10]),
    ];
    // The connection was captured from its middle on, and its first packets come again.
    let copied: &[Said] = &[old[0], old[1]];
    let lower: &[Said] = &[
        (true, 990, 0, SYN, b""),
        (false, 4990, 991, SYN_ACK, b""),
        (true, 991, 4991, ACK, b""),
    ];
    let refused: &[Said] = &[syn[0], (false, 0, 1051, RST_ACK, b"")];
    let far: &[Said] = &[(true, 9_000_000, 0, SYN, b"")];
    let next_of_old: Said = (true, 1101, 5201, PSH_ACK, &[4; 10]);
    let next_of_new: Said = (true, 1051, 5101, PSH_ACK, &[4; 10]);
    let first = 1;
    let root = scratch!("two");
    // Each case ends with the packet that is asked about. Its owner is told by the frame that
    // began it, and 0 is none of the two.
    let cases: &[(&str, &[&[Said]], Said, usize)] = &[
        ("new-next", &[old, answered], next_of_new, 5),
        ("new-next-reset", &[old, reset, answered], next_of_new, 6),
        // The answer to the new one was not captured, but its next packet has its number.
        (
            "new-one-side",
            &[&old[..3], &[old[3]], syn],
            (true, 1051, 9_000, ACK, b""),
            5,
        ),
        (
            "new-lost-some",
            &[old, reset, begun],
            (true, 1300, 5300, PSH_ACK, b"x"),
            6,
        ),
        // Of the old one only the packets of the client were captured.
        (
            "new-both-sides",
            &[&[old[0], old[2]], begun],
            (true, 1051, 5101, PSH_ACK, &[3; 10]),
            3,
        ),
        // The new one can have lost as much as the old one had sent.
        ("old-next", &[old, syn], next_of_old, 0),
        ("old-next-answered", &[old, answered], next_of_old, 0),
        ("old-next-refused", &[old, refused], next_of_old, first),
        ("old-next-copied", &[&old[2..], copied], next_of_old, first),
        ("old-next-far", &[old, far], next_of_old, first),
        (
            "one-lost-some",
            &[old, syn],
            (true, 1300, 5300, PSH_ACK, b"x"),
            0,
        ),
        // A refused attempt does not take part.
        (
            "refused-lost-some",
            &[old, refused],
            (true, 1300, 5300, PSH_ACK, b"x"),
            first,
        ),
        // Behind its first packets a new one can have sent this. Only the exact end tells.
        (
            "old-again-copied",
            &[&old[2..], copied],
            (true, 1050, 5201, ACK, b""),
            0,
        ),
        // The new one lost the question to this answer, and the old one waits for an answer.
        (
            "answer-to-lost",
            &[old, begun],
            (false, 5101, 1101, PSH_ACK, b"x"),
            0,
        ),
        // The answer to a SYN is of the connection of that SYN, also within an earlier one.
        ("answer-to-syn", &[&old[2..], syn], answered[1], 3),
        ("answer-to-same", &[old, reset, &old[..1]], old[1], 6),
        // The new one asks if the other side is still there.
        ("new-asks", &[old, begun], (true, 1060, 5101, ACK, b""), 5),
        // An end that is not exactly that of the new one can be that of the old one.
        (
            "late-end",
            &[old, reset, begun],
            (true, 1300, 0, RST, b""),
            0,
        ),
        // One that is over takes nothing, and the new one can have lost packets.
        ("old-over", &[old, reset, begun], next_of_old, 0),
        // The new one begins after this.
        (
            "old-again",
            &[old, begun],
            (true, 1005, 5001, ACK, b""),
            first,
        ),
        (
            "old-again-told",
            &[old, begun],
            (true, 1060, 5050, ACK, b""),
            first,
        ),
        (
            "old-over-again",
            &[old, reset, begun],
            (true, 1005, 5001, ACK, b""),
            0,
        ),
        // These are the numbers of the SYNs of the new one: its first bytes come after them.
        (
            "old-again-at-syn",
            &[old, begun],
            (true, 1060, 5100, ACK, b""),
            first,
        ),
        (
            "old-again-sequence",
            &[old, begun],
            (true, 1005, 5150, ACK, b""),
            first,
        ),
        // Nobody sends anything before the SYN.
        (
            "answer-inside",
            &[&old[2..]],
            (false, 5050, 1050, SYN_ACK, b""),
            3,
        ),
        // What looks like the first packets of the old one is not, because those are there.
        (
            "answer-to-lost-lower",
            &[old, &[next_of_old], lower],
            (false, 5201, 1111, PSH_ACK, b"x"),
            0,
        ),
        // A device that always starts with the same number, or a copy that is late.
        ("same-syn", &[old], old[0], 0),
        // The answer proves another connection, whose SYN was lost.
        (
            "another-answer",
            &[old],
            (false, 5300, 1001, SYN_ACK, b""),
            5,
        ),
        (
            "answer-to-another",
            &[old],
            (false, 5000, 1051, SYN_ACK, b""),
            5,
        ),
        // The server refuses the old one once more, or the new one, which has begun.
        (
            "late-reset",
            &[old, begun],
            (false, 5150, 1051, RST_ACK, b""),
            0,
        ),
        // The new one starts behind where the old one was first seen: it is no copy.
        ("old-next-later", &[&old[2..], answered], next_of_old, 0),
        // What looks like a copy goes on otherwise.
        (
            "old-next-begun",
            &[&old[2..], copied, &[(true, 1001, 5001, PSH_ACK, &[3; 10])]],
            next_of_old,
            0,
        ),
        // Two attempts after it have not begun.
        (
            "old-next-tried",
            &[&old[2..], &[old[0], (true, 990, 0, SYN, b"")]],
            next_of_old,
            first,
        ),
        // An answer without its SYN can be a late copy. If the old one goes on exactly, it was.
        (
            "old-next-stray-answer",
            &[old, &[(false, 4900, 1001, SYN_ACK, b"")]],
            next_of_old,
            first,
        ),
        (
            "old-next-stray-answer-to-another",
            &[old, &[(false, 5000, 1051, SYN_ACK, b"")]],
            next_of_old,
            first,
        ),
        (
            "old-next-waits-stray-answer",
            &[old, &[(false, 4900, 1001, SYN_ACK, b"")]],
            (true, 1101, 5150, PSH_ACK, b"x"),
            0,
        ),
        // The new one acknowledges what the capture lacks of its server.
        (
            "new-unseen-answer",
            &[&[old[0], old[2]], answered],
            (true, 1051, 5300, PSH_ACK, b"x"),
            3,
        ),
        (
            "new-after-its-end",
            &[old, begun, &[(true, 1061, 5101, FIN_ACK, b"")]],
            (true, 1062, 5101, ACK, b""),
            5,
        ),
        // It acknowledges what neither of them has seen.
        (
            "end-of-one",
            &[old, begun, &[(false, 5101, 1061, PSH_ACK, b"x")]],
            (true, 1061, 5300, FIN_ACK, b""),
            0,
        ),
        // Only a packet that asks has the number before.
        (
            "end-before",
            &[old, begun],
            (true, 1060, 5101, FIN_ACK, b""),
            0,
        ),
        (
            "end-after-loss",
            &[old, reset, begun],
            (true, 1300, 5300, FIN_ACK, b""),
            0,
        ),
        (
            "new-over",
            &[old, begun, &[(false, 5101, 1061, RST_ACK, b"")]],
            (true, 1061, 5101, PSH_ACK, b"x"),
            0,
        ),
        // The old one had ended before this number.
        (
            "end-after-the-end",
            &[old, over, begun],
            (true, 1300, 5300, FIN_ACK, b""),
            7,
        ),
        (
            "both-had-it",
            &[old, begun],
            (true, 1055, 5101, ACK, b""),
            0,
        ),
        (
            "both-can-have",
            &[old, reset, syn],
            (true, 1060, 5150, ACK, b""),
            0,
        ),
    ];
    for (label, before, asked, owner) in cases {
        let before = before.concat();
        for shift in [0, u32::MAX - 1052, u32::MAX - 5150] {
            let number = |n: u32| if n == 0 { 0 } else { n.wrapping_add(shift) };
            let frames: Vec<_> = before
                .iter()
                .chain([asked])
                .map(|&(client, sequence, acknowledgment, flags, bytes)| {
                    let (from, to) = if client { (C, S) } else { (S, C) };
                    let numbers = [sequence, acknowledgment].map(number);
                    tcp(from, to, numbers[0], numbers[1], flags, bytes)
                })
                .collect();
            let capture = pcap(&frames);
            let mut cfg = config("v1");
            let (flows, rejected) = tracker(&capture, cfg.idle_timeout_ns);
            let label = format!("{label}-{shift}");
            let last = frames.len() as u64;
            assert_eq!(rejected == [last], *owner == 0, "{label}: {rejected:?}");
            let found = flows.iter().find(|flow| flow.contains(&last));
            let birth = found.map_or(0, |flow| flow[0] as usize);
            assert_eq!(birth, *owner, "{label}: {flows:?}");
            for policy in [TcpPolicy::Frontier, TcpPolicy::Tracker] {
                cfg.tcp_policy = policy;
                let indexed = run(&root, &label, &capture, &cfg).unwrap();
                assert_eq!(indexed.partition(), flows, "{label} {policy:?}");
                let reasons = indexed.reasons().into_iter();
                assert!(reasons
                    .eq((rejected.iter()).map(|&f| (f, "ambiguous_tcp_generation".to_owned()))));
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
        ("keep-alive", 10_000, 9_999, ACK),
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
                match flags {
                    FIN_ACK => b"",
                    ACK => b"x",
                    _ => b"xx",
                },
            ),
            tcp(S, C, start.wrapping_sub(1), 101, SYN_ACK, b""),
        ]);
        let (flows, excluded) = tracker(&capture, cfg.idle_timeout_ns);
        // The tracker knows a keep-alive also when it comes first. The index has forgotten by
        // then that it was one byte.
        let kept = label == "keep-alive";
        let expected = if kept {
            vec![1, 2, 3, 4]
        } else {
            vec![1, 2, 4]
        };
        assert_eq!(flows, [expected], "{label}");
        assert_eq!(excluded.is_empty(), kept);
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
