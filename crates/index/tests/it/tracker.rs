//! The index's TCP sessions against the TCP tracker, packet by packet: the
//! same walk, once with the tracker as its policy and once through the index.
use crate::support::*;
use pcap_evidence_core::capture::{CaptureReader, ParseMode};
use pcap_evidence_core::pipeline::{
    Arrival, Contexts, Decoder, Diagnostic, LayerWalk, Layered, LinkFrame, NeverEvict, OnError,
    Overflow, Packet, PacketObserver, PacketStart, TcpOutcome, Transports, WalkConfig,
};
use pcap_evidence_core::tcp::{Assignment, OverlapPolicy};
use pcap_evidence_core::{Limits, Result};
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
        match segment.assignment {
            Some(Assignment::Assigned { flow_id, .. }) => {
                self.flows.entry(flow_id).or_default().push(arrival.frame)
            }
            _ => self.unassigned.push(arrival.frame),
        }
        Ok(())
    }
}

/// The tracker's partition of `capture`'s TCP frames, by flow, in birth order.
fn tracker(capture: &[u8], idle_ns: i128) -> (Vec<Vec<u64>>, Vec<u64>) {
    let limits = Limits::default();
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
/// connection's span is ambiguous to the tracker after its handshake, and so
/// to the index: those frames are unassigned with the tracker's reason.
#[test]
fn reuse_inside_the_stream_span_is_ambiguous_as_the_tracker_decides() {
    let mut frames = connection(C, S, 1_000, 3);
    frames.extend(connection(C, S, 900_000, 2));
    let indexed = same_as_tracker("reuse-near", frames);
    assert_eq!(
        indexed.partition(),
        [(1..=9).collect::<Vec<_>>(), vec![10, 11]]
    );
    assert!(indexed
        .reasons()
        .iter()
        .all(|(_, reason)| reason == "ambiguous_tcp_generation"));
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
