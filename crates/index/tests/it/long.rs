//! Long-lived TCP connections: a session follows its sequence frontier, not
//! the reconstruction span around its first byte.
use crate::support::*;
use pcap_evidence_testkit::scratch;

const C: End = (A, 40_000);
const S: End = (B, 502);

/// A connection whose client sends `segments` segments of `size` bytes,
/// starting at sequence `isn`, with a handshake and a FIN exchange.
fn bulk(isn: u32, segments: u32, size: usize) -> Vec<Vec<u8>> {
    let server = isn.wrapping_add(76_000);
    let data = vec![0x5a; size];
    let mut frames = vec![
        tcp(C, S, isn, 0, SYN, b""),
        tcp(S, C, server, isn.wrapping_add(1), SYN_ACK, b""),
        tcp(C, S, isn.wrapping_add(1), server + 1, ACK, b""),
    ];
    let mut next = isn.wrapping_add(1);
    for _ in 0..segments {
        frames.push(tcp(C, S, next, server + 1, PSH_ACK, &data));
        next = next.wrapping_add(size as u32);
    }
    frames.push(tcp(C, S, next, server + 1, FIN_ACK, b""));
    frames.push(tcp(S, C, server + 1, next.wrapping_add(1), FIN_ACK, b""));
    frames.push(tcp(C, S, next.wrapping_add(1), server + 2, ACK, b""));
    frames
}

/// One session holding exactly every frame of the capture.
fn one_session(indexed: &Indexed, frames: usize) {
    assert!(indexed.unassigned.is_empty(), "{:?}", indexed.reasons());
    assert_eq!(indexed.sessions.len(), 1);
    assert_eq!(
        indexed.frames_of(&indexed.sessions[0]),
        (1..=frames as u64).collect::<Vec<_>>()
    );
}

/// More than 4 MiB (the default stream span) from one side: 70 segments of
/// 65,000 bytes, 4,550,000 bytes in all.
#[test]
fn a_connection_moving_more_than_the_default_stream_span_is_one_session() {
    let root = scratch!("long-default");
    let frames = bulk(1_000, 70, 65_000);
    let indexed = run(&root, "bulk", &pcap(&frames), &config("v1")).unwrap();
    one_session(&indexed, frames.len());
    assert_eq!(
        indexed.sessions[0].dec_at("payload_bytes.initiator"),
        4_550_000
    );
}

/// The same boundary at a 4 KiB span: 100 segments of 100 bytes.
#[test]
fn a_reduced_span_moves_with_the_frontier() {
    let root = scratch!("long-reduced");
    let mut config = config("v1");
    config.max_stream_span = 4_096;
    let frames = bulk(1_000, 100, 100);
    let indexed = run(&root, "reduced", &pcap(&frames), &config).unwrap();
    one_session(&indexed, frames.len());
}

/// The frontier advances across the 32-bit sequence wrap.
#[test]
fn the_frontier_crosses_sequence_wraparound() {
    let root = scratch!("long-wrap");
    let mut config = config("v1");
    config.max_stream_span = 4_096;
    let frames = bulk(u32::MAX - 5_000, 100, 100);
    let indexed = run(&root, "wrap", &pcap(&frames), &config).unwrap();
    one_session(&indexed, frames.len());
}

/// At a 4 KiB span: segments swapped in pairs, a retransmission 1,000 bytes
/// behind the frontier, and one about 9,900 bytes behind it.
#[test]
fn out_of_order_and_delayed_retransmissions_follow_the_frontier() {
    let root = scratch!("long-reorder");
    let mut config = config("v1");
    config.max_stream_span = 4_096;
    let mut frames = bulk(1_000, 100, 100);
    // Data segments are frames 4..=103 (indices 3..=102); swap pairs.
    for i in (3..=101).step_by(2) {
        frames.swap(i, i + 1);
    }
    let near = tcp(C, S, 1_001 + 60 * 100, 77_001, PSH_ACK, &[0x5a; 100]);
    frames.insert(80, near);
    let far = tcp(C, S, 1_001, 77_001, PSH_ACK, &[0x5a; 100]);
    frames.insert(105, far);
    let indexed = run(&root, "reorder", &pcap(&frames), &config).unwrap();
    assert_eq!(indexed.sessions.len(), 1);
    // The far retransmission (frame 106) is outside every window: an explicit
    // coverage limitation, never a guess.
    assert_eq!(
        indexed.reasons(),
        [(106, "sequence_outside_known_generations".to_owned())]
    );
    let expected: Vec<u64> = (1..=frames.len() as u64).filter(|f| *f != 106).collect();
    assert_eq!(indexed.frames_of(&indexed.sessions[0]), expected);
}

/// A tuple reused after a long first generation: a far ISN is a separate
/// session; an ISN near the first generation's frontier (but far from its
/// first byte) is ambiguous between the two, and is never merged into it.
#[test]
fn an_advanced_frontier_never_merges_a_reused_tuple() {
    let mut config = config("v1");
    config.max_stream_span = 4_096;
    let first = bulk(1_000, 100, 100);
    let frontier = 1_001 + 100 * 100;
    for (label, isn, ambiguous) in [
        ("far", frontier + 100_000, false),
        ("near", frontier + 500, true),
    ] {
        let root = scratch!("long-reuse");
        let mut frames = first.clone();
        frames.extend(bulk(isn, 3, 10));
        let indexed = run(&root, label, &pcap(&frames), &config).unwrap();
        let first_frames: Vec<u64> = (1..=first.len() as u64).collect();
        assert_eq!(
            indexed.frames_of(&indexed.sessions[0]),
            first_frames,
            "{label}"
        );
        assert_eq!(indexed.sessions.len(), 2, "{label}");
        let second = indexed.frames_of(&indexed.sessions[1]);
        assert!(second.iter().all(|f| *f > first.len() as u64), "{label}");
        let reasons = indexed.reasons();
        if ambiguous {
            assert!(!reasons.is_empty(), "{label}");
            assert!(
                reasons.iter().all(|(_, r)| r == "ambiguous_tcp_generation"),
                "{label}"
            );
        } else {
            assert!(reasons.is_empty(), "{label}: {reasons:?}");
        }
        assert_ne!(
            indexed.sessions[0].str_at("identity"),
            indexed.sessions[1].str_at("identity")
        );
    }
}

/// A midstream generation whose client FINs at `positions` distinct sequence
/// numbers, each sent `copies` times. The server never FINs, so the
/// generation stays open and every position stays provisional.
fn provisional_fins(positions: u32, copies: usize) -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    for i in 0..positions {
        for _ in 0..copies {
            frames.push(tcp(C, S, 5_000 + i * 10, 9_000, FIN_ACK, b""));
        }
    }
    frames
}

/// FIN positions before a SYN are bounded by --tcp-provisional-fins:
/// repeated positions cost nothing, the limit passes and one more fails.
#[test]
fn provisional_fin_positions_hold_at_their_limit_and_fail_one_past_it() {
    let root = scratch!("long-fins");
    let mut config = config("v1");
    config.max_tcp_provisional_fins = 4;
    let at = run(&root, "at", &pcap(&provisional_fins(4, 50)), &config).unwrap();
    assert_eq!(at.sessions.len(), 1);
    assert_eq!(at.frames_of(&at.sessions[0]).len(), 200);
    let error = run(&root, "over", &pcap(&provisional_fins(5, 1)), &config)
        .err()
        .unwrap();
    assert_eq!(error.field, "index_tcp_provisional_fins");
    assert_eq!(error.offset, 5, "the frame that exceeded the bound");
    assert_nothing_published(&root.join("over"));
}
