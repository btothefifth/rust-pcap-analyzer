//! Long-lived TCP connections: a session covers the sequence extent it has
//! carried, from its first byte to its frontier, not the reconstruction span
//! around its first byte.
use crate::support::*;
use pcap_evidence_testkit::capture::Pcap;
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
/// behind the frontier, one of the first data segment about 9,900 bytes
/// behind it, and a segment 5,000 bytes before the first byte.
#[test]
fn out_of_order_and_delayed_retransmissions_stay_within_the_extent() {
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
    let before = tcp(
        C,
        S,
        1_001u32.wrapping_sub(5_000),
        77_001,
        PSH_ACK,
        &[0x5a; 100],
    );
    frames.insert(106, before);
    let indexed = run(&root, "reorder", &pcap(&frames), &config).unwrap();
    assert_eq!(indexed.sessions.len(), 1);
    // Only the segment from before the first byte, by more than the span, is
    // outside the extent: an explicit coverage limitation, never a guess.
    assert_eq!(
        indexed.reasons(),
        [(107, "sequence_outside_known_generations".to_owned())]
    );
    let expected: Vec<u64> = (1..=frames.len() as u64).filter(|f| *f != 107).collect();
    assert_eq!(indexed.frames_of(&indexed.sessions[0]), expected);
}

/// A connection is reset and its tuple reused with an ISN inside the first
/// connection's extent; then a delayed retransmission of the first
/// connection arrives. It lies within both generations' extents, so it is
/// ambiguous between them, never the second session's.
#[test]
fn a_delayed_retransmission_after_reuse_is_never_the_later_sessions() {
    let root = scratch!("long-reset-reuse");
    let mut config = config("v1");
    config.max_stream_span = 4_096;
    let mut frames = bulk(1_000, 100, 100);
    frames.truncate(103);
    frames.push(tcp(C, S, 11_001, 77_001, RST, b""));
    let reset = frames.len() as u64;
    let mut later = bulk(1_989, 3, 10);
    later.insert(6, tcp(C, S, 2_001, 77_001, PSH_ACK, &[0x5a; 100]));
    let late = reset + 7;
    frames.extend(later);
    let indexed = run(&root, "reset", &pcap(&frames), &config).unwrap();
    assert_eq!(indexed.sessions.len(), 2);
    let first: Vec<u64> = (1..=reset).collect();
    assert_eq!(indexed.frames_of(&indexed.sessions[0]), first);
    // Both sides of the new one start again within the numbers of the old one. Only the late
    // packet can be of either.
    let second: Vec<u64> = (reset + 1..=frames.len() as u64)
        .filter(|f| *f != late)
        .collect();
    assert_eq!(indexed.frames_of(&indexed.sessions[1]), second);
    assert_eq!(
        indexed.reasons(),
        [(late, "ambiguous_tcp_generation".to_owned())]
    );
}

/// A tuple reused after a long first generation: a far ISN is a separate
/// session. So is one near the first generation's frontier, because nothing of that
/// generation comes after its FIN, and one in the middle or at the start of its extent,
/// because its packets go on exactly where the ones before had come to.
#[test]
fn an_advanced_frontier_never_merges_a_reused_tuple() {
    let mut config = config("v1");
    config.max_stream_span = 4_096;
    let first = bulk(1_000, 100, 100);
    let frontier = 1_001 + 100 * 100;
    for (label, isn) in [
        ("far", frontier + 100_000),
        ("near", frontier + 500),
        ("middle", 6_000),
        ("start", 1_001),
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
        assert!(reasons.is_empty(), "{label}: {reasons:?}");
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

/// A direction that has moved more than half the sequence space keeps its
/// extent through a retransmitted SYN: a retransmission from the middle of
/// what it carried is still its own.
#[test]
fn a_repeated_syn_keeps_an_extent_beyond_half_the_sequence_space() {
    let root = scratch!("long-repeated-syn");
    let mut config = config("v1");
    let span: u32 = (1 << 30) - 1;
    config.max_stream_span = span as usize;
    let server = 77_000;
    let data = [0x5a; 100];
    // Each segment lies just inside a span past the frontier: after four,
    // the client has moved about three quarters of the sequence space.
    let at = |k: u32| 1_001u32.wrapping_add(k.wrapping_mul(span - 1_000));
    let mut frames = vec![
        tcp(C, S, 1_000, 0, SYN, b""),
        tcp(S, C, server, 1_001, SYN_ACK, b""),
        tcp(C, S, 1_001, server + 1, ACK, b""),
    ];
    for k in 0..4 {
        frames.push(tcp(C, S, at(k), server + 1, PSH_ACK, &data));
    }
    frames.push(tcp(C, S, 1_000, 0, SYN, b""));
    frames.push(tcp(C, S, at(2), server + 1, PSH_ACK, &data));
    // It is a copy only if it comes soon.
    let capture = Pcap::new(1).packets(&frames, |i| (0, i as u32)).bytes();
    let indexed = run(&root, "resyn", &capture, &config).unwrap();
    one_session(&indexed, frames.len());
}

/// Numbers begin again after 4 GB, so behind 2 GB each one looks as if it came before the SYN.
#[test]
fn a_connection_that_moved_far_keeps_its_packets_beside_an_attempt() {
    let root = scratch!("long-attempt");
    let mut config = config("v1");
    let span: u32 = (1 << 30) - 1;
    config.max_stream_span = span as usize;
    let at = |k: u32| 1_001u32.wrapping_add(k.wrapping_mul(span - 1_000));
    let said = |k| tcp(C, S, at(k), 77_001, PSH_ACK, &[0x5a; 100]);
    // An attempt near the first numbers or near the last ones, which is refused. Without the first
    // packets: behind so much data, a SYN-ACK is none of this connection that came late.
    for (name, attempt) in [("first", 500), ("last", at(2)), ("unopened", at(3) + 50)] {
        let opened = name != "unopened";
        let mut frames = vec![
            tcp(C, S, 1_000, 0, SYN, b""),
            tcp(S, C, 77_000, 1_001, SYN_ACK, b""),
        ];
        frames.truncate(if opened { 2 } else { 0 });
        frames.extend((0..4).map(said));
        let begun = frames.len() as u64;
        let mut attempts = vec![
            tcp(C, S, attempt, 0, SYN, b""),
            tcp(S, C, 0, attempt.wrapping_add(1), RST | ACK, b""),
        ];
        if !opened {
            attempts = vec![tcp(C, S, attempt, 77_001, SYN_ACK, b"")];
        }
        let tried: Vec<u64> = (begun + 1..=begun + attempts.len() as u64).collect();
        frames.extend(attempts);
        if opened {
            frames.push(tcp(C, S, at(3) + 100, 77_001, PSH_ACK, b"next"));
        }
        let indexed = run(&root, name, &pcap(&frames), &config).unwrap();
        let mut owned: Vec<u64> = (1..=begun).collect();
        owned.extend(opened.then_some(frames.len() as u64));
        assert_eq!(indexed.partition(), [owned, tried]);
    }
}

/// The same if the server accepts a new connection: a late packet of the old one is in neither.
#[test]
fn a_late_packet_of_a_connection_that_moved_far_is_not_of_the_next_one() {
    let root = scratch!("long-late");
    let mut config = config("v1");
    let span: u32 = (1 << 30) - 1;
    config.max_stream_span = span as usize;
    let at = |k: u32| 1_001u32.wrapping_add(k.wrapping_mul(span - 1_000));
    let said = |k| tcp(C, S, at(k), 77_001, PSH_ACK, &[0x5a; 100]);
    let mut frames = vec![
        tcp(C, S, 1_000, 0, SYN, b""),
        tcp(S, C, 77_000, 1_001, SYN_ACK, b""),
    ];
    frames.extend((0..4).map(said));
    let next = at(2);
    frames.push(tcp(C, S, next, 0, SYN, b""));
    frames.push(tcp(S, C, 70_000, next + 1, SYN_ACK, b""));
    frames.push(tcp(C, S, next + 1, 70_001, PSH_ACK, b"new"));
    // The old connection waits for this one.
    frames.push(tcp(C, S, at(3) + 100, 77_001, PSH_ACK, b"late"));
    let indexed = run(&root, "late", &pcap(&frames), &config).unwrap();
    assert_eq!(indexed.partition(), [vec![1, 2, 3, 4, 5, 6], vec![7, 8, 9]]);
}

#[test]
fn a_retransmission_half_a_sequence_space_behind_still_belongs_to_the_session() {
    let root = scratch!("half-wrap");
    let mut cfg = config("v1");
    cfg.max_stream_span = (1 << 30) - 1;
    let mut frames = vec![tcp(C, S, 1000, 0, SYN, b"")];
    for offset in [0, 1 << 30, (1 << 31) - 1, 0] {
        frames.push(tcp(C, S, 1001 + offset, 0, PSH_ACK, &[42]));
    }
    let indexed = run(&root, "half", &pcap(&frames), &cfg).unwrap();
    one_session(&indexed, frames.len());
}

#[test]
fn a_retransmission_cannot_extend_the_frontier_by_more_than_the_span() {
    let root = scratch!("false-progress");
    let mut cfg = config("v1");
    cfg.max_stream_span = 1 << 29;
    let mut frames = vec![tcp(C, S, 1000, 0, SYN, b"")];
    let offsets = (0..=4).map(|k| k << 29).chain([(1 << 31) + 1, 0, 3 << 30]);
    for offset in offsets {
        frames.push(tcp(C, S, 1001 + offset, 0, PSH_ACK, &[42]));
    }
    let indexed = run(&root, "late", &pcap(&frames), &cfg).unwrap();
    assert_eq!(
        indexed.reasons(),
        [(9, "sequence_outside_known_generations".to_owned())]
    );
}

#[test]
fn measuring_spills_preserves_sealed_artifacts_and_separates_reuse() {
    use pcap_evidence_index::build;
    use std::fs;
    let root = scratch!("work-counters");
    let capture = root.join("bulk.pcap");
    fs::write(&capture, pcap(&bulk(1000, 4096, 20))).unwrap();
    let mut cfg = config("v1");
    cfg.sort_memory_bytes = 192 << 10;
    let reference = build::build(&capture, &root.join("reference"), &cfg).unwrap();
    let measured = root.join("measured");
    let (run, work) = build::measure(&capture, &measured, &cfg).unwrap();
    let mut published = 0;
    for entry in fs::read_dir(&reference.directory).unwrap() {
        let entry = entry.unwrap();
        let actual = fs::read(run.directory.join(entry.file_name())).unwrap();
        published += actual.len() as u64;
        assert_eq!(fs::read(entry.path()).unwrap(), actual);
    }
    assert!(work.peak_bytes >= published && work.peak_bytes <= cfg.max_work_bytes);
    for label in ["check", "rows"] {
        assert!(work.spill_bytes[label] >= 20 * 4096);
    }
    let (_, cached) = build::measure(&capture, &measured, &cfg).unwrap();
    assert_eq!(cached.peak_bytes, 0);
    assert!(cached.spill_bytes.is_empty());
}
