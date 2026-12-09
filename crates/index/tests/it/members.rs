//! What a session record says about its packets: time and frame bounds over
//! every packet it owns, fragments included, and the ambiguous packets that
//! name it as a candidate without being its own.
use crate::support::*;
use pcap_evidence_testkit::capture::{Pcap, PcapNg};
use pcap_evidence_testkit::json::Value;
use pcap_evidence_testkit::packet::{Ipv4, Tcp, Udp};
use pcap_evidence_testkit::scratch;

/// A UDP datagram split into a head and a tail fragment.
fn fragments() -> (Vec<u8>, Vec<u8>) {
    let datagram = Udp::new(7, 9).datagram_ipv4(A, B, &[1u8; 40]);
    let (head, tail) = datagram.split_at(16);
    (
        ip_frame(&[], &Ipv4::new(A, B, 17).fragment(0, true).packet(head)),
        ip_frame(&[], &Ipv4::new(A, B, 17).fragment(16, false).packet(tail)),
    )
}

/// A classic capture whose frame `i` is stamped `seconds[i]`.
fn stamped(frames: &[Vec<u8>], seconds: &[u32]) -> Vec<u8> {
    Pcap::new(1).packets(frames, |i| (seconds[i], 0)).bytes()
}

const NS: u64 = 1_000_000_000;

/// A datagram's session spans the earliest and latest of its fragments, in
/// either arrival order and with the capture's clock running backwards; its
/// birth frame stays the frame that completed the datagram.
#[test]
fn a_session_spans_every_fragment_in_time_and_frames() {
    let root = scratch!("members-fragments");
    let (head, tail) = fragments();
    for (label, frames, seconds, first, last) in [
        (
            "head-first",
            vec![head.clone(), tail.clone()],
            [10, 20],
            10,
            20,
        ),
        (
            "tail-first",
            vec![tail.clone(), head.clone()],
            [10, 20],
            10,
            20,
        ),
        (
            "clock-reversed",
            vec![head.clone(), tail.clone()],
            [30, 10],
            10,
            30,
        ),
    ] {
        let indexed = run(&root, label, &stamped(&frames, &seconds), &config("v1")).unwrap();
        assert_eq!(indexed.partition(), [vec![1, 2]], "{label}");
        let s = &indexed.sessions[0];
        assert_eq!(
            (
                s.dec_at("birth_frame"),
                s.dec_at("first_frame"),
                s.dec_at("last_frame")
            ),
            (2, 1, 2),
            "{label}"
        );
        assert_eq!(
            (
                s.dec_at("first_timestamp_ns"),
                s.dec_at("last_timestamp_ns")
            ),
            (first * NS, last * NS),
            "{label}"
        );
        // A time-window search for the first fragment's time finds the session.
        let earliest = seconds[0] as u64 * NS;
        assert!(s.dec_at("first_timestamp_ns") <= earliest, "{label}");
        assert!(earliest <= s.dec_at("last_timestamp_ns"), "{label}");
    }
}

/// A fragment without a timestamp (a Simple Packet Block) is counted and
/// leaves the session's times to the fragment that has one.
#[test]
fn an_untimed_fragment_is_counted_and_leaves_the_times_to_the_others() {
    let root = scratch!("members-untimed");
    let (head, tail) = fragments();
    for (label, untimed_first) in [("spb-head", true), ("spb-tail", false)] {
        // Microsecond resolution: the timed fragment is at 7 ms.
        let mut capture = PcapNg::new().interface(1, 0);
        capture = if untimed_first {
            capture
                .simple_packet(head.len() as u32, &head)
                .packet(0, 7_000, &tail)
        } else {
            capture
                .packet(0, 7_000, &head)
                .simple_packet(tail.len() as u32, &tail)
        };
        let indexed = run(&root, label, &capture.bytes(), &config("v1")).unwrap();
        let s = &indexed.sessions[0];
        assert_eq!(s.dec_at("packets_without_timestamp"), 1, "{label}");
        assert_eq!(
            (
                s.dec_at("first_timestamp_ns"),
                s.dec_at("last_timestamp_ns")
            ),
            (7_000_000, 7_000_000),
            "{label}"
        );
    }
}

/// How many unassigned frames name `session`, searching from its
/// `ambiguous_first_frame` as the contract says; asserts the search finds as
/// many as the record counts.
fn search(indexed: &Indexed, session: &Value) -> u64 {
    let identity = session.str_at("identity");
    let from = match session.get("ambiguous_first_frame") {
        Some(Value::Null) => u64::MAX,
        _ => session.dec_at("ambiguous_first_frame"),
    };
    let found = indexed
        .unassigned
        .iter()
        .filter(|u| u.dec_at("frame") >= from)
        .filter(|u| {
            u.array_at("candidate_sessions")
                .iter()
                .any(|v| v.as_str() == Some(identity))
        })
        .count() as u64;
    assert_eq!(found, session.dec_at("ambiguous_frames"));
    found
}

/// A reused tuple inside the old connection's span: its packets could belong
/// to either generation. Neither session owns them; each counts them, and each
/// unassigned record names both, so a search from either session finds them
/// with the uncertainty kept.
#[test]
fn an_ambiguous_packet_names_every_candidate_and_belongs_to_none() {
    let root = scratch!("members-ambiguous");
    let (c, s) = ((A, 40_000), (B, 80));
    let mut frames = connection(c, s, 1_000, 3);
    frames.extend(connection(c, s, 900_000, 2));
    let indexed = run(&root, "n", &pcap(&frames), &config("v1")).unwrap();
    let ambiguous: Vec<_> = indexed
        .unassigned
        .iter()
        .filter(|u| u.str_at("reason") == "ambiguous_tcp_generation")
        .collect();
    assert!(!ambiguous.is_empty());
    let identities: Vec<&str> = indexed
        .sessions
        .iter()
        .map(|s| s.str_at("identity"))
        .collect();
    assert_eq!(identities.len(), 2);
    for u in &ambiguous {
        let named: Vec<&str> = u
            .array_at("candidate_sessions")
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(named, identities, "frame {}", u.dec_at("frame"));
    }
    // The default membership leaves the ambiguous frames out.
    for u in &ambiguous {
        assert!(!indexed.frames.contains(&u.dec_at("frame")));
    }
    for session in &indexed.sessions {
        assert_eq!(search(&indexed, session), ambiguous.len() as u64);
    }
    // Every other unassigned frame names no candidate.
    for u in &indexed.unassigned {
        if u.str_at("reason") != "ambiguous_tcp_generation" {
            assert!(u.array_at("candidate_sessions").is_empty());
        }
    }
}

/// An ambiguous segment split into two fragments, the first of them before
/// the second candidate's birth: a search from that candidate's
/// `ambiguous_first_frame` still finds both, though they precede its own
/// first frame.
#[test]
fn an_ambiguous_fragment_before_a_candidates_birth_is_found_from_it() {
    let root = scratch!("members-ambiguous-fragment");
    let (c, s) = ((A, 40_000), (B, 80));
    let mut frames = connection(c, s, 1_000, 3);
    let mut segment = Tcp::new(c.1, s.1);
    segment.sequence = 900_001;
    segment.acknowledgment = 910_001;
    segment.flags = PSH_ACK;
    let bytes = segment.segment_ipv4(c.0, s.0, &[0x5a; 40]);
    let (head, tail) = bytes.split_at(16);
    let head = ip_frame(&[], &Ipv4::new(c.0, s.0, 6).fragment(0, true).packet(head));
    let tail = ip_frame(
        &[],
        &Ipv4::new(c.0, s.0, 6).fragment(16, false).packet(tail),
    );
    frames.push(head);
    let head_frame = frames.len() as u64;
    let reuse = connection(c, s, 900_000, 0);
    frames.extend(reuse[..3].iter().cloned());
    frames.push(tail);
    let tail_frame = frames.len() as u64;
    let indexed = run(&root, "n", &pcap(&frames), &config("v1")).unwrap();
    assert_eq!(indexed.sessions.len(), 2, "{:?}", indexed.reasons());
    let named: Vec<u64> = indexed
        .unassigned
        .iter()
        .filter(|u| u.str_at("reason") == "ambiguous_tcp_generation")
        .map(|u| u.dec_at("frame"))
        .collect();
    assert!(
        named.contains(&head_frame) && named.contains(&tail_frame),
        "{:?}",
        indexed.reasons()
    );
    let later = &indexed.sessions[1];
    assert_eq!(later.dec_at("birth_frame"), head_frame + 1);
    assert_eq!(later.dec_at("ambiguous_first_frame"), head_frame);
    assert!(later.dec_at("ambiguous_first_frame") < later.dec_at("first_frame"));
    for session in &indexed.sessions {
        assert!(search(&indexed, session) >= 2);
    }
}
