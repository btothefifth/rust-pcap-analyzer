//! What a session record says about its packets: time and frame bounds over
//! every packet it owns, fragments included, and the ambiguous packets that
//! name it as a candidate without being its own.
use crate::support::*;
use pcap_evidence_testkit::capture::{Pcap, PcapNg};
use pcap_evidence_testkit::packet::{Ipv4, Udp};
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
    let owned: Vec<u64> = indexed.frames.clone();
    for (session, identity) in indexed.sessions.iter().zip(&identities) {
        // The default membership leaves the ambiguous frames out.
        for u in &ambiguous {
            assert!(!owned.contains(&u.dec_at("frame")));
        }
        // A search of the unassigned frames from the session's first frame
        // finds as many naming it as its record counts.
        let found = indexed
            .unassigned
            .iter()
            .filter(|u| u.dec_at("frame") >= session.dec_at("first_frame"))
            .filter(|u| {
                u.array_at("candidate_sessions")
                    .iter()
                    .any(|v| v.as_str() == Some(identity))
            })
            .count() as u64;
        assert_eq!(found, session.dec_at("ambiguous_frames"));
        assert_eq!(found, ambiguous.len() as u64);
    }
    // Every other unassigned frame names no candidate.
    for u in &indexed.unassigned {
        if u.str_at("reason") != "ambiguous_tcp_generation" {
            assert!(u.array_at("candidate_sessions").is_empty());
        }
    }
}
