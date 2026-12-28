//! Inspect only resolved member artifacts. Every transition here goes
//! through the sealed checkpoint and the committed cursor.
use crate::chain::{declaration, rows};
use crate::support::*;
use pcap_evidence_index::build::RECEIPT;
use pcap_evidence_index::chain::declaration::Member;
use pcap_evidence_index::chain::{Chain, BINDING};
use pcap_evidence_index::{Built, ErrorCode, IndexConfig, LedgerFull};
use pcap_evidence_testkit::capture::{Pcap, PcapNg};
use pcap_evidence_testkit::json;
use pcap_evidence_testkit::packet::{Ipv4, Udp};
use pcap_evidence_testkit::scratch;
use std::fs;
use std::path::{Path, PathBuf};

const C: End = (A, 40_000);
const S: End = (B, 80);

fn chain(root: &Path, count: u32, mut cfg: IndexConfig) -> Chain {
    cfg.max_source_bytes = 64 << 10;
    cfg.max_work_bytes = 8 << 20;
    cfg.sort_memory_bytes = 192 << 10;
    cfg.max_metadata_records = 16;
    Chain::open(root, declaration(count), cfg).unwrap()
}

fn source(root: &Path, n: u32, start: u32, frames: &[Vec<u8>]) -> PathBuf {
    let path = root.join(format!("{n}.pcap"));
    let bytes = Pcap::new(1)
        .packets(frames, |i| (start + i as u32, 0))
        .bytes();
    fs::write(&path, bytes).unwrap();
    path
}

fn commit(chain: &Chain, root: &Path, n: u32, start: u32, frames: &[Vec<u8>]) -> Indexed {
    commit_file(chain, n, &source(root, n, start, frames))
}

fn commit_file(chain: &Chain, n: u32, path: &Path) -> Indexed {
    let worker = chain.prepare(n, path).unwrap();
    let revision = worker.entry().revision;
    assert!(worker.commit().unwrap());
    let directory = chain.resolve(revision, n).unwrap().directory;
    read(Built {
        receipt: fs::read_to_string(directory.join(RECEIPT)).unwrap(),
        directory,
        reused: false,
    })
}

#[test]
fn fin_exchange_preserves_the_final_ack_but_a_repeated_isn_starts_another_connection() {
    let root = scratch!("rotation-fin");
    let chain = chain(&root, 2, config("v"));
    let mut frames = connection(C, S, 100, 1);
    let ack = frames.pop().unwrap();
    let first = commit(&chain, &root, 1, 100, &frames);
    let closed = &first.sessions[0];
    assert!(closed.bool_at("tcp.closed"));
    let second = commit(&chain, &root, 2, 110, &[ack, tcp(C, S, 100, 0, SYN, b"")]);
    assert_eq!(second.partition(), [vec![1], vec![2]]);
    assert_eq!(
        second.sessions[0].str_at("identity"),
        closed.str_at("identity")
    );
    let new = &second.sessions[1];
    assert_ne!(new.str_at("identity"), closed.str_at("identity"));
    assert_eq!(new.u64_at("birth_member"), 2);
    assert!(!new.bool_at("tcp.closed"));
    assert!(!new.bool_at("tcp.midstream"));
    assert!(new.at("possible_predecessor").is_null());
}

#[test]
fn a_forward_gap_after_an_ack_marks_only_the_affected_segment() {
    let root = scratch!("rotation-frontier");
    let chain = chain(&root, 3, config("v"));
    let first = commit(
        &chain,
        &root,
        1,
        100,
        &[
            tcp(C, S, 100, 0, SYN, b""),
            tcp(C, S, 101, 0, PSH_ACK, b"ab"),
        ],
    );
    let gap = commit(
        &chain,
        &root,
        2,
        102,
        &[
            tcp(C, S, 103, 0, ACK, b""),
            tcp(C, S, 106, 0, PSH_ACK, b"x"),
        ],
    );
    let next = commit(&chain, &root, 3, 104, &[tcp(C, S, 107, 0, PSH_ACK, b"y")]);
    assert_eq!(gap.partition(), [vec![1, 2]]);
    assert_eq!(next.partition(), [vec![1]]);
    for (member, coverage) in [(&gap, "sequence_gap"), (&next, "observed")] {
        let s = &member.sessions[0];
        assert_eq!(s.str_at("identity"), first.sessions[0].str_at("identity"));
        assert_eq!(s.str_at("coverage"), coverage);
        assert_eq!(s.str_at("end.reason"), "member_end");
    }
    assert_eq!(next.sessions[0].dec_at("payload_bytes.initiator"), 4);
    assert_eq!(next.sessions[0].dec_at("frame_base"), 4);
    assert_eq!(next.sessions[0].dec_at("last_frame"), 5);
}

#[test]
fn a_clock_reversal_or_gap_closes_the_old_identity_and_links_a_midstream_birth() {
    for gap in [false, true] {
        let root = scratch!("rotation-boundary");
        let chain = chain(&root, if gap { 3 } else { 2 }, config("v"));
        let first = commit(
            &chain,
            &root,
            1,
            300,
            &[
                tcp(C, S, 100, 0, SYN, b""),
                tcp(C, S, 101, 0, PSH_ACK, b"x"),
            ],
        );
        let old = first.sessions[0].str_at("identity");
        let (next, boundary) = if gap {
            assert!(chain.prepare_gap(2, 10, 10).unwrap().commit().unwrap());
            (3, "chain_gap")
        } else {
            (2, "time_reversal")
        };
        let after = commit(
            &chain,
            &root,
            next,
            if gap { 302 } else { 180 },
            &[tcp(C, S, 102, 0, PSH_ACK, b"y")],
        );
        let dir = chain
            .resolve(chain.snapshot().unwrap().revision(), 2)
            .unwrap()
            .directory;
        let receipt = json::document(fs::read(dir.join(BINDING)).unwrap());
        assert_eq!(receipt.str_at("context.boundary"), boundary);
        let records = rows(&dir);
        assert_eq!(records[0].str_at("identity"), old);
        if gap {
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].str_at("coverage"), "chain_gap");
        } else {
            assert_eq!(records[0].str_at("end.reason"), "chain_boundary");
            assert_eq!(records[0].dec_at("frames.count"), 0);
        }
        let new = after.sessions.last().unwrap();
        assert_ne!(new.str_at("identity"), old);
        assert_eq!(new.str_at("possible_predecessor"), old);
        assert!(new.bool_at("tcp.midstream"));
        assert_eq!(new.dec_at("birth_frame"), 3);
        assert_eq!(after.frames_of(new), [1]);
    }
}

/// A recorder can write packets a little out of order, and one packet of anybody can have a wrong
/// time. The clock was only set back if that is not enough to explain the times.
#[test]
fn a_connection_goes_on_if_the_clock_does() {
    let syn = tcp(C, S, 100, 0, SYN, b"");
    let next = |n: u32| tcp(C, S, 101 + n, 0, PSH_ACK, b"x");
    let other = udp((A, 7), (B, 9), b"x");
    let write = |path: PathBuf, frames: &[(u32, Vec<u8>)]| {
        let packets: Vec<_> = frames.iter().map(|(_, frame)| frame.clone()).collect();
        let capture = Pcap::new(1).packets(&packets, |i| (frames[i].0, 0));
        fs::write(&path, capture.bytes()).unwrap();
        path
    };
    for (before, after, goes_on) in [
        (&[][..], &[(300, next(1))][..], true),
        // Two files in the wrong order would look like this.
        (&[], &[(298, next(1)), (299, next(2))], false),
        (&[], &[(299, next(1))], false),
        // The first packets of the file or the last one of the file before are wrong.
        (&[], &[(5, other.clone()), (302, next(1))], true),
        (
            &[],
            &[(5, other.clone()), (6, other.clone()), (302, next(1))],
            true,
        ),
        (&[(9000, other.clone())], &[(302, next(1))], true),
        // The clock is far behind for good.
        (&[], &[(5, other.clone()), (6, next(1))], false),
        // Nothing else says so, but there were only two packets.
        (&[(9000, other.clone())], &[(5, other.clone())], false),
    ] {
        let root = scratch!("rotation-early");
        let chain = chain(&root, 2, config("v"));
        let start = [(300, syn.clone()), (301, next(0))];
        let first = commit_file(
            &chain,
            1,
            &write(root.join("1.pcap"), &[&start, before].concat()),
        );
        let second = commit_file(&chain, 2, &write(root.join("2.pcap"), after));
        let boundary = second
            .sessions
            .iter()
            .any(|s| s.str_at("end.reason") == "chain_boundary");
        assert_eq!(boundary, !goes_on, "{before:?} {after:?}");
        let session = second.sessions.iter().find(|s| {
            s.str_at("identity") == first.sessions[0].str_at("identity")
                && s.str_at("coverage") == "observed"
        });
        assert_eq!(session.is_some(), goes_on, "{before:?} {after:?}");
    }
}

/// The files of a recorder, each with the time of its first packet. What each connection has in
/// each of them: the file, the frame of its birth, how it ends there and its packets.
fn followed(name: &str, files: &[(u32, Vec<Vec<u8>>)]) -> Vec<(u32, u64, String, u64)> {
    let root = scratch!(name);
    let mut seen = Vec::new();
    for (n, (start, frames)) in (1..).zip(files) {
        // Each time the program begins anew.
        let chain = chain(&root, files.len() as u32, config("v"));
        let member = commit(&chain, &root, n, *start, frames);
        let source = |m: &Member| Ok(root.join(format!("{}.pcap", m.sequence)));
        assert_eq!(chain.verify(source).unwrap(), n);
        for s in &member.sessions {
            if s.str_at("transport") == "tcp" {
                let end = s.str_at("end.reason").to_owned();
                let (birth, count) = (s.dec_at("birth_frame"), s.dec_at("frames.count"));
                seen.push((n, birth, end, count));
            }
        }
    }
    seen
}

fn said(from: End, to: End, n: u32, m: u32, bytes: &[u8]) -> Vec<u8> {
    tcp(from, to, n, m, PSH_ACK, bytes)
}

fn opened() -> Vec<Vec<u8>> {
    vec![
        tcp(C, S, 1000, 0, SYN, b""),
        tcp(S, C, 5000, 1001, SYN_ACK, b""),
        said(C, S, 1001, 5001, b"ask"),
    ]
}

/// The clock of the recorder was set back, and a file without a packet of the connection lies
/// between. Its next segment has exactly the next number of both sides, or it does not count.
#[test]
fn only_the_very_next_segment_goes_on_after_the_clock_was_set_back() {
    let (open, cut) = ("member_end".to_owned(), "chain_boundary".to_owned());
    for (next, goes_on) in [
        (said(S, C, 5001, 1004, b"tell"), true),
        (said(C, S, 1004, 5001, b"ask"), true),
        (tcp(S, C, 5001, 1004, FIN_ACK, b""), true),
        // It does not say what it has got, or has not got the question.
        (tcp(S, C, 5001, 0, 0x08, b"tell"), false),
        (said(S, C, 5001, 1001, b"tell"), false),
        // Something is missing, or it was there before.
        (said(S, C, 5002, 1004, b"tell"), false),
        (said(S, C, 5001, 1005, b"tell"), false),
        (said(C, S, 1001, 5001, b"ask"), false),
        (tcp(C, S, 1004, 0, SYN, b""), false),
        // The numbers are right, but nobody opens a connection twice.
        (tcp(S, C, 5001, 1004, SYN_ACK, b""), false),
    ] {
        let files = [
            (300, opened()),
            (100, vec![datagram(1)]),
            (110, vec![next.clone()]),
        ];
        let mut expected = vec![(1, 1, open.clone(), 3)];
        if goes_on {
            expected.push((3, 1, open.clone(), 1));
        } else {
            expected.push((3, 1, cut.clone(), 0));
            expected.push((3, 5, open.clone(), 1));
        }
        assert_eq!(followed("rotation-set-back", &files), expected, "{next:?}");
    }
}

/// The clock was set back while two connections of the same ports were open. One was opened after
/// the other and nobody answered it, so only the other can go on. The times that are left are its
/// own, and the recorder goes on from them.
#[test]
fn of_two_connections_one_goes_on_after_the_clock_was_set_back() {
    let mut first = opened();
    first.push(tcp(C, S, 3_000_000_000, 0, SYN, b""));
    let files = [
        (300, first),
        (100, vec![datagram(1)]),
        (110, vec![datagram(1)]),
        (120, vec![said(S, C, 5001, 1004, b"tell")]),
    ];
    let (open, cut) = ("member_end".to_owned(), "chain_boundary".to_owned());
    assert_eq!(
        followed("rotation-two", &files),
        [
            (1, 1, open.clone(), 3),
            (1, 4, open.clone(), 1),
            (2, 4, cut, 0),
            (4, 1, open, 1)
        ]
    );
}

/// It is the same if a connection ended after a silence and the one before it stays.
#[test]
fn a_connection_that_ended_after_a_silence_leaves_no_time_behind() {
    let mut first = opened();
    first.push(tcp(C, S, 3_000_000_000, 0, SYN, b""));
    let files = [
        (300, first),
        // The older connection goes on, and the attempt after it is over.
        (900, vec![said(S, C, 5001, 1004, b"tell")]),
        (910, vec![datagram(1)]),
        (100, vec![datagram(1)]),
        (110, vec![said(C, S, 1004, 5005, b"ask")]),
    ];
    let open = "member_end".to_owned();
    let seen = followed("rotation-superseded", &files);
    assert_eq!(seen.last().unwrap(), &(5, 1, open, 1), "{seen:?}");
}

/// After the clock was set back the later one of two connections is over. What is left counts its
/// silence by the new time, although its first packets have a later one.
#[test]
fn a_connection_that_stays_ends_by_the_new_time() {
    let files = [
        (9000, opened()),
        (100, vec![said(S, C, 5001, 1004, b"tell")]),
        (101, vec![tcp(C, S, 3_000_000_000, 0, SYN, b"")]),
        (
            400,
            vec![
                said(C, S, 1004, 5005, b"ask"),
                tcp(S, C, 5005, 1007, FIN_ACK, b""),
                tcp(C, S, 1007, 5006, FIN_ACK, b""),
            ],
        ),
        (1000, (0..70).map(datagram).collect()),
    ];
    let seen = followed("rotation-stays", &files);
    let over = "idle_time".to_owned();
    assert_eq!(seen.last().unwrap(), &(5, 1, over, 0), "{seen:?}");
}

/// The first to go is the connection without a packet for longest. What ended with the clock change
/// does not count for the one that stays, neither for an import nor for an audit.
#[test]
fn an_audit_makes_room_with_the_same_connection() {
    let root = scratch!("rotation-audit-room");
    let mut c = config("v");
    c.max_sessions = 3;
    let open = || chain(&root, 3, c.clone());
    let mut first = opened();
    first.push(tcp((A, 40_001), S, 1000, 5000, PSH_ACK, b"ask"));
    first.push(tcp(C, S, 3_000_000_000, 0, SYN, b""));
    commit(&open(), &root, 1, 300, &first);
    commit(&open(), &root, 2, 100, &[datagram(1)]);
    let last = commit(&open(), &root, 3, 101, &[datagram(2)]);
    assert_eq!(last.sessions[0].dec_at("birth_frame"), 1);
    let source = |m: &Member| Ok(root.join(format!("{}.pcap", m.sequence)));
    assert_eq!(open().verify(source).unwrap(), 3);
}

/// What a session shows of a clock that was set back is that its times do not go on.
#[test]
fn a_connection_that_went_on_says_that_the_clock_was_set_back() {
    let root = scratch!("rotation-mark");
    let chain = chain(&root, 2, config("v"));
    commit(&chain, &root, 1, 300, &opened());
    let next = [said(S, C, 5001, 1004, b"tell")];
    let after = commit(&chain, &root, 2, 100, &next);
    let marks = after.sessions[0].at("tcp.anomalies").to_string();
    assert!(marks.contains("capture_clock_reversal"), "{marks}");
}

/// A connection that waits for its next packet after the clock was set back is the first to go if
/// there is no room, also in a later file. Nobody knows whether it goes on.
#[test]
fn a_connection_that_waits_makes_room_for_others_in_a_later_file() {
    let root = scratch!("rotation-waits");
    let mut c = config("v");
    c.max_sessions = 2;
    let chain = chain(&root, 3, c);
    commit(&chain, &root, 1, 300, &opened());
    commit(&chain, &root, 2, 100, &[datagram(1)]);
    let last = commit(&chain, &root, 3, 101, &[datagram(1), datagram(2)]);
    let ends = last.sessions.iter();
    let ends: Vec<_> = ends
        .map(|s| (s.dec_at("birth_frame"), s.str_at("end.reason")))
        .collect();
    let (cut, open) = ("ledger_cut", "member_end");
    assert_eq!(ends, [(1, cut), (4, open), (6, open)]);
    let source = |m: &Member| Ok(root.join(format!("{}.pcap", m.sequence)));
    assert_eq!(chain.verify(source).unwrap(), 3);
}

/// Two connections were open on the same ports, and the older one ended. An audit reads the files
/// in one go, and each import begins with a checkpoint that no longer has it. Where a file is
/// missing both name what ended in the same order, by the first connection that is still there.
#[test]
fn an_audit_orders_what_a_missing_file_ended_like_the_imports() {
    let root = scratch!("rotation-audit");
    let open = || chain(&root, 4, config("v"));
    let near = (A, 40_001);
    let mut first = opened();
    first.push(said(near, S, 1001, 5001, b"ask"));
    commit(&open(), &root, 1, 100, &first);
    // After a silence another connection has the first ports.
    let second = [
        tcp(C, S, 2_000_000_000, 0, SYN, b""),
        tcp(S, C, 5000, 2_000_000_001, SYN_ACK, b""),
        said(C, S, 2_000_000_001, 5001, b"ask"),
    ];
    commit(&open(), &root, 2, 900, &second);
    assert!(open().prepare_gap(3, 1, 1).unwrap().commit().unwrap());
    commit(&open(), &root, 4, 1000, &[datagram(1)]);
    let source = |m: &Member| Ok(root.join(format!("{}.pcap", m.sequence)));
    assert_eq!(open().verify(source).unwrap(), 4);
}

/// The last file was written before the second one. Nothing after the second one can go on there,
/// and nothing after the last one goes on with it as if nothing was between.
#[test]
fn a_file_in_the_wrong_place_goes_on_with_nothing() {
    let files = [
        (100, opened()),
        (
            120,
            vec![
                said(C, S, 1007, 5005, b"ask"),
                said(S, C, 5005, 1010, b"tell"),
            ],
        ),
        (
            110,
            vec![
                said(S, C, 5001, 1004, b"tell"),
                said(C, S, 1004, 5005, b"ask"),
            ],
        ),
    ];
    let (open, cut) = ("member_end".to_owned(), "chain_boundary".to_owned());
    assert_eq!(
        followed("rotation-order", &files),
        [
            (1, 1, open.clone(), 3),
            (2, 1, open.clone(), 2),
            (3, 1, cut, 0),
            (3, 6, open, 2)
        ]
    );
}

/// After the clock was set back, a silence counts by the new time.
#[test]
fn a_silence_is_seen_by_the_clock_that_was_set_back() {
    let reused = tcp(C, S, 900_000_000, 0, SYN, b"");
    let files = [
        (9000, opened()),
        (100, vec![said(S, C, 5001, 1004, b"tell"), datagram(1)]),
        (1000, (0..70).map(datagram).collect()),
        (1100, vec![reused, said(C, S, 900_000_001, 77, b"ask")]),
    ];
    let seen = followed("rotation-set-back-silence", &files);
    let last: Vec<_> = seen.iter().filter(|row| row.0 == 4).collect();
    assert_eq!(last.last().unwrap().3, 2, "{seen:?}");
    assert_eq!(last[0].2, "idle_time", "{seen:?}");
}

/// The capture has one direction only. What the other side sent is known from what is
/// acknowledged, and after a silence it has to go on from there as well.
#[test]
fn a_new_connection_with_near_numbers_of_the_only_side_is_another_one() {
    let first = [
        said(C, S, 1001, 5001, b"ask"),
        said(C, S, 1004, 5005, b"ask"),
    ];
    let end = "member_end".to_owned();
    for (ack, goes_on) in [(5009, true), (6000, true), (3_000_000_000, false)] {
        let files = [
            (100, first.to_vec()),
            (9000, vec![said(C, S, 1007, ack, b"ask")]),
        ];
        let mut expected = vec![(1, 1, end.clone(), 2)];
        if goes_on {
            expected.push((2, 1, end.clone(), 1));
        } else {
            expected.push((2, 1, "idle_time".to_owned(), 0));
            expected.push((2, 3, end.clone(), 1));
        }
        assert_eq!(followed("rotation-one-way", &files), expected, "{ack}");
    }
    // The other side sent much, of which the capture has nothing.
    let files = [
        (
            100,
            vec![opened()[0].clone(), said(C, S, 1001, 5001, b"ask")],
        ),
        (
            101,
            (1..9)
                .map(|n| tcp(C, S, 1004, 5001 + n * 1_000_000, ACK, b""))
                .collect(),
        ),
        (9000, vec![said(C, S, 1004, 8_005_009, b"ask")]),
    ];
    let seen = followed("rotation-one-way-far", &files);
    assert_eq!(seen.last().unwrap(), &(3, 1, end.clone(), 1), "{seen:?}");
    // One of these packets can come late, and says nothing new.
    let mut files = files;
    files[1].1.push(tcp(C, S, 1004, 5001, ACK, b""));
    let seen = followed("rotation-one-way-late", &files);
    assert_eq!(seen.last().unwrap(), &(3, 1, end, 1), "{seen:?}");
}

/// A small file has too few packets to show how the time goes on before its end.
#[test]
fn what_was_silent_ends_with_a_small_file() {
    let root = scratch!("rotation-small");
    let chain = chain(&root, 1, config("v"));
    let path = root.join("1.pcap");
    let packets = [1, 2, 2].map(|port| udp((A, port), (B, 9), b"x"));
    let capture = Pcap::new(1).packets(&packets, |i| ([100, 300, 301][i], 0));
    fs::write(&path, capture.bytes()).unwrap();
    let sessions = commit_file(&chain, 1, &path).sessions;
    let ends: Vec<_> = sessions.iter().map(|s| s.str_at("end.reason")).collect();
    assert_eq!(ends, ["idle_time", "member_end"]);
}

/// A station that is asked rarely, and answers late. Between its packets are hours, files without
/// any of them, and an end of the program.
#[test]
fn a_silent_connection_goes_on_in_a_later_file() {
    let said = |from, to, n, m, bytes: &[u8]| tcp(from, to, n, m, PSH_ACK, bytes);
    for (hole, coverage) in [(0, "observed"), (500, "sequence_gap")] {
        let root = scratch!("rotation-silence");
        let hour = 3600;
        let files = [
            vec![
                tcp(C, S, 1000, 0, SYN, b""),
                tcp(S, C, 5000, 1001, SYN_ACK, b""),
                said(C, S, 1001, 5001, b"ask"),
            ],
            [1; 70].map(datagram).to_vec(),
            vec![said(S, C, 5001 + hole, 1004, b"tell")],
            vec![said(C, S, 1004, 5005 + hole, b"ask")],
        ];
        let mut seen = Vec::new();
        for (n, frames) in (1..).zip(&files) {
            // Each time the program begins anew.
            let chain = chain(&root, files.len() as u32, config("v"));
            let member = commit(&chain, &root, n, n * hour, frames);
            let source = |m: &Member| Ok(root.join(format!("{}.pcap", m.sequence)));
            assert_eq!(chain.verify(source).unwrap(), n);
            for s in &member.sessions {
                if s.str_at("transport") == "tcp" {
                    let of = |name| s.str_at(name).to_owned();
                    seen.push((n, of("identity"), of("end.reason"), of("coverage")));
                }
            }
        }
        let identity = seen[0].1.clone();
        let row = |n, coverage: &str| {
            let end = "member_end".to_owned();
            (n, identity.clone(), end, coverage.to_owned())
        };
        assert_eq!(
            seen,
            [row(1, "observed"), row(3, coverage), row(4, "observed")]
        );
    }
}

/// At the start of a file nothing shows yet how the time goes on. The end of the file before does.
/// The packets of others show how late it is when a new connection comes whose own packets have no
/// time. With data it ends the old one, and what is left on its addresses has no time either.
#[test]
fn a_connection_without_times_ends_one_with_times() {
    let root = scratch!("rotation-untimed");
    let new = connection(C, S, 1 << 24, 2);
    for (name, packets, end) in [("data", 3..5, "idle_time"), ("syn", 0..1, "member_end")] {
        let root = root.join(name);
        fs::create_dir(&root).unwrap();
        let chain = chain(&root, 2, config("v"));
        let mut capture = PcapNg::new().interface(1, 0);
        // The times are in microseconds.
        for (i, frame) in connection(C, S, 100, 2)[..5].iter().enumerate() {
            capture = capture.packet(0, i as u64, frame);
        }
        let other = udp((A, 1), (B, 2), b"x");
        for i in 0..150 {
            capture = capture.packet(0, 400_000_000 + i, &other);
        }
        for frame in &new[packets] {
            capture = capture.simple_packet(frame.len() as u32, frame);
        }
        let path = root.join("1.pcapng");
        fs::write(&path, capture.bytes()).unwrap();
        let first = commit_file(&chain, 1, &path);
        let ends: Vec<_> = (first.sessions.iter())
            .map(|s| s.str_at("end.reason"))
            .collect();
        assert_eq!(ends, [end, "member_end", "member_end"], "{name}");
        let next = tcp(C, S, (1 << 24) + 3, 0, ACK, b"");
        commit(&chain, &root, 2, 500, &[next]);
    }
}

#[test]
fn a_new_file_makes_room_with_what_was_silent_before_it() {
    let root = scratch!("rotation-room");
    let mut c = config("v");
    c.max_sessions = 3;
    let chain = chain(&root, 2, c);
    let said = |port, n: u32| tcp((A, port), S, 100 + n, 500, PSH_ACK, b"x");
    let capture = Pcap::new(1)
        .packet(1000, 0, &said(1, 0))
        .packet(1010, 0, &said(2, 0))
        .packet(1500, 0, &said(3, 0))
        .packet(1500, 1, &said(3, 1));
    let path = root.join("1.pcap");
    fs::write(&path, capture.bytes()).unwrap();
    let first = commit_file(&chain, 1, &path);
    assert_eq!(first.sessions.len(), 3);
    // A new one needs room, and then the one that had to go for it goes on.
    let frames = [said(4, 0), said(1, 1)];
    let second = commit(&chain, &root, 2, 1501, &frames);
    let ends: Vec<_> = second
        .sessions
        .iter()
        .map(|s| (s.dec_at("birth_frame"), s.str_at("end.reason")))
        .collect();
    let (cut, open) = ("ledger_cut", "member_end");
    assert_eq!(ends, [(1, cut), (2, cut), (5, open), (6, open)]);
    let source = |m: &Member| Ok(root.join(format!("{}.pcap", m.sequence)));
    assert_eq!(chain.verify(source).unwrap(), 2);
}

#[test]
fn fragments_are_accounted_independently_on_each_side_of_a_rotation() {
    let root = scratch!("rotation-fragments");
    let chain = chain(&root, 3, config("v"));
    let datagram = Udp::new(7, 9).datagram_ipv4(A, B, &[1; 40]);
    let (head, tail) = datagram.split_at(16);
    let fragments = [
        ip_frame(&[], &Ipv4::new(A, B, 17).fragment(0, true).packet(head)),
        ip_frame(&[], &Ipv4::new(A, B, 17).fragment(16, false).packet(tail)),
    ];
    for (n, frame) in [(1, &fragments[0]), (2, &fragments[1])] {
        let single = commit(&chain, &root, n, n, std::slice::from_ref(frame));
        assert!(single.sessions.is_empty());
        assert_eq!(
            single.reasons(),
            [(1, "fragment_set_open_at_member_end".to_owned())]
        );
        assert!(single.unassigned[0]
            .array_at("candidate_sessions")
            .is_empty());
        assert_eq!(single.receipt.dec_at("frames.unassigned"), 1);
    }
    let joined = commit(&chain, &root, 3, 3, &fragments);
    assert_eq!(joined.partition(), [vec![1, 2]]);
}

fn datagram(port: u16) -> Vec<u8> {
    udp((A, port), (B, 9), b"x")
}

#[test]
fn both_idle_horizons_apply_across_files_despite_local_frame_numbers_restarting() {
    for reason in ["idle_frames", "idle_time"] {
        let root = scratch!("rotation-idle");
        let mut cfg = config("v");
        if reason == "idle_frames" {
            cfg.idle_frames = 1;
        } else {
            cfg.idle_timeout_ns = 1_000_000_000;
        }
        let chain = chain(&root, 3, cfg);
        let commit = |n, port| {
            let frame = datagram(port);
            if reason == "idle_time" {
                return commit(&chain, &root, n, 100 + n, &[frame]);
            }
            // Frames only count for packets without a time.
            let path = root.join(format!("{n}.pcapng"));
            let capture = pcap_evidence_testkit::capture::PcapNg::new().interface(1, 0);
            let capture = capture.simple_packet(frame.len() as u32, &frame);
            fs::write(&path, capture.bytes()).unwrap();
            commit_file(&chain, n, &path)
        };
        let first = commit(1, 1);
        let at_limit = commit(2, 2);
        assert_eq!(at_limit.sessions.len(), 1);
        let past_limit = commit(3, 1);
        assert_eq!(past_limit.partition(), [vec![], vec![1]]);
        let old = &past_limit.sessions[0];
        let new = &past_limit.sessions[1];
        assert_eq!(old.str_at("end.reason"), reason);
        assert_eq!(old.str_at("identity"), first.sessions[0].str_at("identity"));
        assert_ne!(new.str_at("identity"), old.str_at("identity"));
        assert!(new.at("possible_predecessor").is_null());
        assert_eq!(new.dec_at("birth_frame"), 3);
        assert_eq!(new.dec_at("birth_local_frame"), 1);
    }
}

#[test]
fn a_carried_session_counts_against_the_limit_before_preparing_the_next_member() {
    let root = scratch!("rotation-limit");
    let mut cfg = config("v");
    cfg.max_sessions = 1;
    let chain = chain(&root, 2, cfg);
    commit(&chain, &root, 1, 10, &[datagram(1)]);
    let before = chain.snapshot().unwrap();
    let path = source(&root, 2, 11, &[datagram(2)]);
    let err = chain.prepare(2, &path).err().unwrap();
    assert_eq!(
        (err.code, err.field),
        (ErrorCode::LimitExceeded, "index_sessions")
    );
    let after = chain.snapshot().unwrap();
    assert_eq!(before.head(), after.head());
    assert_eq!(after.next_member(), 2);
    assert_eq!(fs::read_dir(root.join("prepared")).unwrap().count(), 1);
}

#[test]
fn a_cut_forgets_the_oldest_link_only_in_the_member_that_overflows_the_fifo() {
    let root = scratch!("rotation-fifo");
    let mut cfg = config("v");
    cfg.max_sessions = 2;
    cfg.ledger_full = LedgerFull::Cut;
    let chain = chain(&root, 4, cfg);
    let first = commit(&chain, &root, 1, 10, &[1, 2].map(datagram));
    let cuts = commit(&chain, &root, 2, 12, &[3, 4].map(datagram));
    assert_eq!(cuts.receipt.dec_at("sessions.ledger_cuts"), 2);
    assert_eq!(
        cuts.receipt.dec_at("sessions.predecessor_links_forgotten"),
        0
    );
    for (old, cut) in first.sessions.iter().zip(&cuts.sessions) {
        assert_eq!(cut.str_at("identity"), old.str_at("identity"));
        assert_eq!(cut.str_at("end.reason"), "ledger_cut");
        assert_eq!(cut.dec_at("frames.count"), 0);
    }
    let overflow = commit(&chain, &root, 3, 14, &[datagram(5)]);
    assert_eq!(overflow.receipt.dec_at("sessions.ledger_cuts"), 1);
    assert_eq!(
        overflow
            .receipt
            .dec_at("sessions.predecessor_links_forgotten"),
        1
    );
    let returns = commit(&chain, &root, 4, 15, &[2, 1].map(datagram));
    let new: Vec<_> = returns
        .sessions
        .iter()
        .filter(|s| s.u64_at("birth_member") == 4)
        .collect();
    assert_eq!(new.len(), 2);
    assert_eq!(
        new[0].str_at("possible_predecessor"),
        first.sessions[1].str_at("identity")
    );
    assert!(new[1].at("possible_predecessor").is_null());
    assert_eq!(
        chain
            .verify(|m| Ok(root.join(format!("{}.pcap", m.sequence))))
            .unwrap(),
        4
    );
}

#[test]
fn a_gap_reports_predecessor_eviction_in_its_own_receipt() {
    let root = scratch!("rotation-gap-eviction");
    let mut cfg = config("v");
    cfg.max_sessions = 1;
    cfg.ledger_full = LedgerFull::Cut;
    let chain = chain(&root, 2, cfg);
    commit(&chain, &root, 1, 10, &[1, 2].map(datagram));
    assert!(chain.prepare_gap(2, 1, 1).unwrap().commit().unwrap());
    let receipt = chain.resolve(1, 2).unwrap().directory.join(BINDING);
    assert_eq!(
        json::lines(fs::read(receipt).unwrap())[0].dec_at("predecessor_links_forgotten"),
        1
    );
}

#[test]
fn a_past_ambiguity_does_not_create_segments_in_an_empty_member() {
    let root = scratch!("rotation-ambiguous");
    let chain = chain(&root, 2, config("v"));
    let frames = reused(C, S);
    let first = commit(&chain, &root, 1, 10, &frames);
    assert!(first
        .sessions
        .iter()
        .any(|s| s.dec_at("ambiguous_frames") > 0));
    let empty = commit(&chain, &root, 2, 100, &[]);
    assert!(empty.sessions.is_empty());
}

#[test]
fn a_missing_initial_timestamp_cannot_hide_a_reversal_after_stitching() {
    let root = scratch!("rotation-untimed");
    let chain = chain(&root, 2, config("v"));
    let frame = datagram(1);
    commit(&chain, &root, 1, 100, std::slice::from_ref(&frame));
    let path = root.join("untimed");
    let bytes = pcap_evidence_testkit::capture::PcapNg::new()
        .interface(1, 0)
        .simple_packet(frame.len() as u32, &frame)
        .packet(0, 1, &frame)
        .bytes();
    fs::write(&path, bytes).unwrap();
    assert_eq!(
        chain.prepare(2, &path).err().unwrap().field,
        "chain_untimed_start"
    );
    assert_eq!(chain.snapshot().unwrap().next_member(), 2);
}

#[test]
fn tracker_mode_carries_pre_syn_sequence_bounds_across_checkpoints() {
    let root = scratch!("rotation-tracker");
    let mut cfg = config("v");
    cfg.tcp_policy = pcap_evidence_index::TcpPolicy::Tracker;
    cfg.idle_frames = 1;
    let chain = chain(&root, 2, cfg);
    let first = commit(
        &chain,
        &root,
        1,
        1,
        &[
            tcp(C, S, 100, 0, SYN, b""),
            tcp(S, C, 502, 101, PSH_ACK, b"x"),
            tcp(S, C, 500, 101, PSH_ACK, b"y"),
        ],
    );
    let head = chain.snapshot().unwrap().head();
    let rejected = source(&root, 2, 4, &[tcp(S, C, 500, 101, SYN_ACK, b"")]);
    assert_eq!(
        chain.prepare(2, &rejected).err().unwrap().field,
        "index_tcp_late_syn_displacement"
    );
    assert_eq!(chain.snapshot().unwrap().head(), head);
    let last = commit(&chain, &root, 2, 4, &[tcp(S, C, 499, 101, SYN_ACK, b"")]);
    assert_eq!(
        last.sessions[0].str_at("identity"),
        first.sessions[0].str_at("identity")
    );
    assert_eq!(last.partition(), [vec![1]]);
}
