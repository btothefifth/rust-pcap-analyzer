use super::*;
use pcap_evidence_index::{
    build,
    chain::{
        cursor::RepairLimits,
        declaration::{Declaration, Header, LogicalInterface, Mapping, Member as Declared},
        RepairResult,
    },
    IndexConfig, LedgerFull,
};
use pcap_evidence_testkit::{
    capture::Pcap,
    json,
    packet::{Ethernet, Ipv4, Udp, ETHERTYPE_IPV4},
    scratch::Scratch,
    tiny_capture::{capture, ipv4_fragment, tcp},
};
use std::fs;

fn object(n: u32) -> ObjectIdentity {
    ObjectIdentity {
        store: "local".into(),
        key: format!("capture-{n}"),
        version: "v1".into(),
    }
}

fn config() -> IndexConfig {
    let mut cfg = IndexConfig::new(object(0));
    cfg.max_source_bytes = 64 << 10;
    cfg.max_work_bytes = 4 << 20;
    cfg.max_metadata_records = 16;
    cfg.sort_memory_bytes = 96 << 10;
    cfg.max_sessions = 8;
    cfg
}

fn chain(root: &Path) -> Chain {
    let header = Header {
        capture_point: "tap".into(),
        epoch: [42; 32],
        interfaces: vec![LogicalInterface {
            id: 7,
            link_type: 1,
            name: None,
        }],
    };
    let members = (1..=5)
        .map(|sequence| Declared {
            sequence,
            object: object(sequence),
            expected_sha256: None,
            mappings: vec![Mapping {
                section: 0,
                interface: 0,
                logical: 7,
            }],
        })
        .collect();
    Chain::open(root, Declaration { header, members }, config()).unwrap()
}

fn source(root: &Scratch, n: u32, time: u32, packet: &[u8]) -> PathBuf {
    root.write(&object(n).key, Pcap::new(1).packet(time, 0, packet).bytes())
}

fn id(directory: &Path, row: usize) -> String {
    json::lines(fs::read(directory.join(SESSIONS)).unwrap())[row]
        .str_at("identity")
        .to_owned()
}

fn options(session: String) -> Options {
    Options {
        sessions: vec![session],
        ..Options::default()
    }
}

fn markers(s: &Selection) -> Vec<(u32, u64, &'static str)> {
    s.boundaries
        .iter()
        .map(|b| (b.member, b.frame, b.reason))
        .collect()
}

fn data(seq: u32) -> Vec<u8> {
    tcp(false, seq, 0, 0x18, b"data")
}

fn udp(port: u16) -> Vec<u8> {
    let (a, b) = ([10, 0, 0, 1], [10, 0, 0, 2]);
    let d = Udp::new(port, 9).datagram_ipv4(a, b, b"x");
    Ethernet::new(ETHERTYPE_IPV4).frame(&Ipv4::new(a, b, 17).packet(&d))
}

#[test]
fn standalone_uses_only_published_artifacts_and_detects_mutation() {
    let dir = Scratch::new("selection-single");
    let src = dir.write("original", capture(&[data(100), data(104)]));
    let run = build(&src, &dir, &config()).unwrap().directory;
    let request = options(id(&run, 0));
    fs::remove_file(src).unwrap();
    let limits = Limits::default();
    let selected = Selection::single(&run, &request, &limits).unwrap();
    assert_eq!(selected.members[0].frames.len(), 2);
    assert_eq!(markers(&selected), [(0, 1, "midstream_start")]);
    let pins = json::document(selected.pins.encode());
    assert_eq!(pins.array_at("receipts[0].artifacts").len(), 4);
    assert_eq!(pins.str_at("receipts[0].object.version"), "v1");
    assert_eq!(
        Selection::single(
            &run,
            &request,
            &Limits {
                max_packets: 1,
                ..limits.clone()
            }
        )
        .unwrap_err()
        .field,
        "export_packets"
    );
    let path = run.join(SESSION_FRAMES);
    let mut bytes = fs::read(&path).unwrap();
    bytes[0] ^= 1;
    fs::write(&path, bytes).unwrap();
    assert_eq!(
        Selection::single(&run, &request, &limits)
            .unwrap_err()
            .field,
        "export_artifact"
    );
}

#[test]
fn pinned_generation_ignores_preparations_and_later_commits_and_checks_spanning_fragments() {
    let dir = Scratch::new("selection-pin");
    let chain = chain(&dir);
    let limits = Limits::default();
    let packet = data(100);
    let a = source(&dir, 1, 1, &packet);
    let b = source(&dir, 2, 2, &ipv4_fragment(&packet, 0..16, true));
    let c = source(&dir, 3, 3, &data(104));
    assert!(chain.prepare(1, &a).unwrap().commit().unwrap());
    let request = options(id(&chain.resolve(1, 1).unwrap().directory, 0));
    let worker = chain.prepare(2, &b).unwrap();
    let previous = Selection::chain(&chain, 1, None, &request, &limits).unwrap();
    assert_eq!(previous.members.len(), 1);
    assert!(Selection::chain(&chain, 1, Some(2), &request, &limits).is_err());
    assert!(worker.commit().unwrap());
    assert!(chain.prepare(3, &c).unwrap().commit().unwrap());
    let pinned = Selection::chain(&chain, 1, Some(1), &request, &limits).unwrap();
    assert_eq!(previous.pins, pinned.pins);
    let current = Selection::chain(&chain, 1, None, &request, &limits).unwrap();
    assert_eq!(current.members.len(), 3);
    let middle = &current.members[1];
    assert!(middle.frames.is_empty());
    assert_eq!(middle.fragments[&1], request.sessions);
    assert!(middle.scopes.contains_key(&request.sessions[0]));
    assert_eq!(middle.logical[&(0, 0)], 7);
    assert_eq!(
        markers(&current),
        [
            (1, 1, "midstream_start"),
            (2, 0, "member_boundary"),
            (3, 0, "member_boundary")
        ]
    );
    assert_eq!(
        Selection::chain(
            &chain,
            1,
            None,
            &request,
            &Limits {
                max_fragment_candidates: 0,
                ..limits
            }
        )
        .unwrap_err()
        .field,
        "export_fragment_candidates"
    );
}

#[test]
fn gap_links_survive_repair_at_their_original_revision_and_sequence() {
    let dir = Scratch::new("selection-gap");
    let chain = chain(&dir);
    let limits = Limits::default();
    let a = source(&dir, 1, 1, &data(100));
    let _b = source(&dir, 2, 2, &data(104));
    let c = source(&dir, 3, 3, &data(108));
    assert!(chain.prepare(1, &a).unwrap().commit().unwrap());
    assert!(chain.prepare_gap(2, 1, 1).unwrap().commit().unwrap());
    assert!(chain.prepare(3, &c).unwrap().commit().unwrap());
    let old = id(&chain.resolve(1, 1).unwrap().directory, 0);
    let next = id(&chain.resolve(1, 3).unwrap().directory, 0);
    let mut request = options(next.clone());
    let alone = Selection::chain(&chain, 1, None, &request, &limits).unwrap();
    assert_eq!(alone.members.len(), 1);
    assert!(markers(&alone).contains(&(2, 0, "chain_gap")));
    request.with_predecessors = true;
    let linked = Selection::chain(&chain, 1, None, &request, &limits).unwrap();
    assert_eq!(linked.sessions, [old.clone(), next]);
    assert!(markers(&linked).contains(&(2, 0, "chain_gap")));
    assert!(markers(&linked).contains(&(3, 1, "session_link")));
    assert_eq!(linked.members.len(), 2);
    assert!(matches!(
        chain
            .repair(2, RepairLimits::default(), |m| Ok(Some(
                dir.join(&m.object.key)
            )))
            .unwrap(),
        RepairResult::Switched(2)
    ));
    let replay = Selection::chain(&chain, 1, Some(3), &request, &limits).unwrap();
    assert_eq!(linked.pins, replay.pins);
    assert_eq!(linked.boundaries, replay.boundaries);
    let historical = Selection::chain(&chain, 1, None, &request, &limits).unwrap();
    assert_eq!(linked.sessions, historical.sessions);
    assert!(Selection::chain(&chain, 2, Some(3), &request, &limits).is_err());
    let repaired = Selection::chain(&chain, 2, None, &options(old), &limits).unwrap();
    assert_eq!(repaired.members.len(), 3);
    assert!(!markers(&repaired).contains(&(2, 0, "chain_gap")));
}

#[test]
fn a_zero_frame_closure_carries_the_time_reversal_boundary() {
    let dir = Scratch::new("selection-reversal");
    let chain = chain(&dir);
    let a = source(&dir, 1, 200, &data(100));
    let b = source(&dir, 2, 1, &data(104));
    assert!(chain.prepare(1, &a).unwrap().commit().unwrap());
    assert!(chain.prepare(2, &b).unwrap().commit().unwrap());
    let request = options(id(&chain.resolve(1, 1).unwrap().directory, 0));
    let selected = Selection::chain(&chain, 1, None, &request, &Limits::default()).unwrap();
    assert_eq!(selected.members.len(), 1);
    assert!(markers(&selected).contains(&(2, 0, "time_reversal")));
}

/// Another connection has the first member alone. This one was open before the capture has it, so
/// that a part of it can be missing where the clock went back.
#[test]
fn a_connection_that_was_open_when_the_clock_went_back_has_that_boundary() {
    let dir = Scratch::new("selection-reversal-birth");
    let chain = chain(&dir);
    let a = source(&dir, 1, 200, &udp(1));
    let b = source(&dir, 2, 1, &data(100));
    assert!(chain.prepare(1, &a).unwrap().commit().unwrap());
    assert!(chain.prepare(2, &b).unwrap().commit().unwrap());
    let rows = fs::read(chain.resolve(1, 2).unwrap().directory.join(SESSIONS)).unwrap();
    let rows = json::lines(rows);
    let row = rows.iter().find(|row| row.str_at("transport") == "tcp");
    let request = options(row.unwrap().str_at("identity").into());
    let selected = Selection::chain(&chain, 1, None, &request, &Limits::default()).unwrap();
    assert_eq!(
        markers(&selected),
        [(2, 0, "time_reversal"), (2, 1, "midstream_start")]
    );
}

#[test]
fn cut_predecessors_are_ordered_and_linked_without_exporting_the_evicting_tuple() {
    let dir = Scratch::new("selection-cut");
    let mut cfg = config();
    cfg.max_sessions = 2;
    cfg.ledger_full = LedgerFull::Cut;
    let src = dir.write("src", capture(&[udp(1), udp(2), udp(3), udp(1)]));
    let run = build(&src, &dir, &cfg).unwrap().directory;
    let mut request = options(id(&run, 3));
    request.with_predecessors = true;
    let selection = Selection::single(&run, &request, &Limits::default()).unwrap();
    assert_eq!(selection.sessions, [id(&run, 0), id(&run, 3)]);
    assert_eq!(
        selection.members[0]
            .frames
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        [1, 4]
    );
    assert_eq!(
        markers(&selection),
        [(0, 3, "cut_by_budget"), (0, 4, "session_link")]
    );
}

#[test]
fn two_selected_candidates_share_a_single_conditional_frame() {
    fn connection(c: u32) -> Vec<Vec<u8>> {
        let s = c + 10_000;
        vec![
            tcp(false, c, 0, 2, b""),
            tcp(true, s, c + 1, 0x12, b""),
            tcp(false, c + 1, s + 1, 0x10, b""),
            tcp(false, c + 1, s + 1, 0x18, b"abc"),
            tcp(false, c + 4, s + 1, 0x11, b""),
            tcp(true, s + 1, c + 5, 0x11, b""),
            tcp(false, c + 5, s + 2, 0x10, b""),
        ]
    }
    let dir = Scratch::new("selection-ambiguous");
    let mut packets = connection(1_000);
    let mut reused = connection(1_005);
    // A late copy from the old connection. The new one can have sent it as well.
    reused.insert(4, packets[2].clone());
    packets.extend(reused);
    let src = dir.write("src", capture(&packets));
    let run = build(&src, &dir, &config()).unwrap().directory;
    let mut request = options(id(&run, 0));
    request.sessions.push(id(&run, 1));
    let excluded = Selection::single(&run, &request, &Limits::default()).unwrap();
    assert!(!excluded.excluded().is_empty());
    let frame = excluded.excluded()[0].frame;
    assert!(!excluded.members()[0].frames.contains_key(&frame));
    request.include_ambiguous = true;
    let included = Selection::single(&run, &request, &Limits::default()).unwrap();
    assert!(included.excluded().is_empty());
    assert!(included
        .boundaries()
        .iter()
        .all(|b| b.reason != "ambiguous_excluded"));
    let choice = &included.members()[0].frames[&frame];
    assert!(choice.candidate_only);
    assert_eq!(choice.sessions, request.sessions);
    assert_eq!(included.members()[0].frames.len(), packets.len());
}

#[test]
fn reopening_checks_the_range_artifact_even_if_the_source_identity_is_unchanged() {
    use pcap_evidence_core::sealed;
    use pcap_evidence_index::{build::RANGE_INDEX, range::RangeIndex};
    let dir = Scratch::new("selection-index-replaced");
    let src = dir.write("src", capture(&[data(1)]));
    let run = build(&src, &dir, &config()).unwrap().directory;
    let limits = Limits::default();
    let selected = Selection::single(&run, &options(id(&run, 0)), &limits).unwrap();
    let member = &selected.members()[0];
    member.range_index(&limits).unwrap();
    let path = run.join(RANGE_INDEX);
    let mut bytes = fs::read(&path).unwrap();
    // The first entry starts after magic and version. Its final 32 bytes
    // hold the raw record hash, independent of the source in the trailer.
    bytes[10 + 32] ^= 1;
    let split = bytes.len() - 32;
    let (body, seal) = bytes.split_at_mut(split);
    seal.copy_from_slice(&sealed::digest(&[b"pcap-evidence.range-index.v1\0", body]));
    fs::write(&path, bytes).unwrap();
    let resealed = RangeIndex::open(&path, 16).unwrap();
    assert_eq!(resealed.source_sha256(), member.source_sha256);
    assert_eq!(
        member.range_index(&limits).err().unwrap().field,
        "export_range_index"
    );
}

#[test]
fn consecutive_gaps_are_visible_even_without_a_second_closure_or_session_link() {
    let dir = Scratch::new("selection-gaps");
    let chain = chain(&dir);
    let a = source(&dir, 1, 1, &udp(12));
    let b = source(&dir, 4, 4, &udp(34));
    assert!(chain.prepare(1, &a).unwrap().commit().unwrap());
    for n in 2..=3 {
        assert!(chain.prepare_gap(n, 1, 1).unwrap().commit().unwrap());
    }
    assert!(chain.prepare(4, &b).unwrap().commit().unwrap());
    let mut request = options(id(&chain.resolve(1, 1).unwrap().directory, 0));
    request
        .sessions
        .push(id(&chain.resolve(1, 4).unwrap().directory, 0));
    let selected = Selection::chain(&chain, 1, None, &request, &Limits::default()).unwrap();
    assert_eq!(
        markers(&selected),
        [(2, 0, "chain_gap"), (3, 0, "chain_gap")]
    );
}

#[test]
fn consecutive_leading_gaps_explain_a_midstream_birth_without_predecessor() {
    let dir = Scratch::new("selection-leading-gap");
    let chain = chain(&dir);
    let c = source(&dir, 3, 3, &data(108));
    for n in [1, 2] {
        assert!(chain.prepare_gap(n, 1, 1).unwrap().commit().unwrap());
    }
    assert!(chain.prepare(3, &c).unwrap().commit().unwrap());
    let session = id(&chain.resolve(1, 3).unwrap().directory, 0);
    let selected =
        Selection::chain(&chain, 1, None, &options(session), &Limits::default()).unwrap();
    assert_eq!(
        markers(&selected),
        [
            (1, 0, "chain_gap"),
            (2, 0, "chain_gap"),
            (3, 1, "midstream_start")
        ]
    );
}

#[test]
fn a_connection_without_a_packet_since_the_missing_files_keeps_their_mark() {
    let dir = Scratch::new("selection-quiet-after-gap");
    let chain = chain(&dir);
    let commit = |n, packet: &[u8]| {
        let path = source(&dir, n, n, packet);
        assert!(chain.prepare(n, &path).unwrap().commit().unwrap());
    };
    commit(1, &udp(1));
    assert!(chain.prepare_gap(2, 1, 1).unwrap().commit().unwrap());
    commit(3, &udp(2));
    commit(4, &data(108));
    commit(5, &udp(3));
    let options = |members| Options {
        members,
        ..options(id(&chain.resolve(1, 4).unwrap().directory, 0))
    };
    let select = |options| Selection::chain(&chain, 1, None, &options, &Limits::default());
    let marks = [(2, 0, "chain_gap"), (4, 1, "midstream_start")];
    for members in [None, Some(2..=4)] {
        assert_eq!(markers(&select(options(members)).unwrap()), marks);
    }
    let error = select(options(Some(3..=4))).err().unwrap();
    assert_eq!(error.field, "export_members");
}

#[test]
fn a_range_that_begins_between_two_missing_files_is_refused() {
    let dir = Scratch::new("selection-cut-gap");
    let chain = chain(&dir);
    let commit = |n, packet: &[u8]| {
        let path = source(&dir, n, n, packet);
        assert!(chain.prepare(n, &path).unwrap().commit().unwrap());
    };
    let lose = |n| assert!(chain.prepare_gap(n, 1, 1).unwrap().commit().unwrap());
    commit(1, &udp(1));
    lose(2);
    lose(3);
    commit(4, &udp(2));
    commit(5, &data(108));
    let select = |members| {
        let options = Options {
            members: Some(members),
            ..options(id(&chain.resolve(1, 5).unwrap().directory, 0))
        };
        Selection::chain(&chain, 1, None, &options, &Limits::default())
    };
    let marks = [
        (2, 0, "chain_gap"),
        (3, 0, "chain_gap"),
        (5, 1, "midstream_start"),
    ];
    assert_eq!(markers(&select(2..=5).unwrap()), marks);
    for first in 3..=5 {
        let error = select(first..=5).expect_err("a range without its gap");
        assert_eq!(error.field, "export_members", "{first}");
    }
}

/// The clock was set back before the second file, and the connection has its next packet in the
/// third. If that is exactly the next one, nothing breaks. If not, the connection ends there.
#[test]
fn a_connection_that_goes_on_after_the_clock_was_set_back_has_no_break() {
    for (sequence, goes_on) in [(104, true), (105, false)] {
        let dir = Scratch::new("selection-goes-on");
        let chain = chain(&dir);
        let start = Pcap::new(1)
            .packet(200, 0, &tcp(false, 99, 0, 0x02, b""))
            .packet(200, 1, &tcp(true, 899, 100, 0x12, b""))
            .packet(200, 2, &tcp(false, 100, 900, 0x18, b"data"));
        let first = dir.write(&object(1).key, start.bytes());
        assert!(chain.prepare(1, &first).unwrap().commit().unwrap());
        let next = tcp(false, sequence, 900, 0x18, b"data");
        for (n, packet) in [(2, udp(1)), (3, next)] {
            let path = source(&dir, n, n, &packet);
            assert!(chain.prepare(n, &path).unwrap().commit().unwrap());
        }
        let mut request = options(id(&chain.resolve(1, 1).unwrap().directory, 0));
        request.with_predecessors = true;
        if !goes_on {
            request.sessions = vec![id(&chain.resolve(1, 3).unwrap().directory, 1)];
        }
        let selected = Selection::chain(&chain, 1, None, &request, &Limits::default()).unwrap();
        let expected = if goes_on {
            vec![(2, 0, "member_boundary"), (3, 0, "member_boundary")]
        } else {
            vec![
                (2, 0, "time_reversal"),
                (3, 0, "member_boundary"),
                (3, 0, "time_reversal"),
                (3, 1, "midstream_start"),
                (3, 1, "session_link"),
            ]
        };
        assert_eq!(markers(&selected), expected);
    }
}
