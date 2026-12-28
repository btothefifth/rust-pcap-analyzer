//! What one run publishes: sessions, frame fates, identities and cutoffs.
use crate::support::*;
use pcap_evidence_index::community_id::{community_id, Ports};
use pcap_evidence_index::LedgerFull;
use pcap_evidence_testkit::capture::{Pcap, PcapNg};
use pcap_evidence_testkit::packet::{Ethernet, Ipv4, Udp};
use pcap_evidence_testkit::tiny_capture::tunneled;
use pcap_evidence_testkit::{scratch, sha256};
use std::net::{IpAddr, Ipv4Addr};

const C: End = (A, 40_000);
const S: End = (B, 80);

#[test]
fn a_connection_is_one_session_with_every_frame_and_its_tcp_facts() {
    let root = scratch!("one");
    let indexed = run(&root, "one", &pcap(&connection(C, S, 7, 2)), &config("v1")).unwrap();
    assert_eq!(indexed.partition(), [(1..=8).collect::<Vec<_>>()]);
    assert!(indexed.unassigned.is_empty());
    let s = &indexed.sessions[0];
    assert_eq!(s.str_at("schema"), "pcap-evidence.session-record.v1");
    assert_eq!(s.str_at("transport"), "tcp");
    assert_eq!(s.str_at("initiator.address"), "10.0.0.1");
    assert_eq!(s.u64_at("initiator.port"), 40_000);
    assert_eq!(s.str_at("responder.address"), "10.0.0.2");
    assert_eq!(
        (s.dec_at("packets.initiator"), s.dec_at("packets.responder")),
        (6, 2)
    );
    assert_eq!(s.dec_at("payload_bytes.initiator"), 2);
    assert!(s.bool_at("tcp.syn_observed.initiator") && s.bool_at("tcp.syn_observed.responder"));
    assert!(s.bool_at("tcp.closed") && !s.bool_at("tcp.midstream"));
    assert_eq!(s.str_at("end.reason"), "capture_end");
    assert_eq!(s.dec_at("first_timestamp_ns"), 1_000_000_000_000);
    assert_eq!(s.dec_at("last_timestamp_ns"), 1_007_000_000_000);
    let expected = community_id(
        0,
        IpAddr::V4(Ipv4Addr::from(A)),
        IpAddr::V4(Ipv4Addr::from(B)),
        6,
        Ports::Transport(40_000, 80),
    );
    assert_eq!(s.str_at("community_id"), expected);
    assert!(s.at("possible_predecessor").is_null());
    let r = &indexed.receipt;
    assert_eq!(r.str_at("schema"), "pcap-evidence.ingest-receipt.v1");
    assert_eq!(r.dec_at("source.packets"), 8);
    assert_eq!(
        (r.dec_at("frames.assigned"), r.dec_at("frames.unassigned")),
        (8, 0)
    );
    assert_eq!(r.dec_at("sessions.records"), 1);
}

/// The stream engine cuts a connection into reconstruction windows of 2048
/// packets; the index keeps one record however long it runs.
#[test]
fn a_connection_longer_than_three_stream_windows_is_one_record() {
    let root = scratch!("long");
    let frames = connection(C, S, 7, 7_000);
    let indexed = run(&root, "long", &pcap(&frames), &config("v1")).unwrap();
    assert_eq!(indexed.sessions.len(), 1);
    assert_eq!(indexed.frames_of(&indexed.sessions[0]).len(), frames.len());
}

#[test]
fn vlans_and_interfaces_separate_sessions_that_share_a_community_id() {
    let root = scratch!("scope");
    let frames = vec![
        tcp_on(&[10], C, S, 1, 0, SYN, b""),
        tcp_on(&[20], C, S, 1, 0, SYN, b""),
    ];
    let indexed = run(&root, "vlan", &pcap(&frames), &config("v1")).unwrap();
    let s = &indexed.sessions;
    assert_eq!(s.len(), 2);
    assert_eq!(s[0].str_at("community_id"), s[1].str_at("community_id"));
    assert_ne!(s[0].str_at("identity"), s[1].str_at("identity"));
    assert_eq!(s[0].array_at("scope.vlans")[0].as_u64(), Some(10));

    let syn = tcp(C, S, 1, 0, SYN, b"");
    let capture = PcapNg::new()
        .interface(1, 0)
        .interface(1, 0)
        .packet(0, 1, &syn)
        .packet(1, 2, &syn)
        .bytes();
    let indexed = run(&root, "interfaces", &capture, &config("v1")).unwrap();
    let s = &indexed.sessions;
    assert_eq!(s.len(), 2);
    assert_eq!(s[0].str_at("community_id"), s[1].str_at("community_id"));
    assert_ne!(s[0].str_at("identity"), s[1].str_at("identity"));
    assert_eq!(s[1].u64_at("scope.interface"), 1);
}

#[test]
fn identities_hold_across_runs_and_change_with_the_source_and_capture_point() {
    let root = scratch!("identity");
    let frames = connection(C, S, 7, 1);
    let identity = |label: &str, capture: &[u8], config| {
        let indexed = run(&root, label, capture, &config).unwrap();
        indexed.sessions[0].str_at("identity").to_owned()
    };
    let first = identity("a", &pcap(&frames), config("v1"));
    assert_eq!(first, identity("b", &pcap(&frames), config("v1")));
    // A capture-derived setting that does not change the session.
    let mut seeded = config("v1");
    seeded.community_id_seed = 9;
    assert_eq!(first, identity("c", &pcap(&frames), seeded));
    // Each label has its own version binding. Change only one Ethernet
    // address byte, keeping the object, session and source length fixed.
    let mut other_bytes = frames.clone();
    other_bytes[0][5] ^= 1;
    assert_ne!(first, identity("d", &pcap(&other_bytes), config("v1")));
    assert_ne!(first, identity("renamed", &pcap(&frames), config("v2")));
    let mut point = config("v1");
    point.capture_point = Some("tap-1".into());
    let declared = identity("e", &pcap(&frames), point.clone());
    assert_ne!(first, declared);
    // A declared capture point no longer depends on the object's name.
    point.object.version = "v9".into();
    assert_eq!(declared, identity("f", &pcap(&frames), point));
}

#[test]
fn udp_icmp_and_sctp_units_key_sessions_by_their_ports() {
    let root = scratch!("transports");
    let mut sctp = vec![0u8; 12];
    sctp[0..2].copy_from_slice(&7u16.to_be_bytes());
    sctp[2..4].copy_from_slice(&80u16.to_be_bytes());
    let frames = vec![
        udp((A, 5_000), (B, 53), b"q"),
        udp((B, 53), (A, 5_000), b"r"),
        icmp(A, B, 8, 0),
        icmp(B, A, 0, 0),
        icmp(B, A, 11, 0),
        ip_frame(&[], &Ipv4::new(A, B, 132).packet(&sctp)),
    ];
    let indexed = run(&root, "t", &pcap(&frames), &config("v1")).unwrap();
    let kinds: Vec<(&str, Vec<u64>)> = indexed
        .sessions
        .iter()
        .map(|s| (s.str_at("transport"), indexed.frames_of(s)))
        .collect();
    assert_eq!(
        kinds,
        [
            ("udp", vec![1, 2]),
            ("icmp", vec![3, 4]),
            ("icmp", vec![5]),
            ("sctp", vec![6]),
        ]
    );
    let a = IpAddr::V4(Ipv4Addr::from(A));
    let b = IpAddr::V4(Ipv4Addr::from(B));
    let echo = community_id(0, a, b, 1, Ports::Icmp { kind: 8, code: 0 });
    assert_eq!(indexed.sessions[1].str_at("community_id"), echo);
    assert_eq!(
        echo,
        community_id(0, b, a, 1, Ports::Icmp { kind: 0, code: 0 })
    );
}

#[test]
fn frames_outside_every_session_are_listed_with_a_reason() {
    let root = scratch!("unassigned");
    let arp = Ethernet::new(0x0806).frame(&[0u8; 28]);
    let frames = vec![
        arp,
        ip_frame(&[], &Ipv4::new(A, B, 46).packet(&[0u8; 8])),
        udp((A, 1), (B, 2), b"x"),
    ];
    let indexed = run(&root, "u", &pcap(&frames), &config("v1")).unwrap();
    let reasons = indexed.reasons();
    assert_eq!(reasons.len(), 2);
    assert_eq!(reasons[0].0, 1);
    assert_eq!(reasons[1], (2, "transport_rejected".to_owned()));
    assert_eq!(indexed.partition(), [vec![3]]);
    for u in &indexed.unassigned {
        assert_eq!(u.str_at("schema"), "pcap-evidence.unassigned-frame.v1");
    }
}

fn fragments(identification: u16, payload: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let datagram = Udp::new(7, 9).datagram_ipv4(A, B, payload);
    let (head, tail) = datagram.split_at(16);
    let mut first = Ipv4::new(A, B, 17).fragment(0, true);
    first.identification = identification;
    let mut second = Ipv4::new(A, B, 17).fragment(16, false);
    second.identification = identification;
    (
        ip_frame(&[], &first.packet(head)),
        ip_frame(&[], &second.packet(tail)),
    )
}

/// Reconstruct the v1 identity directly from the VXLAN fixture, independently
/// of the index's encoders and the values in the published session record.
fn vxlan_identity(capture: &[u8], birth: u64, vni: u32) -> String {
    fn bytes(out: &mut Vec<u8>, value: &[u8]) {
        out.extend((value.len() as u32).to_le_bytes());
        out.extend(value);
    }

    let mut point = vec![0]; // Capture point defaults to the object.
    bytes(&mut point, b"local");
    bytes(&mut point, b"captures/one.pcap");
    bytes(&mut point, b"v1");

    let mut scope = vec![17]; // UDP
    scope.extend(0u32.to_le_bytes()); // section
    scope.extend(0u32.to_le_bytes()); // interface
    scope.push(0); // no link interface
    scope.extend(0u32.to_le_bytes()); // no VLANs
    scope.extend(1u32.to_le_bytes()); // one tunnel hop
    scope.push(4); // VXLAN
    scope.extend(vni.to_le_bytes());
    scope.extend([4, 192, 0, 2, 1, 4, 192, 0, 2, 2]);
    scope.extend([4, 10, 0, 0, 1]);
    scope.extend(7u16.to_le_bytes());
    scope.extend([4, 10, 0, 0, 2]);
    scope.extend(9u16.to_le_bytes());

    let source = sha256::digest(capture);
    let mut identity = Vec::new();
    bytes(&mut identity, b"pcap-evidence.session-identity.v1");
    bytes(&mut identity, &point);
    identity.extend(source); // epoch
    identity.extend(0u32.to_le_bytes()); // member
    identity.extend(source);
    identity.extend(birth.to_le_bytes());
    bytes(&mut identity, &scope);
    sha256::hex(&identity)
}

#[test]
fn identical_inner_fragments_belong_only_to_their_own_tunnel_path() {
    let root = scratch!("tunneled-fragments");
    let (head, tail) = fragments(1, &[1u8; 40]);
    // The first two frames would complete a datagram across paths if the
    // reassembler ignored the VNI. Each path completes on its second frame.
    let capture = pcap(&[
        tunneled("vxlan", 42, false, &head),
        tunneled("vxlan", 17, false, &tail),
        tunneled("vxlan", 42, false, &tail),
        tunneled("vxlan", 17, false, &head),
    ]);
    let indexed = run(&root, "paths", &capture, &config("v1")).unwrap();
    assert_eq!(indexed.partition(), [vec![1, 3], vec![2, 4]]);
    assert!(indexed.unassigned.is_empty());
    let sessions = &indexed.sessions;
    assert_eq!(
        sessions[0].str_at("community_id"),
        sessions[1].str_at("community_id")
    );
    assert_ne!(
        sessions[0].str_at("identity"),
        sessions[1].str_at("identity")
    );
    for (session, (birth, vni)) in sessions.iter().zip([(3, 42), (4, 17)]) {
        assert_eq!(session.dec_at("birth_frame"), birth);
        let path = session.array_at("scope.tunnel_path");
        assert_eq!(path.len(), 1);
        assert_eq!(
            path[0].as_str().unwrap(),
            format!("vxlan:{vni}@192.0.2.1,192.0.2.2")
        );
        assert_eq!(
            session.str_at("identity"),
            vxlan_identity(&capture, birth, vni)
        );
    }
}

#[test]
fn fragments_join_their_datagram_in_either_order_and_open_sets_are_named() {
    let root = scratch!("fragments");
    let (head, tail) = fragments(1, &[1u8; 40]);
    let (head2, tail2) = fragments(1, &[2u8; 40]);
    let (open, _) = fragments(5, &[3u8; 40]);
    let frames = vec![head, tail, tail2, head2, open];
    let indexed = run(&root, "f", &pcap(&frames), &config("v1")).unwrap();
    // Identifier reuse after completion: the second datagram is another unit
    // of the same session.
    assert_eq!(indexed.partition(), [vec![1, 2, 3, 4]]);
    assert_eq!(indexed.sessions[0].dec_at("packets.initiator"), 4);
    assert_eq!(
        indexed.reasons(),
        [(5, "fragment_set_open_at_member_end".to_owned())]
    );
    assert_eq!(
        indexed.unassigned[0].str_at("detail"),
        "incomplete_fragment_set_at_eof"
    );

    let mut config = config("v1");
    config.fragment_frame_lifetime = 1;
    let (head, tail) = fragments(1, &[1u8; 40]);
    let frames = vec![
        head,
        udp((A, 3), (B, 4), b""),
        udp((A, 3), (B, 4), b""),
        tail,
    ];
    let indexed = run(&root, "expired", &pcap(&frames), &config).unwrap();
    let reasons = indexed.reasons();
    assert_eq!(reasons[0], (1, "fragment_incomplete".to_owned()));
    assert_eq!(reasons.len(), 2, "{reasons:?}");
}

#[test]
fn a_simple_packet_block_without_a_timestamp_is_counted() {
    let root = scratch!("spb");
    let frame = udp((A, 1), (B, 2), b"x");
    let capture = PcapNg::new()
        .interface(1, 0)
        .packet(0, 5, &frame)
        .simple_packet(frame.len() as u32, &frame)
        .bytes();
    let indexed = run(&root, "spb", &capture, &config("v1")).unwrap();
    let s = &indexed.sessions[0];
    assert_eq!(s.dec_at("packets_without_timestamp"), 1);
    assert_eq!(s.dec_at("packets.initiator"), 2);
    assert_eq!(s.dec_at("first_timestamp_ns"), 5_000);
}

#[test]
fn each_cutoff_names_why_a_session_ended() {
    let root = scratch!("cutoffs");
    let mut c = config("v1");
    c.idle_timeout_ns = 10_000_000_000;
    c.idle_frames = 3;
    let u = |port| udp((A, port), (B, 9), b"x");
    let untimed = |capture: PcapNg, port| capture.simple_packet(u(port).len() as u32, &u(port));
    let mut capture =
        PcapNg::new()
            .interface(1, 0)
            .packet(0, 0, &u(1))
            .packet(0, 100_000_000, &u(1));
    for port in [2, 3, 3, 3, 3] {
        capture = untimed(capture, port);
    }
    let indexed = run(&root, "c", &capture.bytes(), &c).unwrap();
    let ends: Vec<(Vec<u64>, &str)> = indexed
        .sessions
        .iter()
        .map(|s| (indexed.frames_of(s), s.str_at("end.reason")))
        .collect();
    assert_eq!(
        ends,
        [
            (vec![1], "idle_time"),
            // Its time is known, and no later packet says that much time has passed.
            (vec![2], "capture_end"),
            (vec![3], "idle_frames"),
            (vec![4, 5, 6, 7], "capture_end"),
        ]
    );
}

/// A device that is asked every ten seconds, while others send very many packets.
#[test]
fn a_busy_network_does_not_cut_a_quiet_connection() {
    let root = scratch!("busy");
    let mut c = config("v1");
    c.idle_frames = 3;
    c.idle_timeout_ns = 10_000_000_000;
    let (request, reply) = (b"ask".as_slice(), b"tell".as_slice());
    let mut capture = Pcap::new(1);
    for (poll, seconds) in [0, 10, 20, 31].into_iter().enumerate() {
        let (client, server) = (100 + 3 * poll as u32, 500 + 4 * poll as u32);
        capture = capture
            .packet(seconds, 0, &tcp(C, S, client, server, PSH_ACK, request))
            .packet(seconds, 1, &tcp(S, C, server, client + 3, PSH_ACK, reply));
        for n in 0..20 {
            capture = capture.packet(seconds, 2 + n, &udp((A, 7), (B, 9), b"x"));
        }
    }
    let indexed = run(&root, "c", &capture.bytes(), &c).unwrap();
    let polls: Vec<(Vec<u64>, &str)> = indexed
        .sessions
        .iter()
        .filter(|s| s.str_at("transport") == "tcp")
        .map(|s| (indexed.frames_of(s), s.str_at("end.reason")))
        .collect();
    // The last pause is longer than allowed, but the numbers of the bytes go on.
    assert_eq!(polls, [(vec![1, 2, 23, 24, 45, 46, 67, 68], "capture_end")]);
}

/// Others have a wrong clock: for some packets, or always because they are on another interface.
#[test]
fn the_time_of_others_does_not_cut_a_connection() {
    let ask = udp(C, S, b"ask");
    let tell = udp(S, C, b"tell");
    let other = udp((A, 7), (B, 9), b"x");
    let second = |n: u64| n * 1_000_000;
    for (interface, times) in [
        (0, &[900][..]),
        (0, &[900; 60]),
        // Two recorders in one file.
        (0, &[900, 500].repeat(70)),
        (1, &[900; 200]),
        (1, &[0, 0]),
    ] {
        let mut capture = PcapNg::new().interface(1, 0).interface(1, 0);
        capture = capture.packet(0, second(500), &ask);
        for time in times {
            capture = capture.packet(interface, second(*time), &other);
        }
        let capture = capture.packet(0, second(501), &tell);
        let root = scratch!("clocks");
        let indexed = run(&root, "c", &capture.bytes(), &config("v1")).unwrap();
        let last = times.len() as u64 + 2;
        assert!(
            indexed.partition().contains(&vec![1, last]),
            "{interface} {times:?}"
        );
    }
}

/// Nothing on that interface shows how the time goes on there.
#[test]
fn a_full_ledger_ends_what_was_silent_on_an_interface_without_any_more_packets() {
    let root = scratch!("silent");
    let mut c = config("v1");
    c.max_sessions = 3;
    for (start, fits) in [(1000, true), (100, false)] {
        let mut capture = PcapNg::new().interface(1, 0).interface(1, 0);
        for port in [1, 2] {
            capture = capture.packet(0, 0, &udp((A, port), (B, 9), b"x"));
        }
        for n in 0..130 {
            capture = capture.packet(1, (start + n) * 100_000, &udp((A, 3), (B, 9), b"x"));
        }
        let end = (start + 130) * 100_000;
        let capture = capture.packet(1, end, &udp((A, 4), (B, 9), b"x"));
        c.idle_timeout_ns = 60_000_000_000;
        let built = run(&root, &start.to_string(), &capture.bytes(), &c);
        match built {
            Ok(built) => {
                assert!(fits);
                assert_eq!(built.sessions[0].str_at("end.reason"), "idle_time");
            }
            Err(error) => assert_eq!((error.field, fits), ("index_sessions", false)),
        }
    }
}

#[test]
fn a_full_ledger_fails_by_default_and_cuts_with_a_predecessor_when_asked() {
    let root = scratch!("ledger");
    let frames = vec![
        udp((A, 1), (B, 9), b"x"),
        udp((A, 2), (B, 9), b"x"),
        udp((A, 1), (B, 9), b"x"),
    ];
    let mut c = config("v1");
    c.max_sessions = 2;
    let fits = run(&root, "fits", &pcap(&frames), &c).unwrap();
    assert_eq!(fits.receipt.dec_at("sessions.peak_open"), 2);
    c.max_sessions = 1;
    let error = run(&root, "fails", &pcap(&frames), &c).err().unwrap();
    assert_eq!(error.field, "index_sessions");
    assert_nothing_published(&root.join("fails"));

    c.ledger_full = LedgerFull::Cut;
    let cut = run(&root, "cut", &pcap(&frames), &c).unwrap();
    let s = &cut.sessions;
    assert_eq!(cut.partition(), [vec![1], vec![2], vec![3]]);
    assert_eq!(s[0].str_at("end.reason"), "ledger_cut");
    assert_eq!(s[0].dec_at("end.frame"), 2);
    assert!(s[1].at("possible_predecessor").is_null());
    assert_eq!(s[2].str_at("possible_predecessor"), s[0].str_at("identity"));
    assert_eq!(cut.receipt.dec_at("sessions.ledger_cuts"), 2);
    // The recalled link was kept, and B's is still within the bound.
    assert_eq!(
        cut.receipt.dec_at("sessions.predecessor_links_forgotten"),
        0
    );

    // A third tuple pushes A's link out before A returns: A's second session
    // names no predecessor, and each link lost to the bound is counted once.
    let mut frames = frames;
    frames.insert(2, udp((A, 3), (B, 9), b"x"));
    let lost = run(&root, "lost", &pcap(&frames), &c).unwrap();
    assert!(lost.sessions[3].at("possible_predecessor").is_null());
    assert_eq!(lost.receipt.dec_at("sessions.ledger_cuts"), 3);
    assert_eq!(
        lost.receipt.dec_at("sessions.predecessor_links_forgotten"),
        2
    );

    // With room for two links: B's link is recalled while A's is older, so
    // the queue that bounds the links must drop B, or the cut that follows
    // would forget A's though two links fit.
    c.max_sessions = 2;
    let tuple = |port| udp((A, port), (B, 9), b"x");
    let frames = [1, 2, 3, 4, 2, 1].map(tuple);
    let kept = run(&root, "kept", &pcap(&frames), &c).unwrap();
    let s = &kept.sessions;
    assert_eq!(s[4].str_at("possible_predecessor"), s[1].str_at("identity"));
    assert_eq!(s[5].str_at("possible_predecessor"), s[0].str_at("identity"));
    assert_eq!(
        kept.receipt.dec_at("sessions.predecessor_links_forgotten"),
        0
    );
}

/// Connections that nobody closed, each silent since its last packet. Where there is no room for
/// all, the one that was silent longest goes, and its next packet names it.
#[test]
fn a_full_ledger_gives_up_what_was_silent_longest() {
    let root = scratch!("room");
    let mut c = config("v1");
    let said = |port, n: u32| tcp((A, port), S, 100 + n, 500, PSH_ACK, b"x");
    let other = udp((A, 7), (B, 9), b"x");
    let mut capture = Pcap::new(1).packet(0, 0, &other);
    // The second connection goes on after the third began.
    for (at, (port, n)) in [(1, 0), (2, 0), (3, 0), (2, 1)].into_iter().enumerate() {
        capture = capture.packet(300 * at as u32, 1, &said(port, n));
    }
    // Others show that time went on, and then the fourth and the first need room.
    for n in 0..70 {
        capture = capture.packet(1200, n, &other);
    }
    let capture = capture.packet(1201, 0, &said(4, 0));
    let capture = capture.packet(1202, 0, &said(1, 1));
    let mut ends = |sessions: usize| {
        c.max_sessions = sessions;
        let indexed = run(&root, &sessions.to_string(), &capture.bytes(), &c)?;
        let tcp = indexed.sessions.iter();
        let tcp = tcp.filter(|s| s.str_at("transport") == "tcp");
        let row = |s: &pcap_evidence_testkit::json::Value| {
            let end = s.str_at("end.reason").to_owned();
            let follows = !s.at("possible_predecessor").is_null();
            (indexed.frames_of(s), end, follows)
        };
        Ok::<Vec<_>, pcap_evidence_index::Error>(tcp.map(row).collect())
    };
    let row = |frames: &[u64], end: &str, follows| (frames.to_vec(), end.to_owned(), follows);
    assert_eq!(
        ends(5).unwrap(),
        [
            row(&[2, 77], "capture_end", false),
            row(&[3, 5], "capture_end", false),
            row(&[4], "capture_end", false),
            row(&[76], "capture_end", false),
        ]
    );
    assert_eq!(
        ends(4).unwrap(),
        [
            row(&[2], "ledger_cut", false),
            row(&[3, 5], "capture_end", false),
            row(&[4], "ledger_cut", false),
            row(&[76], "capture_end", false),
            row(&[77], "capture_end", true),
        ]
    );
    // Those that spoke just now stay.
    let mut busy = config("v1");
    busy.max_sessions = 2;
    let frames = [said(1, 0), said(2, 0), said(3, 0)];
    let error = run(&root, "busy", &pcap(&frames), &busy).err().unwrap();
    assert_eq!(error.field, "index_sessions");
}

/// A connection that had to go for room is named by what goes on, also if somebody tried to open
/// another one after it.
#[test]
fn the_connection_and_not_a_later_attempt_is_named_after_a_cut() {
    let root = scratch!("room-attempt");
    let mut c = config("v1");
    c.max_sessions = 3;
    let said = |port, n: u32| tcp((A, port), S, 100 + n, 500, PSH_ACK, b"x");
    let attempt = tcp((A, 1), S, 1 << 24, 0, SYN, b"");
    let other = udp((A, 7), (B, 9), b"x");
    let mut capture = Pcap::new(1)
        .packet(0, 0, &said(1, 0))
        .packet(1, 0, &attempt);
    for n in 0..70 {
        capture = capture.packet(1200, n, &other);
    }
    let capture = capture
        .packet(1201, 0, &said(4, 0))
        .packet(1202, 0, &said(1, 1));
    let indexed = run(&root, "room", &capture.bytes(), &c).unwrap();
    let found = |frame| (indexed.sessions.iter()).find(|s| s.dec_at("birth_frame") == frame);
    let last = found(74).unwrap();
    assert_eq!(
        last.str_at("possible_predecessor"),
        found(1).unwrap().str_at("identity")
    );
}

/// Each silent connection costs a little in every later file, so there is a limit for them.
#[test]
fn only_so_many_silent_connections_stay_open() {
    let root = scratch!("many");
    let most = 16_384;
    let mut capture = Pcap::new(1);
    for n in 0..most + 2 {
        let client = ((0x0a00_0000u32 + n).to_be_bytes(), 40_000);
        capture = capture.packet(1, 0, &tcp(client, S, 100, 500, PSH_ACK, b"x"));
    }
    for n in 0..70 {
        capture = capture.packet(500, n, &udp((A, 7), (B, 9), b"x"));
    }
    let indexed = run(&root, "many", &capture.bytes(), &config("v1")).unwrap();
    assert_eq!(indexed.receipt.dec_at("sessions.ledger_cuts"), 2);
    let cut = |s: &pcap_evidence_testkit::json::Value| s.str_at("end.reason") == "ledger_cut";
    let cuts: Vec<bool> = indexed.sessions.iter().map(cut).collect();
    assert_eq!(cuts[..3], [true, true, false]);
    assert!(!cuts[3..].contains(&true));
}

#[test]
fn every_budget_holds_at_its_limit_and_fails_one_past_it() {
    let root = scratch!("budgets");
    let capture = pcap(&connection(C, S, 7, 3));
    let base = run(&root, "base", &capture, &config("v1")).unwrap();
    let published: u64 = base
        .receipt
        .array_at("outputs")
        .iter()
        .map(|o| o.dec_at("bytes"))
        .sum::<u64>()
        + base.built.receipt.len() as u64
        + 1;

    let mut c = config("v1");
    c.max_work_bytes = published;
    run(&root, "work-ok", &capture, &c).unwrap();
    c.max_work_bytes = published - 1;
    let error = run(&root, "work-over", &capture, &c).err().unwrap();
    assert_eq!(error.field, "index_work_bytes");
    assert_nothing_published(&root.join("work-over"));

    let mut c = config("v1");
    c.max_source_bytes = capture.len() as u64;
    run(&root, "source-ok", &capture, &c).unwrap();
    c.max_source_bytes -= 1;
    let error = run(&root, "source-over", &capture, &c).err().unwrap();
    assert_eq!(error.field, "source_bytes");
    assert_nothing_published(&root.join("source-over"));

    let mut c = config("v1");
    c.max_metadata_records = 1;
    run(&root, "metadata-ok", &capture, &c).unwrap();
    let ng = PcapNg::new().interface(1, 0).bytes();
    let error = run(&root, "metadata-over", &ng, &c).err().unwrap();
    assert_eq!(error.field, "range_index_metadata_records");
}

#[test]
fn small_sort_memory_spills_and_publishes_the_same_bytes() {
    let root = scratch!("spill");
    let mut frames = Vec::new();
    for port in 0..200u16 {
        frames.push(udp((A, 1_000 + port), (B, 53), b"q"));
        frames.push(tcp((A, 2_000 + port), S, 1, 0, SYN, b""));
    }
    let capture = pcap(&frames);
    let base = run(&root, "memory", &capture, &config("v1")).unwrap();
    // Room for a few session records a run and a merge of two or three runs:
    // the 400 records spill over several merge levels.
    let mut c = config("v1");
    c.sort_memory_bytes = 3 * 6_144;
    let spilled = run(&root, "spilled", &capture, &c).unwrap();
    assert_eq!(base.receipt.at("outputs"), spilled.receipt.at("outputs"));
    // Too little to merge two runs of session records fails by name.
    c.sort_memory_bytes = 3 * 2_048;
    let error = run(&root, "too-small", &capture, &c).err().unwrap();
    assert_eq!(error.field, "index_sort_memory");
    assert_nothing_published(&root.join("too-small"));
}

#[test]
fn source_hash_and_byte_limit_hold_across_buffer_refills() {
    let root = scratch!("refill");
    let capture = pcap(&connection(C, S, 7, 2000));
    assert!(capture.len() > 2 * (64 << 10));
    let mut c = config("v1");
    c.max_source_bytes = capture.len() as u64;
    let indexed = run(&root, "exact", &capture, &c).unwrap();
    assert_eq!(
        indexed.receipt.str_at("source.sha256"),
        sha256::hex(&capture)
    );
    assert_eq!(indexed.receipt.dec_at("source.bytes"), c.max_source_bytes);
    c.max_source_bytes -= 1;
    let error = run(&root, "over", &capture, &c).err().unwrap();
    assert_eq!(error.field, "source_bytes");
    assert_nothing_published(&root.join("over"));
}

#[test]
fn a_truncated_or_compressed_capture_publishes_nothing() {
    let root = scratch!("refused");
    let capture = pcap(&connection(C, S, 7, 1));
    let error = run(
        &root,
        "truncated",
        &capture[..capture.len() - 3],
        &config("v1"),
    )
    .err()
    .unwrap();
    assert_eq!(error.code.as_str(), "truncated");
    assert_nothing_published(&root.join("truncated"));
    for (name, magic) in [
        ("gzip", &[0x1f, 0x8b][..]),
        ("zstd", &[0x28, 0xb5, 0x2f, 0xfd]),
        ("lz4", &[0x04, 0x22, 0x4d, 0x18]),
        ("bzip2", b"BZh"),
        ("xz", &[0xfd, b'7', b'z', b'X', b'Z', 0]),
    ] {
        let error = run(&root, name, magic, &config("v1")).err().unwrap();
        assert_eq!(
            (error.code.as_str(), error.field),
            ("bad_magic", "compressed_capture"),
            "{name}"
        );
        assert_nothing_published(&root.join(name));
    }
}

#[test]
fn a_published_run_is_verified_and_reused_and_a_changed_version_is_refused() {
    let root = scratch!("idempotent");
    let source = root.join("capture.pcap");
    let out = root.join("index");
    std::fs::write(&source, pcap(&connection(C, S, 7, 1))).unwrap();
    let first = pcap_evidence_index::build(&source, &out, &config("v1")).unwrap();
    let again = pcap_evidence_index::build(&source, &out, &config("v1")).unwrap();
    assert!(!first.reused && again.reused);
    assert_eq!(first.receipt, again.receipt);

    std::fs::write(&source, pcap(&connection(C, S, 8, 1))).unwrap();
    let error = pcap_evidence_index::build(&source, &out, &config("v1")).unwrap_err();
    assert_eq!(
        (error.code.as_str(), error.field),
        ("source_mismatch", "object_version")
    );
    // Other settings make another run, still bound to the first bytes.
    let mut other = config("v1");
    other.idle_frames = 7;
    let error = pcap_evidence_index::build(&source, &out, &other).unwrap_err();
    assert_eq!(error.field, "object_version");
    assert_eq!(std::fs::read_dir(out.join("runs")).unwrap().count(), 1);
    pcap_evidence_index::build(&source, &out, &config("v2")).unwrap();
}

#[test]
fn concurrent_runs_of_one_version_publish_once() {
    let root = scratch!("concurrent");
    let source = root.join("capture.pcap");
    std::fs::write(&source, pcap(&connection(C, S, 7, 50))).unwrap();
    let out = root.join("index");
    let runs: Vec<_> = (0..4)
        .map(|_| {
            let (source, out) = (source.clone(), out.clone());
            std::thread::spawn(move || pcap_evidence_index::build(&source, &out, &config("v1")))
        })
        .collect();
    let built: Vec<_> = runs
        .into_iter()
        .map(|t| t.join().unwrap().unwrap())
        .collect();
    assert_eq!(built.iter().filter(|b| !b.reused).count(), 1);
    assert!(built.iter().all(|b| b.receipt == built[0].receipt));
    assert_eq!(std::fs::read_dir(out.join("runs")).unwrap().count(), 1);
    assert_eq!(std::fs::read_dir(out.join("work")).unwrap().count(), 0);
}

#[test]
fn every_output_setting_changes_the_profile_and_budgets_do_not() {
    let base = config("v1");
    let digest = |c: &pcap_evidence_index::IndexConfig| c.profile_digest().unwrap();
    type Change = Box<dyn Fn(&mut pcap_evidence_index::IndexConfig)>;
    let changes: Vec<(&str, Change)> = vec![
        (
            "capture_point",
            Box::new(|c| c.capture_point = Some("p".into())),
        ),
        ("max_sessions", Box::new(|c| c.max_sessions += 1)),
        ("ledger_full", Box::new(|c| c.ledger_full = LedgerFull::Cut)),
        ("idle_timeout_ns", Box::new(|c| c.idle_timeout_ns += 1)),
        ("idle_frames", Box::new(|c| c.idle_frames += 1)),
        ("max_stream_span", Box::new(|c| c.max_stream_span += 1)),
        ("max_probe_bytes", Box::new(|c| c.max_probe_bytes -= 1)),
        ("max_tunnel_depth", Box::new(|c| c.max_tunnel_depth += 1)),
        (
            "max_fragment_contexts",
            Box::new(|c| c.max_fragment_contexts += 1),
        ),
        ("max_fragment_sets", Box::new(|c| c.max_fragment_sets += 1)),
        (
            "max_fragments_per_set",
            Box::new(|c| c.max_fragments_per_set += 1),
        ),
        (
            "max_fragment_bytes",
            Box::new(|c| c.max_fragment_bytes += 1),
        ),
        (
            "fragment_frame_lifetime",
            Box::new(|c| c.fragment_frame_lifetime += 1),
        ),
        (
            "checksum_policy",
            Box::new(|c| {
                c.checksum_policy = pcap_evidence_core::wire::ChecksumPolicy::RequireValid
            }),
        ),
        ("community_id_seed", Box::new(|c| c.community_id_seed += 1)),
        (
            "parse_mode",
            Box::new(|c| c.parse_mode = pcap_evidence_core::capture::ParseMode::Evidence),
        ),
    ];
    for (name, change) in &changes {
        let mut c = base.clone();
        change(&mut c);
        assert_ne!(digest(&c), digest(&base), "{name}");
    }
    let mut budgets = base.clone();
    budgets.max_source_bytes += 1;
    budgets.sort_memory_bytes += 1;
    budgets.max_work_bytes += 1;
    budgets.max_metadata_records += 1;
    assert_eq!(digest(&budgets), digest(&base));
}

#[test]
fn a_one_way_icmp_type_keeps_the_sender_even_when_type_equals_code() {
    let root = scratch!("index-icmp-direction");
    let frames = [
        icmp(A, B, 3, 3),
        icmp(B, A, 3, 3),
        icmp(A, B, 3, 3),
        icmp(A, B, 8, 0),
        icmp(B, A, 0, 0),
    ];
    let indexed = run(&root, "icmp", &pcap(&frames), &config("v1")).unwrap();
    assert_eq!(indexed.partition(), [vec![1, 3], vec![2], vec![4, 5]]);
    for (i, (from, to)) in [(A, B), (B, A)].into_iter().enumerate() {
        let id = community_id(
            0,
            from.into(),
            to.into(),
            1,
            Ports::Icmp { kind: 3, code: 3 },
        );
        assert_eq!(indexed.sessions[i].str_at("community_id"), id);
    }
}
