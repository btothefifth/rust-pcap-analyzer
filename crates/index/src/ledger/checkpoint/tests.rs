use super::*;
use crate::config::ObjectIdentity;
use pcap_evidence_core::provenance::{EvidenceBytes, PacketId};
use pcap_evidence_core::tunnel::{TunnelEndpoints, TunnelHop, TunnelPath};
use pcap_evidence_core::wire::Checksum;
use pcap_evidence_testkit::modbus;

fn config() -> IndexConfig {
    IndexConfig::new(ObjectIdentity {
        store: "local".into(),
        key: "capture".into(),
        version: "1".into(),
    })
}

fn scope() -> Scope {
    let outer = TunnelEndpoints::canonical([0u8; 16].into(), [1u8; 16].into());
    Scope {
        section: 0,
        interface: 3,
        link_interface: Some(9),
        vlans: vec![4, 7],
        tunnel: TunnelPath::from_hops(vec![
            TunnelHop::Wlan { bssid: [3; 6] },
            TunnelHop::Mpls { labels: vec![2, 3] },
            TunnelHop::Gre {
                key: Some(5),
                outer,
            },
            TunnelHop::Vxlan { vni: 6, outer },
            TunnelHop::Geneve { vni: 7, outer },
        ]),
    }
}

fn endpoint(n: u8, port: u16) -> Endpoint {
    Endpoint {
        address: [10, 0, 0, n].into(),
        port,
    }
}

fn unit(frame: u64, bytes: usize) -> Unit {
    let time = Some(i128::from(frame));
    Unit {
        frame,
        time,
        packets: 1,
        untimed: 0,
        first_frame: frame,
        last_frame: frame,
        first_ns: time,
        last_ns: time,
        payload_bytes: bytes as u64,
    }
}

fn tcp(l: &mut Ledger, frame: u64, seq: u32, flags: u8, data: &[u8]) -> Outcome {
    let id = PacketId {
        capture: [0; 32],
        frame,
        record_offset: 0,
    };
    let segment = TcpSegment {
        source: endpoint(1, 40_001),
        destination: endpoint(2, 40_002),
        sequence: seq,
        acknowledgement: 0,
        flags,
        checksum: Checksum::NotChecked,
        payload: EvidenceBytes::from_packet(data, id, 0),
    };
    l.tcp(scope(), &segment, &unit(frame, data.len())).unwrap()
}

fn sctp(l: &mut Ledger, port: u16, frame: u64) -> Result<Outcome> {
    l.other(
        132,
        scope(),
        endpoint(2, port),
        endpoint(1, 9),
        Ports::Transport(port, 9),
        &unit(frame, 8),
    )
}

fn encode(l: &Ledger) -> Vec<u8> {
    let mut e = IndexEncoder::default();
    l.encode_state(&mut e).unwrap();
    e.0
}

fn decode(bytes: &[u8], c: &IndexConfig, through: u64) -> Result<Ledger> {
    let mut d = Decoder::new(bytes);
    let ledger = Ledger::decode_state(&mut d, c, through)?;
    d.finish()?;
    Ok(ledger)
}

fn resume(l: &Ledger, c: &IndexConfig, through: u64) -> Ledger {
    let encoded = encode(l);
    let mut next = decode(&encoded, c, through).unwrap();
    assert_eq!(encoded, encode(&next));
    assert_eq!(next.live_births(), l.live_births());
    for (a, b) in l.sessions().zip(next.sessions()) {
        assert_eq!(a.key, b.key);
        assert_eq!(a.community_id, b.community_id);
        assert_eq!(
            a.probe.json(a.protocol).encode(),
            b.probe.json(b.protocol).encode()
        );
    }
    next.mark_rotation(None);
    next
}

#[test]
fn split_probe_and_wrapping_frontier_resume_as_uninterrupted() {
    let c = config();
    let mut l = Ledger::new(&c);
    let data = modbus::adu(1, 1, &[3, 0, 1, 0, 2]);
    tcp(&mut l, 1, u32::MAX - 3, 2, &[]);
    tcp(&mut l, 2, u32::MAX - 2, 16, &data[..5]);
    let mut r = resume(&l, &c, 2);
    // The only payload field of a decoded checkpoint is the prefix of an
    // undecided direction. Check its wire encoding independently.
    let mut prefix = IndexEncoder::default();
    r.sessions[&1].probe.encode(&mut prefix).unwrap();
    let mut expected = vec![1];
    expected.extend((u32::MAX - 2).to_le_bytes());
    expected.extend(5u32.to_le_bytes());
    expected.extend(&data[..5]);
    expected.push(0);
    assert_eq!(prefix.0, expected);
    for driver in [&mut l, &mut r] {
        assert_eq!(tcp(driver, 3, 2, 16, &data[5..]), Outcome::Assigned(1));
    }
    assert_eq!(encode(&l), encode(&r));
    assert!(!r.sessions[&1].rotation_gap);
    assert!(r.sessions[&1].probe.json(6).encode().contains("modbus"));
    let mut r = resume(&r, &c, 3);
    let mut verdict = IndexEncoder::default();
    r.sessions[&1].probe.encode(&mut verdict).unwrap();
    assert_eq!(verdict.0, b"\x02\x01\x06\0\0\0modbus\0");
    tcp(&mut r, 4, 9, 16, &[]);
    assert_eq!(tcp(&mut r, 5, 12, 16, &[1]), Outcome::Assigned(1));
    assert!(r.sessions[&1].rotation_gap);
    let mut r = resume(&r, &c, 5);
    tcp(&mut r, 6, 7, 16, &[2]);
    assert!(!r.sessions[&1].rotation_gap);
}

#[test]
fn generations_preserve_provisional_fins_and_ambiguous_candidates() {
    let c = config();
    let mut l = Ledger::new(&c);
    tcp(&mut l, 1, 10, 17, &[]);
    tcp(&mut l, 2, 12, 17, &[]);
    assert_eq!(l.sessions[&1].tcp.as_ref().unwrap().provisional_fins(), 2);
    let mut smaller = c.clone();
    smaller.max_tcp_provisional_fins = 1;
    assert_eq!(
        decode(&encode(&l), &smaller, 2).err().unwrap().code,
        ErrorCode::LimitExceeded
    );
    assert_eq!(tcp(&mut l, 3, 20, 2, &[]), Outcome::Assigned(3));
    let mut r = resume(&l, &c, 3);
    let outcome = tcp(&mut l, 4, 22, 16, &[1]);
    assert!(matches!(&outcome, Outcome::Ambiguous { births, .. } if births == &[1, 3]));
    assert_eq!(outcome, tcp(&mut r, 4, 22, 16, &[1]));
    assert_eq!(encode(&l), encode(&resume(&r, &c, 4)));
}

#[test]
fn recency_and_bounded_predecessor_fifo_survive_cuts_and_boundaries() {
    let mut c = config();
    c.max_sessions = 2;
    c.ledger_full = LedgerFull::Cut;
    let mut l = Ledger::new(&c);
    for (frame, port) in [(1, 10), (2, 11), (3, 10)] {
        sctp(&mut l, port, frame).unwrap();
    }
    let mut l = resume(&l, &c, 3);
    sctp(&mut l, 12, 4).unwrap();
    assert_eq!(l.take_ended()[0].birth_frame, 2);
    let mut l = resume(&l, &c, 4);
    assert_eq!(l.cuts, 0);
    assert_eq!(l.peak_sessions, 2);
    l.boundary().unwrap();
    assert!(l.take_ended().iter().all(|s| s.end == End::ChainBoundary));
    assert_eq!(l.forgotten_predecessors, 1);
    assert_eq!(l.live_births(), BTreeSet::from([1, 4]));
    let mut l = resume(&l, &c, 4);
    sctp(&mut l, 10, 5).unwrap();
    sctp(&mut l, 11, 6).unwrap();
    let l = resume(&l, &c, 6);
    assert_eq!(l.sessions[&5].predecessor, Some(1));
    assert_eq!(l.sessions[&6].predecessor, None);
    assert_eq!(l.live_births(), BTreeSet::from([1, 4, 5, 6]));
}

#[test]
fn preserve_fragment_completion_timer_and_one_way_icmp_order() {
    let mut c = config();
    c.idle_timeout_ns = 10;
    let mut l = Ledger::new(&c);
    let mut u = unit(2, 10);
    u.first_frame = 1;
    u.last_ns = Some(90);
    u.packets = 2;
    l.other(
        1,
        scope(),
        endpoint(2, 3),
        endpoint(1, 1),
        Ports::Icmp { kind: 3, code: 1 },
        &u,
    )
    .unwrap();
    let mut r = resume(&l, &c, 2);
    let interface = (scope().section, scope().interface);
    // Some packets can have a wrong time, so many of them have to agree.
    for frame in 3..130 {
        let time = if frame < 67 { 12 } else { 13 };
        r.sweep(frame, interface, Some(time)).unwrap();
        assert_eq!(r.open_sessions(), 1);
    }
    r.sweep(130, interface, Some(13)).unwrap();
    assert_eq!(r.take_ended()[0].end, End::IdleTime);
}

#[test]
fn reject_truncated_or_excessive_state_before_reuse() {
    let mut c = config();
    let mut l = Ledger::new(&c);
    tcp(&mut l, 1, 100, 2, &[]);
    tcp(&mut l, 2, 101, 16, &[0, 1, 0, 0, 0]);
    sctp(&mut l, 5, 3).unwrap();
    let bytes = encode(&l);
    for length in 0..bytes.len() {
        assert!(decode(&bytes[..length], &c, 3).is_err());
    }
    assert!(decode(&bytes, &c, 2).is_err());
    c.max_sessions = 1;
    assert!(decode(&bytes, &c, 3).is_err());
    c.max_sessions = 2;
    c.max_tunnel_depth = 2;
    assert!(decode(&bytes, &c, 3).is_err());
    c.max_tunnel_depth = 3;
    c.max_probe_bytes = 5;
    assert!(decode(&bytes, &c, 3).is_err());
    c.max_probe_bytes = 6;
    let mut r = decode(&bytes, &c, 3).unwrap();
    assert_eq!(
        sctp(&mut r, 6, 4).unwrap_err().code,
        ErrorCode::LimitExceeded
    );
}
