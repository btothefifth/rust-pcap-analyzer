use pcap_evidence_core::tunnel::{TunnelEndpoints, TunnelHop, TunnelPath};
use pcap_evidence_core::{sha256, wire::Endpoint};
use pcap_evidence_history::state::{epoch_candidates, Decision, Reason, TupleState, REASONS};
use pcap_evidence_history::{Config, EpochPolicy, Key, SourceIdentity, TcpInput, Witness};
fn source() -> SourceIdentity {
    SourceIdentity {
        sha256: [7; 32],
        bytes: 1000000,
    }
}
fn key() -> Key {
    Key {
        section: 0,
        interface: 0,
        link_interface: None,
        vlans: vec![8],
        tunnels: Default::default(),
        a: Endpoint {
            address: "192.0.2.1".parse().unwrap(),
            port: 12000,
        },
        b: Endpoint {
            address: "192.0.2.2".parse().unwrap(),
            port: 20000,
        },
    }
}
fn segment(seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut raw = vec![0; 20];
    raw[0..2].copy_from_slice(&12000u16.to_be_bytes());
    raw[2..4].copy_from_slice(&20000u16.to_be_bytes());
    raw[4..8].copy_from_slice(&seq.to_be_bytes());
    raw[12] = 0x50;
    raw[13] = flags;
    raw[14..16].copy_from_slice(&4096u16.to_be_bytes());
    raw.extend_from_slice(payload);
    raw
}
fn observed(
    frame: u64,
    when: Option<i128>,
    raw: Vec<u8>,
) -> pcap_evidence_history::Result<TcpInput> {
    let w = Witness {
        start: 0,
        end: raw.len() as u32,
        frame,
        record_offset: 24,
        packet_start: 34,
        source_offset: 74,
    };
    TcpInput::new(key(), 0, frame, when, raw, vec![w], &Config::default())
}
fn packet(frame: u64, seq: u32, flags: u8, payload: &[u8]) -> TcpInput {
    observed(frame, Some(frame as i128), segment(seq, flags, payload)).unwrap()
}
#[test]
fn tunnel_paths_are_keyed_by_their_structured_hops() {
    let outer = TunnelEndpoints::canonical(
        "198.51.100.2".parse().unwrap(),
        "2001:db8::1".parse().unwrap(),
    );
    let hops = vec![
        TunnelHop::Wlan {
            bssid: [2, 0, 0, 0, 0, 9],
        },
        TunnelHop::Mpls {
            labels: vec![16, 17],
        },
        TunnelHop::Gre { key: None, outer },
        TunnelHop::Gre {
            key: Some(7),
            outer,
        },
        TunnelHop::Vxlan { vni: 42, outer },
        TunnelHop::Geneve { vni: 42, outer },
    ];
    let mut keys = vec![key()];
    for hop in &hops {
        let mut k = key();
        k.tunnels = TunnelPath::from_hops(vec![hop.clone()]);
        keys.push(k);
    }
    let mut all = key();
    all.tunnels = TunnelPath::from_hops(hops);
    keys.push(all);
    for (i, k) in keys.iter().enumerate() {
        assert_eq!(&Key::decode(&k.encode().unwrap()).unwrap(), k);
        for other in &keys[..i] {
            assert_ne!(k.digest().unwrap(), other.digest().unwrap());
        }
    }
    // A hop of an unknown kind and endpoints out of canonical order are refused.
    let plain = key().encode().unwrap();
    let mut gre = key();
    gre.tunnels = TunnelPath::from_hops(vec![TunnelHop::Gre {
        key: None,
        outer: TunnelEndpoints::canonical(
            "192.0.2.9".parse().unwrap(),
            "192.0.2.8".parse().unwrap(),
        ),
    }]);
    let encoded = gre.encode().unwrap();
    // section, interface, link flag, one VLAN: the tunnel count is at offset 12.
    assert_eq!((plain[12], encoded[12], encoded[13]), (0, 1, 3));
    let mut unknown = encoded.clone();
    unknown[13] = 6;
    assert_eq!(Key::decode(&unknown).unwrap_err().field, "history_tunnel");
    let mut swapped = encoded.clone();
    // gre: kind, no key, then low and high addresses (family byte and four octets).
    let (low, high) = (15..20, 20..25);
    let low_bytes = encoded[low.clone()].to_vec();
    swapped[low].copy_from_slice(&encoded[high.clone()]);
    swapped[high].copy_from_slice(&low_bytes);
    assert_eq!(Key::decode(&swapped).unwrap_err().field, "history_tunnel");
}
#[test]
fn decision_reasons_are_persisted_as_codes() {
    let decision = Decision {
        before: [1; 32],
        after: [2; 32],
        placements: vec![],
        reasons: REASONS.iter().map(|(r, _)| *r).collect(),
        policy_assumption: false,
    };
    let encoded = decision.encode().unwrap();
    let c = Config::default();
    assert_eq!(Decision::decode(&encoded, &c).unwrap(), decision);
    // before, after, assumption, placement count: the reason count follows.
    let at = 32 + 32 + 1 + 4;
    assert_eq!(usize::from(encoded[at]), REASONS.len());
    assert_eq!(
        &encoded[at + 1..],
        (1..=REASONS.len() as u8).collect::<Vec<_>>()
    );
    for (reason, name) in REASONS {
        assert_eq!(reason.as_str(), name);
    }
    let mut unknown = encoded.clone();
    unknown[at + 1] = REASONS.len() as u8 + 1;
    assert_eq!(
        Decision::decode(&unknown, &c).unwrap_err().field,
        "history_reason"
    );
}
#[test]
fn link_header_interface_identity_round_trips_without_container_collision() {
    let base = key();
    let mut zero = base.clone();
    zero.link_interface = Some(0);
    let mut first = base.clone();
    first.link_interface = Some(1);
    let mut other_container = first.clone();
    other_container.interface = 1;
    let keys = [base, zero, first, other_container];
    for (i, key) in keys.iter().enumerate() {
        let encoded = key.encode().unwrap();
        assert_eq!(&Key::decode(&encoded).unwrap(), key);
        for other in &keys[..i] {
            assert_ne!(key.digest().unwrap(), other.digest().unwrap());
        }
    }
}
#[test]
fn known_serial_aliases() {
    assert_eq!(
        epoch_candidates(0, 0, 0, 2 * (1i64 << 32), 4).unwrap(),
        vec![0, 1i64 << 32, 2 * (1i64 << 32)]
    );
    assert_eq!(epoch_candidates(u32::MAX, 0, -5, 0, 4).unwrap(), vec![-1]);
    assert!(epoch_candidates(0, 0, 0, 10 * (1i64 << 32), 4).is_err());
}
#[test]
fn syn_anchor_and_duplicate_have_identical_placement() {
    let c = Config::default();
    let mut s = TupleState::new(key());
    s.ingest(&packet(1, 100, 2, b""), &source(), &c).unwrap();
    let first = s
        .ingest(&packet(2, 101, 16, b"abc"), &source(), &c)
        .unwrap();
    let second = s
        .ingest(&packet(3, 101, 16, b"abc"), &source(), &c)
        .unwrap();
    assert_eq!(first.placements, second.placements);
    assert_eq!(first.placements[0].offset, 0);
    assert!(first.placements[0].selected);
}
#[test]
fn late_conflicting_bytes_keep_the_same_source_position() {
    let c = Config::default();
    let mut s = TupleState::new(key());
    s.ingest(&packet(1, 100, 2, b""), &source(), &c).unwrap();
    let a = s
        .ingest(&packet(2, 101, 16, b"abc"), &source(), &c)
        .unwrap();
    let b = s
        .ingest(&packet(3, 101, 16, b"aXc"), &source(), &c)
        .unwrap();
    assert_eq!(a.placements, b.placements);
    assert_ne!(
        packet(2, 101, 16, b"abc").payload(),
        packet(3, 101, 16, b"aXc").payload()
    );
}
#[test]
fn reset_and_tuple_reuse_keep_old_generation() {
    let c = Config::default();
    let mut s = TupleState::new(key());
    let a = s.ingest(&packet(1, 100, 2, b""), &source(), &c).unwrap();
    s.ingest(&packet(2, 101, 20, b"old"), &source(), &c)
        .unwrap();
    let b = s.ingest(&packet(3, 100, 2, b""), &source(), &c).unwrap();
    assert_ne!(a.placements[0].generation, b.placements[0].generation);
    let late = s
        .ingest(&packet(4, 101, 16, b"old"), &source(), &c)
        .unwrap();
    assert_eq!(late.placements.len(), 2);
    assert!(late.placements.iter().all(|p| !p.selected));
}
#[test]
fn missing_handshake_never_becomes_complete() {
    let mut s = TupleState::new(key());
    s.ingest(&packet(1, 100, 16, b"abc"), &source(), &Config::default())
        .unwrap();
    assert!(s.generations[0].midstream);
    assert!(s.generations[0].syn[0].is_none());
}
#[test]
fn clock_reversal_is_diagnostic_not_sequence_clock() {
    let c = Config::default();
    let mut s = TupleState::new(key());
    let a = observed(1, Some(100), segment(100, 2, b"")).unwrap();
    s.ingest(&a, &source(), &c).unwrap();
    let b = s
        .ingest(&packet(2, 101, 16, b"abc"), &source(), &c)
        .unwrap();
    assert!(b.reasons.contains(&Reason::ClockReversal));
    assert_eq!(b.placements[0].offset, 0);
}
#[test]
fn more_than_two_wraps_require_an_explicit_epoch_assumption() {
    let c = Config {
        sequence_horizon: 1_100_000_000,
        epoch_policy: EpochPolicy::NearestFrontier,
        ..Config::default()
    };
    let mut s = TupleState::new(key());
    s.ingest(&packet(1, 100, 2, b""), &source(), &c).unwrap();
    let mut assumption_seen = false;
    for i in 0..11u64 {
        let relative = i * 1_000_000_000;
        let p = packet(i + 2, 101u32.wrapping_add(relative as u32), 16, b"x");
        let d = s.ingest(&p, &source(), &c).unwrap();
        let chosen = d.placements.iter().find(|p| p.selected).unwrap();
        assert_eq!(chosen.offset, relative as i64);
        assumption_seen |= d.policy_assumption;
    }
    assert!(assumption_seen);
    assert!(s.generations[0].high[0] > 2 * (1i64 << 32));
}
#[test]
fn strict_mode_does_not_discard_earlier_epoch() {
    let c = Config {
        sequence_horizon: 1_100_000_000,
        ..Config::default()
    };
    let mut s = TupleState::new(key());
    s.ingest(&packet(1, 100, 2, b""), &source(), &c).unwrap();
    for i in 0..4u64 {
        s.ingest(
            &packet(
                i + 2,
                101u32.wrapping_add((i * 1_000_000_000) as u32),
                16,
                b"x",
            ),
            &source(),
            &c,
        )
        .unwrap();
    }
    s.generations[0].high[0] = 5_000_000_000;
    let d = s.ingest(&packet(10, 101, 16, b"x"), &source(), &c).unwrap();
    assert!(d.placements.len() > 1);
    assert!(d.placements.iter().all(|p| !p.selected));
}
#[test]
fn parsed_header_comes_only_from_the_journalled_bytes() {
    // The header is parsed once, from raw bytes, and cannot be altered after.
    // Its journal encoding carries only those bytes, so a decoded input parses
    // to the same header and the same placement.
    let c = Config::default();
    let mut s = TupleState::new(key());
    s.ingest(&packet(1, 100, 2, b""), &source(), &c).unwrap();
    let p = packet(2, 101, 16, b"abc");
    let decoded = TcpInput::decode(&p.encode().unwrap(), &c).unwrap();
    assert_eq!(decoded, p);
    assert_eq!((decoded.sequence(), decoded.header_bytes()), (101, 20));
    let d = s.ingest(&decoded, &source(), &c).unwrap();
    assert_eq!(d.placements[0].offset, 0);
}
#[test]
fn codec_round_trip_preserves_state() {
    let c = Config::default();
    let mut s = TupleState::new(key());
    s.ingest(&packet(1, 100, 2, b""), &source(), &c).unwrap();
    let b = s.encode().unwrap();
    assert_eq!(TupleState::decode(&b, &c).unwrap(), s);
    assert_eq!(sha256::digest(&b), sha256::digest(&s.encode().unwrap()));
}
#[test]
fn generation_quota_failure_does_not_mutate_state() {
    let c = Config {
        max_generations: 1,
        ..Config::default()
    };
    let mut s = TupleState::new(key());
    s.ingest(&packet(1, 100, 2, b""), &source(), &c).unwrap();
    let before = s.encode().unwrap();
    assert!(s.ingest(&packet(2, 200, 2, b""), &source(), &c).is_err());
    assert_eq!(s.encode().unwrap(), before);
}
#[test]
fn malformed_options_are_errors() {
    let mut raw = segment(100, 2, b"xxxx");
    raw[12] = 0x60;
    raw[20] = 8;
    raw[21] = 0;
    assert!(observed(1, Some(1), raw).is_err());
}
