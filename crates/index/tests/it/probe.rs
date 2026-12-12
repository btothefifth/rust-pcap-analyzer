//! A probe selects possible replay candidates without decoding fields or
//! affecting the transport partition.
use crate::support::*;
use pcap_evidence_testkit::{dnp3, modbus, scratch};

const C: End = (A, 40_001);
const S: End = (B, 40_002);

fn opening() -> Vec<Vec<u8>> {
    vec![
        tcp(C, S, 100, 0, SYN, b""),
        tcp(S, C, 200, 101, SYN_ACK, b""),
        tcp(C, S, 101, 201, ACK, b""),
    ]
}

#[test]
fn a_split_prefix_is_advisory_and_the_byte_limit_changes_only_the_hint() {
    let root = scratch!("index-prefix");
    let adu = modbus::adu(1, 1, &[3, 0, 1, 0, 2]);
    let mut frames = opening();
    frames.push(tcp(C, S, 101, 201, PSH_ACK, &adu[..5]));
    frames.push(frames.last().unwrap().clone());
    frames.push(tcp(C, S, 104, 201, PSH_ACK, &adu[3..]));
    let capture = pcap(&frames);
    let mut cfg = config("v1");
    cfg.max_probe_bytes = adu.len();
    let exact = run(&root, "exact", &capture, &cfg).unwrap();
    let a = &exact.sessions[0];
    assert_eq!(a.str_at("application_probe.status"), "candidate");
    assert_eq!(a.str_at("application_probe.candidates[0]"), "modbus");
    assert_eq!(exact.partition(), [(1..=6).collect::<Vec<_>>()]);
    cfg.max_probe_bytes -= 1;
    let short = run(&root, "short", &capture, &cfg).unwrap();
    let b = &short.sessions[0];
    assert_eq!(b.str_at("application_probe.status"), "undecided");
    assert_eq!(b.str_at("application_probe.reason"), "probe_budget");
    assert_eq!(a.str_at("identity"), b.str_at("identity"));
    assert_eq!(exact.partition(), short.partition());
    assert_ne!(exact.receipt.str_at("run"), short.receipt.str_at("run"));
}

#[test]
fn discontinuities_stop_a_pending_probe() {
    let root = scratch!("index-prefix-cut");
    let adu = modbus::adu(1, 1, &[3, 0, 1, 0, 2]);
    for (why, seq, tail) in [
        ("sequence_gap", 107, &adu[5..]),
        ("conflicting_prefix", 103, &adu[5..]),
    ] {
        let mut frames = opening();
        frames.push(tcp(C, S, 101, 201, PSH_ACK, &adu[..5]));
        frames.push(tcp(C, S, seq, 201, PSH_ACK, tail));
        let indexed = run(&root, why, &pcap(&frames), &config("v1")).unwrap();
        assert_eq!(indexed.sessions[0].str_at("application_probe.reason"), why);
    }
    let mid = run(
        &root,
        "mid",
        &pcap(&[tcp(C, S, 101, 201, PSH_ACK, &adu)]),
        &config("v1"),
    )
    .unwrap();
    assert_eq!(
        mid.sessions[0].str_at("application_probe.reason"),
        "midstream"
    );
}

#[test]
fn separate_directions_can_disagree_and_udp_datagrams_stay_separate() {
    let root = scratch!("index-probe-transport");
    let mut frames = opening();
    let adu = modbus::adu(1, 1, &[3, 0, 1, 0, 2]);
    frames.push(tcp(C, S, 101, 201, PSH_ACK, &adu));
    frames.push(tcp(S, C, 201, 113, PSH_ACK, &[0x68, 4, 7, 0, 0, 0]));
    let dnp = dnp3::user_data_frame(&[0x42; 250], 1, 2);
    assert_eq!(dnp.len(), 292);
    frames.push(udp(C, S, &dnp));
    frames.push(udp((A, 123), S, &dnp[..8]));
    frames.push(udp((A, 123), S, &dnp[8..]));
    let indexed = run(&root, "mixed", &pcap(&frames), &config("v1")).unwrap();
    let s = &indexed.sessions;
    assert_eq!(s[0].str_at("application_probe.status"), "ambiguous");
    assert_eq!(s[0].str_at("application_probe.candidates[0]"), "modbus");
    assert_eq!(s[0].str_at("application_probe.candidates[1]"), "iec104");
    assert_eq!(s[1].str_at("application_probe.candidates[0]"), "dnp3");
    assert_eq!(s[2].str_at("application_probe.reason"), "short_datagram");
    assert!(s[2].array_at("application_probe.candidates").is_empty());
}

#[test]
fn a_complete_match_survives_an_incomplete_alternative() {
    let root = scratch!("index-probe-overlap");
    // The transaction ID also starts an IEC 104 frame of length 34.
    let mut bytes = modbus::adu(0x6820, 1, &[3, 1, 1, 0, 2]);
    let mut frames = opening();
    frames.push(tcp(C, S, 101, 201, PSH_ACK, &bytes));
    let mut cfg = config("v1");
    for (name, limit) in [("eof", 292), ("limit", bytes.len())] {
        cfg.max_probe_bytes = limit;
        let indexed = run(&root, name, &pcap(&frames), &cfg).unwrap();
        let session = &indexed.sessions[0];
        assert_eq!(session.str_at("application_probe.status"), "candidate");
        assert_eq!(session.str_at("application_probe.candidates[0]"), "modbus");
    }
    let first = bytes.len();
    bytes.resize(34, 0);
    frames.push(tcp(C, S, 101 + first as u32, 201, PSH_ACK, &bytes[first..]));
    let indexed = run(&root, "both", &pcap(&frames), &config("v1")).unwrap();
    assert_eq!(
        indexed.sessions[0].str_at("application_probe.status"),
        "ambiguous"
    );
}
