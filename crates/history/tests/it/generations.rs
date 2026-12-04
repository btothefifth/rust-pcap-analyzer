//! Which packets share a connection generation: link interface and tunnel identity separate
//! them, the two directions of one tunnel do not.
use pcap_evidence_history::{analyze_file, query::History, verify_file, Cancellation, Config};
use pcap_evidence_testkit::scratch;
use pcap_evidence_testkit::tiny_capture::{capture, sll2, tcp, tunneled};

#[test]
fn sll2_link_interfaces_remain_separate_through_spill_journal_and_replay() {
    let temp = scratch!("history");
    let mut bytes = capture(&[
        sll2(7, &tcp(false, 100, 0, 2, &[])),
        sll2(8, &tcp(false, 100, 0, 2, &[])),
        sll2(7, &tcp(false, 101, 0, 0x18, b"one")),
        sll2(8, &tcp(false, 101, 0, 0x18, b"two")),
    ]);
    bytes[20..24].copy_from_slice(&276u32.to_le_bytes());
    let source = temp.write("source.pcap", bytes);
    let workspace = temp.join("history");
    let config = Config {
        hot_tuples: 1,
        ..Config::default()
    };
    analyze_file(&source, &workspace, config, &Cancellation::default()).unwrap();
    let mut history = History::open(&source, &workspace).unwrap();
    let generations = history.generations(None, 10).unwrap();
    assert_eq!(generations.len(), 2);
    let mut payloads = Vec::new();
    for generation in generations {
        let range = history.range(generation, 0, 0, 3).unwrap().json().encode();
        assert!(!range.contains("conflicting_bytes"));
        assert!(range.contains("6f6e65") ^ range.contains("74776f"));
        payloads.push(range);
    }
    assert!(payloads.iter().any(|range| range.contains("6f6e65")));
    assert!(payloads.iter().any(|range| range.contains("74776f")));
    verify_file(
        &source,
        &workspace,
        &temp.join("replay"),
        &Cancellation::default(),
    )
    .unwrap();
}

#[test]
fn reverse_tunnel_directions_share_generation_and_distinct_tunnels_do_not() {
    for kind in ["gre", "vxlan", "geneve"] {
        let temp = scratch!("history");
        let source = temp.write(
            "source.pcap",
            capture(&[
                tunneled(kind, 1, false, &tcp(false, 100, 0, 2, &[])),
                tunneled(kind, 1, true, &tcp(true, 200, 101, 0x12, &[])),
                tunneled(kind, 1, false, &tcp(false, 101, 201, 0x18, b"abc")),
                tunneled(kind, 1, true, &tcp(true, 201, 104, 0x18, b"xyz")),
                tunneled(kind, 2, false, &tcp(false, 100, 0, 2, &[])),
                tunneled(kind, 2, false, &tcp(false, 101, 0, 0x18, b"new")),
            ]),
        );
        let workspace = temp.join("history");
        analyze_file(
            &source,
            &workspace,
            Config::default(),
            &Cancellation::default(),
        )
        .unwrap();
        let mut history = History::open(&source, &workspace).unwrap();
        let generations = history.generations(None, 10).unwrap();
        assert_eq!(generations.len(), 2, "{kind}: one generation per tunnel");
        let mut matched = 0;
        for generation in generations {
            let forward = history.range(generation, 0, 0, 3).unwrap().json().encode();
            let reverse = history.range(generation, 1, 0, 3).unwrap().json().encode();
            if forward.contains("616263") {
                assert!(
                    reverse.contains("78797a"),
                    "{kind}: reverse bytes in same generation"
                );
                matched += 1;
            } else {
                assert!(forward.contains("6e6577"));
                assert!(!reverse.contains("78797a"));
            }
        }
        assert_eq!(matched, 1);
        verify_file(
            &source,
            &workspace,
            &temp.join("replay"),
            &Cancellation::default(),
        )
        .unwrap();
    }
}
