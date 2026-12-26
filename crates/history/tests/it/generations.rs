//! Which packets share a connection generation: link interface and tunnel identity separate
//! them, the two directions of one tunnel do not.
use pcap_evidence_history::{
    analyze_file,
    journal::{Reader, TCP},
    pipeline::decode_tcp_record,
    query::History,
    state::Reason,
    verify_file,
    workspace::JOURNAL,
    Cancellation, Config,
};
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

#[test]
fn the_last_acknowledgement_belongs_to_the_connection_that_it_ends() {
    let closed = [
        tcp(false, 100, 0, 2, &[]),
        tcp(true, 200, 101, 0x12, &[]),
        tcp(false, 101, 201, 0x18, b"abc"),
        tcp(true, 201, 104, 0x18, b"xyz"),
        tcp(false, 104, 204, 0x11, &[]),
        tcp(true, 204, 105, 0x11, &[]),
    ];
    // What follows, and whether all of it is one connection.
    for (then, single) in [
        (vec![], true),
        (vec![tcp(false, 105, 205, 0x10, &[])], true),
        // The FIN came twice, so its acknowledgement did too.
        (
            vec![
                tcp(false, 105, 205, 0x10, &[]),
                tcp(true, 204, 105, 0x11, &[]),
                tcp(false, 105, 205, 0x10, &[]),
            ],
            true,
        ),
        // Each of these says something else than that it received the end.
        (vec![tcp(false, 105, 206, 0x10, &[])], false),
        (vec![tcp(false, 105, 204, 0x10, &[])], false),
        (vec![tcp(false, 106, 205, 0x10, &[])], false),
        (vec![tcp(false, 105, 205, 0x18, b"more")], false),
        (vec![tcp(false, 105, 205, 0x11, &[])], false),
        (vec![tcp(false, 105, 205, 0x14, &[])], false),
        (vec![tcp(false, 105, 205, 0, &[])], false),
        // The peer broke the connection off before.
        (
            vec![
                tcp(true, 204, 105, 0x14, &[]),
                tcp(false, 105, 205, 0x10, &[]),
            ],
            false,
        ),
        // It makes no room for what comes after it.
        (
            vec![
                tcp(false, 105, 205, 0x10, &[]),
                tcp(false, 105, 206, 0x10, &[]),
            ],
            false,
        ),
    ] {
        assert_eq!(together(&[&closed[..], &then[..]].concat()), single);
    }
}

/// Whether all these packets are one connection.
fn together(packets: &[Vec<u8>]) -> bool {
    let temp = scratch!("history");
    let source = temp.write("source.pcap", capture(packets));
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_pcap-history"))
        .args([&"opening".into(), &source, &temp.join("history")])
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    let found = |single| text.contains(&format!("\"one_selected_generation\":{single}"));
    assert!(found(true) != found(false), "{text}");
    found(true)
}

#[test]
fn the_last_acknowledgement_is_not_late_and_its_number_may_begin_again_at_zero() {
    let first = u32::MAX - 3;
    let closed = [
        tcp(false, first, 0, 2, &[]),
        tcp(true, 200, first + 1, 0x12, &[]),
        tcp(false, first + 1, 201, 0x18, b"abcd"),
        tcp(true, 201, 2, 0x11, &[]),
        tcp(false, 2, 202, 0x11, &[]),
        tcp(true, 202, 3, 0x10, &[]),
        // This one says the end again.
        tcp(false, 2, 202, 0x11, &[]),
    ];
    assert!(together(&closed));
    let temp = scratch!("history");
    let source = temp.write("source.pcap", capture(&closed));
    let (workspace, config) = (temp.join("history"), Config::default());
    analyze_file(
        &source,
        &workspace,
        config.clone(),
        &Cancellation::default(),
    )
    .unwrap();
    let mut journal = Reader::open(&workspace.join(JOURNAL)).unwrap();
    let mut late = Vec::new();
    while let Some(record) = journal.next_record().unwrap() {
        if record.kind == TCP {
            let (input, decision) = decode_tcp_record(&record.body, &config).unwrap();
            if decision.reasons.contains(&Reason::LateAfterClose) {
                late.push(input.frame());
            }
        }
    }
    assert_eq!(late, [7]);
}
