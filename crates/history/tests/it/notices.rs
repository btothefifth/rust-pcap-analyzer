//! Packet rejection and checksum notices are journalled, projected by queries and replayed.
use pcap_evidence_history::{
    analyze_file,
    journal::{self, Reader},
    query::History,
    recover_file, verify_file, Cancellation, Config,
};
use pcap_evidence_testkit::scratch;
use pcap_evidence_testkit::tiny_capture::{capture, routed_ipv4, tcp, tunneled};
use std::fs;

/// Verifies a workspace written by the first journal format, then recovers it from the prefix
/// before its seal and expects the sealed journal back byte for byte.
fn check_v1_replay(capture: &str, fixture: &str, notices: u64) {
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    let old = fixtures.join(fixture);
    let source = fixtures.join(capture);
    let temp = scratch!("history");
    let cancel = Cancellation::default();
    let verified = verify_file(&source, &old, &temp.join("verified"), &cancel).unwrap();
    assert_eq!((verified.notices, verified.tcp_records), (notices, 1));

    let prefix = temp.join("prefix");
    fs::create_dir(&prefix).unwrap();
    let journal_path = old.join("journal.bin");
    let sealed = fs::read(&journal_path).unwrap();
    let mut reader = Reader::open(&journal_path).unwrap();
    loop {
        let record = reader.next_record().unwrap().expect("missing v1 seal");
        if record.kind == journal::SEAL {
            fs::write(
                prefix.join("journal.bin"),
                &sealed[..record.offset as usize],
            )
            .unwrap();
            break;
        }
    }
    let recovered = temp.join("recovered");
    recover_file(&source, &prefix, &recovered, false, &cancel).unwrap();
    assert_eq!(fs::read(recovered.join("journal.bin")).unwrap(), sealed);
}

#[test]
fn unsupported_checksum_operands_survive_history_journal_and_query_projection() {
    for outer_udp in [false, true] {
        let temp = scratch!("history");
        let packets = [tcp(false, 100, 0, 2, &[]), tcp(false, 101, 0, 0x18, b"abc")];
        let mut routed: Vec<_> = packets
            .iter()
            .map(|packet| {
                if outer_udp {
                    let mut outer = tunneled("vxlan", 7, false, packet);
                    outer[40..42].copy_from_slice(&1u16.to_be_bytes());
                    routed_ipv4(&outer)
                } else {
                    routed_ipv4(packet)
                }
            })
            .collect();
        let ordinary = tcp(false, 104, 0, 0x18, b"def");
        routed.push(if outer_udp {
            tunneled("vxlan", 7, false, &ordinary)
        } else {
            ordinary
        });
        let source = temp.write("source.pcap", capture(&routed));
        let workspace = temp.join("history");
        analyze_file(
            &source,
            &workspace,
            Config::default(),
            &Cancellation::default(),
        )
        .unwrap();
        let wanted = if outer_udp {
            "unsupported_outer_udp_checksum_operands"
        } else {
            "unsupported_transport_checksum_operands"
        };
        let mut reader = Reader::open(&workspace.join("journal.bin")).unwrap();
        let mut notices = Vec::new();
        while let Some(record) = reader.next_record().unwrap() {
            if record.kind == journal::NOTICE {
                notices.push(
                    pcap_evidence_history::codec::Decoder::new(&record.body)
                        .text(2048)
                        .unwrap(),
                );
            }
        }
        assert_eq!(
            notices
                .iter()
                .filter(|notice| notice.as_str() == wanted)
                .count(),
            2
        );
        let mut history = History::open(&source, &workspace).unwrap();
        let generation = history.generations(None, 10).unwrap()[0];
        let range = history.range(generation, 0, 0, 3).unwrap().json().encode();
        assert!(range.contains("616263"));
        if !outer_udp {
            assert!(range.contains(wanted));
        }
        let ordinary_range = history.range(generation, 0, 3, 6).unwrap().json().encode();
        assert!(ordinary_range.contains("646566"));
        assert!(!ordinary_range.contains(wanted));
        assert!(!ordinary_range.contains("invalid_tcp_checksum"));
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
fn gre_rejection_notices_replay_from_the_v1_seal() {
    // Written by pcap-history at 03a86f8 from a bad checksum, a nonzero GRE
    // reserved field with a valid checksum, and an ordinary TCP data segment.
    check_v1_replay("gre-checksum.pcap", "gre-checksum-v1", 2);
}

#[test]
fn ipv4_rejection_precedence_replays_from_the_v1_seal() {
    // The base writer saw a short IPv4 packet with a reserved flag, followed
    // by shorter, longer, and byte-conflicting terminal fragments.
    check_v1_replay("ipv4-notices.pcap", "ipv4-notices-v1", 7);
}
