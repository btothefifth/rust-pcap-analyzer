//! Packet rejection and checksum notices are journalled, projected by queries and replayed.
use pcap_evidence_history::{
    analyze_file,
    journal::{self, Reader},
    notice::{FragmentNotice, Notice, NoticeKind},
    query::History,
    recover_file, verify_file, Cancellation, Config, ErrorCode,
};
use pcap_evidence_testkit::scratch;
use pcap_evidence_testkit::tiny_capture::{capture, routed_ipv4, tcp, tunneled};
use std::{fs, path::Path};

/// The notices of a journal, in journal order.
fn notices(journal: &Path) -> Vec<Notice> {
    let mut reader = Reader::open(journal).unwrap();
    let mut notices = Vec::new();
    while let Some(record) = reader.next_record().unwrap() {
        if record.kind == journal::NOTICE {
            notices.push(Notice::decode(&record.body).unwrap());
        }
    }
    notices
}

/// Verifies a sealed store written by `scripts/history_stores.py`, checks its notices, then
/// recovers it from the prefix before its seal and expects the sealed journal back byte for
/// byte.
fn check_replay(capture: &str, fixture: &str, wanted: &[(NoticeKind, &[u64])]) {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    let old = fixtures.join(fixture);
    let source = fixtures.join(capture);
    let temp = scratch!("history");
    let cancel = Cancellation::default();
    let verified = verify_file(&source, &old, &temp.join("verified"), &cancel).unwrap();
    assert_eq!(
        (verified.notices, verified.tcp_records),
        (wanted.len() as u64, 1)
    );
    let found = notices(&old.join("journal.bin"));
    let wanted: Vec<_> = wanted
        .iter()
        .map(|(kind, frames)| Notice {
            kind: *kind,
            frames: frames.to_vec(),
        })
        .collect();
    assert_eq!(found, wanted);

    let prefix = temp.join("prefix");
    fs::create_dir(&prefix).unwrap();
    let journal_path = old.join("journal.bin");
    let sealed = fs::read(&journal_path).unwrap();
    let mut reader = Reader::open(&journal_path).unwrap();
    loop {
        let record = reader.next_record().unwrap().expect("missing seal");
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
        let kind = if outer_udp {
            NoticeKind::OuterUdpChecksumUnchecked
        } else {
            NoticeKind::TcpChecksumUnchecked
        };
        let wanted = kind.as_str();
        assert_eq!(
            wanted,
            if outer_udp {
                "unsupported_outer_udp_checksum_operands"
            } else {
                "unsupported_transport_checksum_operands"
            }
        );
        let found = notices(&workspace.join("journal.bin"));
        assert_eq!(found.iter().filter(|n| n.kind == kind).count(), 2);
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
fn gre_rejection_notices_replay_from_the_sealed_store() {
    // A bad checksum, a nonzero GRE reserved field with a valid checksum,
    // and an ordinary TCP data segment.
    let rejected = NoticeKind::TunnelRejected(ErrorCode::ProtocolFraming);
    check_replay(
        "gre-checksum.pcap",
        "gre-checksum-v3",
        &[(rejected, &[1]), (rejected, &[2])],
    );
}

#[test]
fn ipv4_rejection_precedence_replays_from_the_sealed_store() {
    // A short IPv4 packet with a reserved flag, followed by shorter, longer,
    // and byte-conflicting terminal fragments.
    let fragment = NoticeKind::Fragment;
    check_replay(
        "ipv4-notices.pcap",
        "ipv4-notices-v3",
        &[
            (NoticeKind::NetworkDecode(ErrorCode::Truncated), &[2]),
            (fragment(FragmentNotice::OutsideTerminalLength), &[3, 4]),
            (fragment(FragmentNotice::ConflictingTerminalLength), &[5, 6]),
            (fragment(FragmentNotice::ConflictingBytes), &[7, 8]),
            (fragment(FragmentNotice::QuarantineAtEof), &[3, 4]),
            (fragment(FragmentNotice::QuarantineAtEof), &[5, 6]),
            (fragment(FragmentNotice::QuarantineAtEof), &[7, 8]),
        ],
    );
}
