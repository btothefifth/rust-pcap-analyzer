//! The outputs of a fixed corpus, pinned to the format revision.
//!
//! The run key carries [`FORMAT_REVISION`], so a build reuses only runs that
//! the same revision wrote. That holds only while the revision moves with the
//! outputs; this test holds it there. The fingerprint covers the receipt,
//! which binds every output by digest, less the members that name the
//! revision and the build: so a change to an output, a count or the
//! limitations is a change to the fingerprint. When it fails, bump
//! `FORMAT_REVISION` and append the new fingerprint to [`REVISIONS`]. A
//! revision may also move for a change this corpus does not show, with the
//! fingerprint unchanged. Rows are appended, never edited; that is a review
//! rule, since the test cannot see earlier versions of this file. The corpus
//! covers what a session can be, not every rule that decides one; the goldens
//! under `golden/index/` cover more, without this pin.
use crate::support::*;
use pcap_evidence_core::{hex, sha256};
use pcap_evidence_index::build::FORMAT_REVISION;
use pcap_evidence_index::receipt::Receipt;
use pcap_evidence_testkit::packet::{Ethernet, Ipv4, Udp};
use pcap_evidence_testkit::scratch;

/// Every format revision since the pin began, with its corpus fingerprint.
const REVISIONS: &[(u32, &str)] = &[
    (
        3,
        "32d3f685978d475ba3ba89e4368d523053294e56de5ce827ccf5cc4bc79dac08",
    ),
    (
        4,
        "2acc81a908360dd3fc3c77ad55217d36cd5be58db6dc8979bc160078bbea2d7c",
    ),
    (
        5,
        "2acc81a908360dd3fc3c77ad55217d36cd5be58db6dc8979bc160078bbea2d7c",
    ),
    (
        6,
        "d7d6b955e49d89b5c223bc86273d4329caa807dee7f96390f2144b2e05505c73",
    ),
];

/// The receipt's members but `run`, `format_revision` and `implementation`,
/// one `name=value` line each, and their SHA-256.
fn fingerprint(receipt: &str) -> (String, String) {
    let receipt = Receipt::parse(receipt).unwrap();
    let mut members = String::new();
    for name in receipt.keys("").unwrap() {
        if !matches!(name, "run" | "format_revision" | "implementation") {
            members.push_str(&format!("{name}={}\n", receipt.raw(name).unwrap()));
        }
    }
    (hex::encode(&sha256::digest(members.as_bytes())), members)
}

fn corpus() -> Vec<Vec<u8>> {
    let (c, s) = ((A, 40_000), (B, 80));
    let mut frames = connection(c, s, 1_000, 3);
    // The tuple reused after the end of the first connection, and within another one.
    frames.extend(connection(c, s, 900_000, 2));
    frames.extend(connection((A, 40_001), s, 1_000, 3));
    // Its packets could belong to both.
    frames.extend(connection((A, 40_001), s, 1_001, 2));
    frames.push(udp((A, 5_353), (B, 53), b"query"));
    frames.push(udp((B, 53), (A, 5_353), b"answer"));
    frames.push(icmp(A, B, 8, 0));
    frames.push(icmp(B, A, 0, 0));
    let datagram = Udp::new(7, 9).datagram_ipv4(A, B, &[1u8; 40]);
    let (head, tail) = datagram.split_at(16);
    frames.push(ip_frame(
        &[],
        &Ipv4::new(A, B, 17).fragment(16, false).packet(tail),
    ));
    frames.push(ip_frame(
        &[],
        &Ipv4::new(A, B, 17).fragment(0, true).packet(head),
    ));
    frames.push(Ethernet::new(0x0806).frame(&[0u8; 28]));
    frames.push(ip_frame(&[], &Ipv4::new(A, B, 46).packet(&[0u8; 8])));
    frames.push(tcp_on(&[7], c, s, 5, 0, SYN, b""));
    frames
}

#[test]
fn the_outputs_of_a_fixed_corpus_are_pinned_to_the_format_revision() {
    let root = scratch!("revision");
    let indexed = run(&root, "corpus", &pcap(&corpus()), &config("v1")).unwrap();
    let (fingerprint, members) = fingerprint(&indexed.built.receipt);
    for pair in REVISIONS.windows(2) {
        assert!(pair[0].0 < pair[1].0, "revisions ascend");
    }
    let &(revision, pinned) = REVISIONS.last().unwrap();
    assert_eq!(
        revision, FORMAT_REVISION,
        "FORMAT_REVISION moved without a row in REVISIONS"
    );
    assert_eq!(
        fingerprint,
        pinned,
        "the outputs changed: bump FORMAT_REVISION and append ({}, \"{fingerprint}\") to \
         REVISIONS\n{members}",
        FORMAT_REVISION + 1
    );
}
