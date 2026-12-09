//! The outputs of a fixed corpus, pinned to the format revision.
//!
//! The run key carries [`FORMAT_REVISION`], so a build reuses only runs that
//! the same revision wrote. That holds only while the revision moves with the
//! outputs; this test holds it there. When it fails, an output changed: bump
//! `FORMAT_REVISION` and append the new fingerprint to [`REVISIONS`]. A row is
//! never edited, so a fingerprint change cannot land without a new revision.
//! The corpus covers what a session can be, not every rule that decides one;
//! the goldens under `golden/index/` cover more, without this pin.
use crate::support::*;
use pcap_evidence_core::{hex, sha256};
use pcap_evidence_index::build::FORMAT_REVISION;
use pcap_evidence_testkit::packet::{Ethernet, Ipv4, Udp};
use pcap_evidence_testkit::scratch;

/// Every format revision since the pin began, with its corpus fingerprint.
const REVISIONS: &[(u32, &str)] = &[(
    2,
    "4d3ad9c40b6f953d92412c90d91f171f26877e3e193dccc1fcc6b05380442eb7",
)];

fn corpus() -> Vec<Vec<u8>> {
    let (c, s) = ((A, 40_000), (B, 80));
    let mut frames = connection(c, s, 1_000, 3);
    // The tuple reused inside the first connection's span: ambiguous.
    frames.extend(connection(c, s, 900_000, 2));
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
    let mut outputs = String::new();
    for output in indexed.receipt.array_at("outputs") {
        outputs.push_str(output.str_at("name"));
        outputs.push(' ');
        outputs.push_str(output.str_at("sha256"));
        outputs.push('\n');
    }
    let fingerprint = hex::encode(&sha256::digest(outputs.as_bytes()));
    for pair in REVISIONS.windows(2) {
        assert!(pair[0].0 < pair[1].0 && pair[0].1 != pair[1].1);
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
         REVISIONS\n{outputs}",
        FORMAT_REVISION + 1
    );
}
