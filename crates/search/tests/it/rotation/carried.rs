//! A session can bring more packets into a member than one export may hold.
use super::{chain, current, register};
use pcap_evidence_index::{chain::Chain, IndexConfig};
use pcap_evidence_search::{Catalog, Limits};
use pcap_evidence_testkit::{
    capture::Pcap,
    json,
    packet::{Ethernet, Ipv4, Udp},
    scratch,
};
use std::{fs, path::Path};

/// Two conversations take turns. Their times do not follow the packet order.
fn member(count: usize, seconds: u32) -> Vec<u8> {
    let frames: Vec<_> = (0..count)
        .map(|n| {
            let (from, to) = ([192, 0, 2, 1 + n as u8 % 2], [192, 0, 2, 9]);
            let datagram = Udp::new(4000, 5000).datagram_ipv4(from, to, &[n as u8; 1000]);
            Ethernet::new(0x0800).frame(&Ipv4::new(from, to, 17).packet(&datagram))
        })
        .collect();
    let time = |n: usize| (seconds, (count / 2).abs_diff(n) as u32);
    Pcap::new(1).packets(&frames, time).bytes()
}

fn times(root: &Path, max_projection_bytes: usize) -> Vec<[u64; 4]> {
    let declaration = chain(root, 2).declaration().clone();
    let mut config = IndexConfig::new(declaration.members[0].object.clone());
    config.max_source_bytes = 1 << 20;
    let work = root.join(max_projection_bytes.to_string());
    let ledger = Chain::open(&work.join("ledger"), declaration, config).unwrap();
    let limits = Limits {
        max_projection_bytes,
        ..Default::default()
    };
    let db = Catalog::open(&work.join("catalog"), &ledger, limits).unwrap();
    for n in 1..=2 {
        register(root, &db, &ledger, n);
        db.ingest_next().unwrap();
    }
    let documents = db.documents(current(&db).pin).unwrap();
    let mut rows: Vec<_> = documents
        .values()
        .map(json::document)
        .map(|row| {
            [
                row.u64_at("member"),
                row.dec_at("frame_count"),
                row.dec_at("member_first_timestamp_ns"),
                row.dec_at("member_last_timestamp_ns"),
            ]
        })
        .collect();
    rows.sort_unstable();
    rows
}

#[test]
fn the_times_of_a_long_carried_session_are_read_in_batches() {
    let root = scratch!("search-carried");
    for (name, bytes) in [("v1", member(2, 10)), ("v2", member(300, 20))] {
        fs::write(root.join(name), bytes).unwrap();
    }
    let at = |seconds: u64, micros: u64| (seconds * 1_000_000 + micros) * 1000;
    let expected = [
        [1, 1, at(10, 0), at(10, 0)],
        [1, 1, at(10, 1), at(10, 1)],
        [2, 150, at(20, 0), at(20, 150)],
        [2, 150, at(20, 1), at(20, 149)],
    ];
    // The carried packets have 300 KB.
    for bound in [1 << 20, 32 << 10] {
        assert_eq!(times(&root, bound), expected);
    }
}
