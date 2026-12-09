//! The range index: one entry per record, its seal, and record verification.
use crate::support::*;
use pcap_evidence_index::build::RANGE_INDEX;
use pcap_evidence_index::range::RangeIndex;
use pcap_evidence_testkit::capture::PcapNg;
use pcap_evidence_testkit::scratch;
use std::fs::File;
use std::io::Cursor;

#[test]
fn every_packet_record_verifies_against_the_source_and_tampering_is_found() {
    let root = scratch!("range");
    let frames = connection((A, 1), (B, 2), 7, 2);
    let capture = pcap(&frames);
    let indexed = run(&root, "r", &capture, &config("v1")).unwrap();
    let mut index = RangeIndex::open(&indexed.built.directory.join(RANGE_INDEX), 65_536).unwrap();
    assert_eq!(index.packets, frames.len() as u64);
    assert_eq!(index.records, frames.len() as u64 + 1);
    assert_eq!(index.source_bytes, capture.len() as u64);
    let json = index.json(Some((2, 3))).unwrap();
    let doc = pcap_evidence_testkit::json::document(json.encode());
    assert_eq!(doc.str_at("schema"), "pcap-evidence.range-index.v1");
    assert_eq!(doc.array_at("packets").len(), 2);

    let entry = index.frame(3).unwrap().unwrap();
    assert_eq!(entry.frame, 3);
    let mut source = File::open(root.join("r.pcap")).unwrap();
    index.verify_record(&mut source, &entry).unwrap();

    // A timestamp byte of that record.
    let mut tampered = capture.clone();
    tampered[entry.record_offset as usize] ^= 1;
    let error = index
        .verify_record(&mut Cursor::new(&tampered), &entry)
        .unwrap_err();
    assert_eq!(
        (error.code.as_str(), error.field),
        ("source_mismatch", "record_sha256")
    );
    // The header that interprets it.
    let mut tampered = capture.clone();
    tampered[4] ^= 1;
    let error = index
        .verify_record(&mut Cursor::new(&tampered), &entry)
        .unwrap_err();
    assert_eq!(error.field, "interpreting_block_sha256");

    // A byte of the index itself breaks its seal.
    let path = indexed.built.directory.join(RANGE_INDEX);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[20] ^= 1;
    let copy = root.join("tampered.bin");
    std::fs::write(&copy, &bytes).unwrap();
    let error = RangeIndex::open(&copy, 65_536).err().unwrap();
    assert_eq!(error.field, "range_index_seal");
}

#[test]
fn an_interface_resolution_change_is_found_and_absent_timestamps_are_flagged() {
    let root = scratch!("range-ng");
    let frame = udp((A, 1), (B, 2), b"x");
    let capture = PcapNg::new()
        .interface_with_resolution(1, 0, 9)
        .packet(0, 5, &frame)
        .simple_packet(frame.len() as u32, &frame)
        .bytes();
    let indexed = run(&root, "ng", &capture, &config("v1")).unwrap();
    let mut index = RangeIndex::open(&indexed.built.directory.join(RANGE_INDEX), 65_536).unwrap();
    let timed = index.frame(1).unwrap().unwrap();
    let untimed = index.frame(2).unwrap().unwrap();
    assert!(timed.timestamp && !untimed.timestamp);
    let interface = &index.metadata[timed.block as usize];
    assert_eq!(interface.kind.as_str(), "interface");
    assert_eq!(
        interface.resolution,
        Some(pcap_evidence_core::time::Resolution::Decimal(9))
    );
    // The if_tsresol value byte: after the IDB header (8), link type and
    // reserved (4), snap length (4) and the option header (4).
    let at = interface.record_offset as usize + 20;
    assert_eq!(capture[at], 9);
    let mut tampered = capture.clone();
    tampered[at] = 6;
    let error = index
        .verify_record(&mut Cursor::new(&tampered), &timed)
        .unwrap_err();
    assert_eq!(error.field, "interpreting_block_sha256");
}

/// Two PCAPNG sections, little-endian then big-endian: a packet's Section
/// Header Block is part of what interprets it, and a change to one section's
/// header refuses that section's records only.
#[test]
fn a_section_header_change_refuses_that_sections_records_only() {
    let root = scratch!("range-sections");
    let frame = udp((A, 1), (B, 2), b"x");
    let little = PcapNg::new().interface(1, 0).packet(0, 5, &frame).bytes();
    let big = PcapNg::big_endian()
        .interface(1, 0)
        .packet(0, 6, &frame)
        .bytes();
    let capture = [little.clone(), big].concat();
    let indexed = run(&root, "sections", &capture, &config("v1")).unwrap();
    let mut index = RangeIndex::open(&indexed.built.directory.join(RANGE_INDEX), 65_536).unwrap();
    let first = index.frame(1).unwrap().unwrap();
    let second = index.frame(2).unwrap().unwrap();
    let headers: Vec<usize> = [&first, &second]
        .iter()
        .map(|entry| {
            let blocks = index.interpreting_blocks(entry).unwrap();
            assert_eq!(blocks.len(), 2);
            assert_eq!(blocks[0].0.kind.as_str(), "section");
            assert_eq!(blocks[1].0.kind.as_str(), "interface");
            blocks[0].0.record_offset as usize
        })
        .collect();
    assert_eq!(headers, [0, little.len()]);
    for entry in [&first, &second] {
        index
            .verify_record(&mut Cursor::new(&capture), entry)
            .unwrap();
    }
    // The section length field (bytes 16..24 of a Section Header Block), with
    // the Interface Description Block and the packet record unchanged.
    for (changed, refused, kept) in [(0, &first, &second), (1, &second, &first)] {
        let mut tampered = capture.clone();
        tampered[headers[changed] + 16] ^= 1;
        let error = index
            .verify_record(&mut Cursor::new(&tampered), refused)
            .unwrap_err();
        assert_eq!(
            (error.code.as_str(), error.field),
            ("source_mismatch", "section_block_sha256")
        );
        index
            .verify_record(&mut Cursor::new(&tampered), kept)
            .unwrap();
    }
}
