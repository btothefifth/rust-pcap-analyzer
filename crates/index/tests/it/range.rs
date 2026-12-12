//! The range index: one entry per record, its seal, and record verification.
use crate::support::*;
use pcap_evidence_core::sha256::Sha256;
use pcap_evidence_index::build::RANGE_INDEX;
use pcap_evidence_index::range::RangeIndex;
use pcap_evidence_testkit::capture::PcapNg;
use pcap_evidence_testkit::scratch;
use std::fs::File;
use std::io::{Cursor, Read, Seek, SeekFrom};

#[test]
fn whole_index_digest_includes_header_multiple_buffers_and_terminal_seal() {
    let root = scratch!("whole-index");
    let capture = pcap(&vec![connection((A, 1), (B, 2), 7, 2)[0].clone(); 16401]);
    let indexed = run(&root, "r", &capture, &config("v1")).unwrap();
    let path = indexed.built.directory.join(RANGE_INDEX);
    let mut bytes = std::fs::read(&path).unwrap();
    let (index, hash) = RangeIndex::open_hashed(&path, 16).unwrap();
    assert_eq!(index.packets(), 16401);
    assert_eq!(hash, pcap_evidence_core::sha256::digest(&bytes));
    *bytes.last_mut().unwrap() ^= 1;
    let copy = root.join("bad-index");
    std::fs::write(&copy, bytes).unwrap();
    assert_eq!(
        RangeIndex::open_hashed(&copy, 16).err().unwrap().field,
        "range_index_seal"
    );
}

#[test]
fn every_packet_record_verifies_against_the_source_and_tampering_is_found() {
    let root = scratch!("range");
    let frames = connection((A, 1), (B, 2), 7, 2);
    let capture = pcap(&frames);
    let indexed = run(&root, "r", &capture, &config("v1")).unwrap();
    let mut index = RangeIndex::open(&indexed.built.directory.join(RANGE_INDEX), 65_536).unwrap();
    assert_eq!(index.packets(), frames.len() as u64);
    assert_eq!(index.records(), frames.len() as u64 + 1);
    assert_eq!(index.source_bytes(), capture.len() as u64);
    let json = index.json(Some((2, 3)), 2).unwrap();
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
    let interface = &index.metadata()[timed.block as usize];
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

/// Reseal an edited range index as its writer would, so only the edit is wrong.
fn reseal(bytes: &mut [u8]) {
    let body = bytes.len() - 32;
    let mut seal = Sha256::new();
    seal.update(b"pcap-evidence.range-index.v1\0");
    seal.update(&bytes[..body]);
    bytes[body..].copy_from_slice(&seal.finalize());
}

fn put_u32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

/// A PCAPNG section with one interface and three packets, indexed; returns the
/// range index's bytes and the capture.
fn three_packets(root: &std::path::Path) -> (Vec<u8>, Vec<u8>) {
    let frame = udp((A, 1), (B, 2), b"x");
    let capture = PcapNg::new()
        .interface(1, 0)
        .packet(0, 5, &frame)
        .packet(0, 6, &frame)
        .packet(0, 7, &frame)
        .bytes();
    let indexed = run(root, "three", &capture, &config("v1")).unwrap();
    let bytes = std::fs::read(indexed.built.directory.join(RANGE_INDEX)).unwrap();
    (bytes, capture)
}

/// A correctly sealed index is still refused when what it says is impossible:
/// frames out of order or repeated, a record or metadata block outside the
/// source, a packet-data offset outside its record, a packet interpreted by a
/// block that cannot interpret it, an interface of no section, an unknown
/// flag, or a record count that is not the packets and metadata together.
#[test]
fn a_sealed_index_whose_entries_contradict_it_is_refused_by_name() {
    let root = scratch!("range-sealed-malformed");
    let (original, capture) = three_packets(&root);
    let path = root.join("edited.bin");
    let entry = |i: usize| 10 + 64 * i;
    let footer = original.len() - 48;
    let trailer = u64::from_le_bytes(original[footer..footer + 8].try_into().unwrap()) as usize;
    // The metadata entries follow the container byte and their count.
    let metadata = move |i: usize| trailer + 5 + 71 * i;
    let record_offset = move |b: &[u8], i: usize| {
        u64::from_le_bytes(b[entry(i) + 8..entry(i) + 16].try_into().unwrap())
    };
    let record_length = move |b: &[u8], i: usize| {
        u32::from_le_bytes(b[entry(i) + 16..entry(i) + 20].try_into().unwrap())
    };
    let source = capture.len();

    // The resealed original opens.
    let mut bytes = original.clone();
    reseal(&mut bytes);
    std::fs::write(&path, &bytes).unwrap();
    assert_eq!(RangeIndex::open(&path, 16).unwrap().packets(), 3);

    type Edit = Box<dyn Fn(&mut Vec<u8>)>;
    let cases: Vec<(&str, Edit, &str)> = vec![
        (
            "swapped frames",
            Box::new(move |b| {
                let first = b[entry(0)..entry(1)].to_vec();
                let second = b[entry(1)..entry(2)].to_vec();
                b[entry(0)..entry(1)].copy_from_slice(&second);
                b[entry(1)..entry(2)].copy_from_slice(&first);
            }),
            "range_index_frame",
        ),
        (
            "a repeated frame",
            Box::new(move |b| put_u64(b, entry(1), 1)),
            "range_index_frame",
        ),
        (
            "a record past the source",
            Box::new(move |b| put_u32(b, entry(2) + 16, source as u32)),
            "range_index_record_extent",
        ),
        (
            "a record offset that overflows",
            Box::new(move |b| put_u64(b, entry(2) + 8, u64::MAX - 1)),
            "range_index_record_extent",
        ),
        (
            "a record overlapping the one before",
            Box::new(move |b| {
                let earlier = record_offset(b, 0);
                put_u64(b, entry(1) + 8, earlier);
            }),
            "range_index_record_order",
        ),
        (
            "a record over the interface block",
            Box::new(move |b| {
                let at = metadata(1) + 1;
                let interface = u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
                put_u64(b, entry(0) + 8, interface);
            }),
            "range_index_record_order",
        ),
        (
            "metadata blocks out of order",
            Box::new(move |b| put_u64(b, metadata(1) + 1, 0)),
            "range_index_metadata_order",
        ),
        (
            "a packet-data offset past the record",
            Box::new(move |b| {
                let length = record_length(b, 0);
                put_u32(b, entry(0) + 20, length + 1);
            }),
            "range_index_data_offset",
        ),
        (
            "a block that does not exist",
            Box::new(move |b| put_u32(b, entry(0) + 24, 2)),
            "range_index_block",
        ),
        (
            "a section header as the interpreting block",
            Box::new(move |b| put_u32(b, entry(0) + 24, 0)),
            "range_index_block",
        ),
        (
            "an unknown flag",
            Box::new(move |b| put_u32(b, entry(0) + 28, 2)),
            "range_index_flags",
        ),
        (
            "an interface block past the source",
            Box::new(move |b| put_u32(b, metadata(1) + 9, u32::MAX)),
            "range_index_metadata_extent",
        ),
        (
            "an interface of no section",
            Box::new(move |b| put_u32(b, metadata(1) + 45, 5)),
            "range_index_section",
        ),
        (
            "a second section with the same number",
            Box::new(move |b| b[metadata(1)] = 2),
            "range_index_section",
        ),
        (
            "a section header in a classic capture",
            Box::new(move |b| b[trailer] = 1),
            "range_index_metadata_kind",
        ),
        (
            "a record count that is not packets and metadata",
            Box::new(move |b| {
                let at = footer - 8;
                let records = u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
                put_u64(b, at, records + 1);
            }),
            "range_index_records",
        ),
    ];
    for (label, edit, field) in cases {
        let mut bytes = original.clone();
        edit(&mut bytes);
        reseal(&mut bytes);
        std::fs::write(&path, &bytes).unwrap();
        let error = RangeIndex::open(&path, 16)
            .err()
            .unwrap_or_else(|| panic!("{label}: opened"));
        assert_eq!(
            (error.code.as_str(), error.field),
            ("invalid_index", field),
            "{label}: {error}"
        );
    }
}

/// A packet interpreted by an interface of an earlier section would be
/// verified against that section's header, whose byte order may differ, and
/// pass: the index is refused instead.
#[test]
fn a_sealed_index_naming_another_sections_interface_is_refused() {
    let root = scratch!("range-sealed-section");
    let frame = udp((A, 1), (B, 2), b"x");
    let little = PcapNg::new().interface(1, 0).packet(0, 5, &frame).bytes();
    let big = PcapNg::big_endian()
        .interface(1, 0)
        .packet(0, 6, &frame)
        .bytes();
    let capture = [little, big].concat();
    let indexed = run(&root, "sections", &capture, &config("v1")).unwrap();
    let mut bytes = std::fs::read(indexed.built.directory.join(RANGE_INDEX)).unwrap();
    // Metadata: section 0, its interface, section 1, its interface. Frame 2
    // is in section 1; point it at section 0's interface.
    let block = 10 + 64 + 24;
    assert_eq!(
        u32::from_le_bytes(bytes[block..block + 4].try_into().unwrap()),
        3
    );
    bytes[block..block + 4].copy_from_slice(&1u32.to_le_bytes());
    reseal(&mut bytes);
    let path = root.join("edited.bin");
    std::fs::write(&path, &bytes).unwrap();
    let error = RangeIndex::open(&path, 16).err().unwrap();
    assert_eq!(
        (error.code.as_str(), error.field),
        ("invalid_index", "range_index_section")
    );
}

/// A classic file header in an index that says it is PCAPNG is refused too.
#[test]
fn a_sealed_index_whose_container_contradicts_its_header_is_refused() {
    let root = scratch!("range-sealed-container");
    let indexed = run(
        &root,
        "classic",
        &pcap(&[udp((A, 1), (B, 2), b"x")]),
        &config("v1"),
    )
    .unwrap();
    let mut bytes = std::fs::read(indexed.built.directory.join(RANGE_INDEX)).unwrap();
    let footer = bytes.len() - 48;
    let trailer = u64::from_le_bytes(bytes[footer..footer + 8].try_into().unwrap()) as usize;
    assert_eq!(bytes[trailer], 1);
    bytes[trailer] = 2;
    reseal(&mut bytes);
    let path = root.join("edited.bin");
    std::fs::write(&path, &bytes).unwrap();
    let error = RangeIndex::open(&path, 16).err().unwrap();
    assert_eq!(
        (error.code.as_str(), error.field),
        ("invalid_index", "range_index_metadata_kind")
    );
}

/// A reader that fails every read at or after `from`.
struct Unavailable {
    inner: Cursor<Vec<u8>>,
    from: u64,
}

impl Read for Unavailable {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.inner.position() >= self.from {
            return Err(std::io::Error::other("the device went away"));
        }
        self.inner.read(buffer)
    }
}

impl Seek for Unavailable {
    fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(to)
    }
}

/// Verification tells three outcomes apart: a source that cannot be read says
/// nothing about its bytes (`io`); one that ends before the record the index
/// names contradicts it (`truncated`); bytes that hash differently are other
/// bytes (`source_mismatch`). An entry outside the index's source is refused
/// before anything is read.
#[test]
fn an_unreadable_short_or_changed_source_are_three_outcomes() {
    let root = scratch!("range-outcomes");
    let (_, capture) = three_packets(&root);
    let directory = root.join("three/runs");
    let run = std::fs::read_dir(&directory)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let mut index = RangeIndex::open(&run.join(RANGE_INDEX), 16).unwrap();
    let entry = index.frame(2).unwrap().unwrap();
    let offset = entry.record_offset;
    index
        .verify_record(&mut Cursor::new(&capture), &entry)
        .unwrap();

    let mut unavailable = Unavailable {
        inner: Cursor::new(capture.clone()),
        from: offset,
    };
    let error = index.verify_record(&mut unavailable, &entry).unwrap_err();
    assert_eq!((error.code.as_str(), error.field), ("io", "record_sha256"));

    let short = &capture[..offset as usize + 10];
    let error = index
        .verify_record(&mut Cursor::new(short), &entry)
        .unwrap_err();
    assert_eq!(
        (error.code.as_str(), error.field),
        ("truncated", "record_sha256")
    );

    let mut changed = capture.clone();
    changed[offset as usize + 9] ^= 1;
    let error = index
        .verify_record(&mut Cursor::new(&changed), &entry)
        .unwrap_err();
    assert_eq!(
        (error.code.as_str(), error.field),
        ("source_mismatch", "record_sha256")
    );

    // An entry no index holds: its record runs past the source.
    let mut forged = entry.clone();
    forged.record_length = u32::MAX;
    let error = index
        .verify_record(&mut Cursor::new(&capture), &forged)
        .unwrap_err();
    assert_eq!(
        (error.code.as_str(), error.field),
        ("invalid_index", "range_index_record_extent")
    );
}

/// Inspection prints at most the packet entries it is given; a range holding
/// more is refused before any is read. A range reaching past the last frame
/// holds only the frames that exist.
#[test]
fn inspection_prints_at_most_its_packet_entries() {
    let root = scratch!("range-inspect-bound");
    three_packets(&root);
    let run = std::fs::read_dir(root.join("three/runs"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let mut index = RangeIndex::open(&run.join(RANGE_INDEX), 16).unwrap();
    let packets = |json: pcap_evidence_core::json::Json| {
        pcap_evidence_testkit::json::document(json.encode())
            .array_at("packets")
            .len()
    };
    assert_eq!(packets(index.json(Some((1, 3)), 3).unwrap()), 3);
    assert_eq!(packets(index.json(Some((2, u64::MAX)), 2).unwrap()), 2);
    assert_eq!(packets(index.json(Some((3, 1)), 0).unwrap()), 0);
    assert_eq!(packets(index.json(None, 0).unwrap()), 0);
    let error = index.json(Some((1, 3)), 2).err().unwrap();
    assert_eq!(
        (error.code.as_str(), error.field),
        ("limit_exceeded", "range_index_packet_entries")
    );
}

#[test]
fn verification_binds_the_supplied_record_to_its_indexed_frame() {
    let root = scratch!("range-entry-binding");
    let capture = pcap(&[udp((A, 1), (B, 2), b"a"), udp((A, 1), (B, 2), b"b")]);
    let indexed = run(&root, "records", &capture, &config("v1")).unwrap();
    let mut index = RangeIndex::open(&indexed.built.directory.join(RANGE_INDEX), 16).unwrap();
    let first = index.frame(1).unwrap().unwrap();
    let second = index.frame(2).unwrap().unwrap();
    let mut relabeled = second.clone();
    relabeled.frame = first.frame;
    let mut shifted = first.clone();
    shifted.data_offset += 1;
    let mut retimed = first.clone();
    retimed.timestamp = !retimed.timestamp;
    let mut substituted = first.clone();
    substituted.record_sha256 = second.record_sha256;

    for entry in [relabeled, shifted, retimed, substituted] {
        let mut source = Cursor::new(&capture);
        let error = index.verify_record(&mut source, &entry).unwrap_err();
        assert_eq!(
            (error.code.as_str(), error.field),
            ("invalid_index", "range_index_entry")
        );
        assert_eq!(source.position(), 0);
    }

    for entry in [first, second] {
        index
            .verify_record(&mut Cursor::new(&capture), &entry)
            .unwrap();
    }
}
