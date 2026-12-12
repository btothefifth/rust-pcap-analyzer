//! Exercise published captures and the manifest commit marker through the
//! public single-run selector, local store and export path.
use pcap_evidence_core::{
    capture::{CaptureIter, ParseMode},
    time::{Resolution, Timestamp},
    Error, ErrorCode, Result,
};
use pcap_evidence_export::{
    export_session,
    selection::{Options, Selection},
    source::{audit, Local, Store},
    writer::Format,
    Limits,
};
use pcap_evidence_index::{build, build::SESSIONS, IndexConfig, ObjectIdentity};
use pcap_evidence_testkit::{
    capture::{Pcap, PcapNg},
    json::{self, Value},
    packet::{Ethernet, Ipv4, Udp, ETHERTYPE_IPV4},
    scratch,
    scratch::Scratch,
    sha256,
};
use std::{fs, path::PathBuf};

const SOURCE_LIMIT: u64 = 64 << 10;

fn limits() -> Limits {
    Limits {
        max_packets: 16,
        max_ranges: 32,
        max_bytes: SOURCE_LIMIT,
        max_metadata_records: 16,
        max_document_bytes: 1 << 20,
        ..Limits::default()
    }
}

fn packet(port: u16) -> Vec<u8> {
    let (a, b) = ([10, 0, 0, 1], [10, 0, 0, 2]);
    let d = Udp::new(port, 9).datagram_ipv4(a, b, b"payload");
    Ethernet::new(ETHERTYPE_IPV4).frame(&Ipv4::new(a, b, 17).packet(&d))
}

struct Run {
    root: Scratch,
    source: PathBuf,
    directory: PathBuf,
    object: ObjectIdentity,
    ids: Vec<String>,
    store: Local,
}

impl Run {
    fn index(bytes: &[u8]) -> Self {
        let root = scratch!("export-formats");
        let source = root.write("capture", bytes);
        let object = ObjectIdentity {
            store: "local".into(),
            key: "capture".into(),
            version: "v1".into(),
        };
        let mut cfg = IndexConfig::new(object.clone());
        cfg.max_source_bytes = SOURCE_LIMIT;
        cfg.max_work_bytes = 2 << 20;
        cfg.max_sessions = 8;
        cfg.max_metadata_records = 16;
        cfg.sort_memory_bytes = 128 << 10;
        let directory = build(&source, &root, &cfg).unwrap().directory;
        let rows = json::lines(fs::read(directory.join(SESSIONS)).unwrap());
        let ids = rows.iter().map(|r| r.str_at("identity").into()).collect();
        let mut store = Local::new(&root);
        store.original(&object, &source).unwrap();
        Self {
            root,
            source,
            directory,
            object,
            ids,
            store,
        }
    }

    fn export(&self, rows: &[usize], format: Format) -> Result<(Vec<u8>, Value)> {
        let options = Options {
            sessions: rows.iter().map(|&i| self.ids[i].clone()).collect(),
            ..Default::default()
        };
        let selected = Selection::single(&self.directory, &options, &limits()).unwrap();
        let out = Scratch::under(self.root.path(), "published");
        let marker = export_session(&selected, &self.store, &out, format, None, &limits())
            .inspect_err(|_| assert_eq!(fs::read_dir(&out).unwrap().count(), 0))?;
        let bytes = fs::read(out.join(format.filename())).unwrap();
        let manifest = json::document(fs::read(out.join("manifest.json")).unwrap());
        assert_eq!(manifest, json::document(marker.encode()));
        assert_eq!(manifest.str_at("sha256"), sha256::hex(&bytes));
        assert_eq!(manifest.dec_at("bytes"), bytes.len() as u64);
        assert_eq!(manifest.str_at("verification"), "record_verified");
        assert_eq!(manifest.str_at("format"), format.name());
        Ok((bytes, manifest))
    }

    fn refused(&self, rows: &[usize], format: Format, field: &str) -> Error {
        let err = self.export(rows, format).unwrap_err();
        assert_eq!(err.field, field, "{err}");
        err
    }
}

fn packets(bytes: &[u8]) -> Vec<(u32, Timestamp, Vec<u8>)> {
    let bounds = pcap_evidence_core::Limits {
        max_input_bytes: SOURCE_LIMIT as usize,
        max_records: 32,
        ..Default::default()
    };
    CaptureIter::new(bytes, bounds, ParseMode::Strict)
        .unwrap()
        .filter_map(|record| {
            let record = record.unwrap();
            let (p, data) = record.packet()?;
            Some((p.link_type, p.timestamp.unwrap(), data.to_vec()))
        })
        .collect()
}

#[test]
fn simple_packet_blocks_report_every_selected_missing_time_without_publication() {
    let (a, b) = (packet(1), packet(2));
    let bytes = PcapNg::new()
        .interface(1, 0)
        .simple_packet(a.len() as u32, &a)
        .packet(0, 50, &a)
        .simple_packet(b.len() as u32, &b)
        .simple_packet(a.len() as u32, &a)
        .bytes();
    let run = Run::index(&bytes);
    for format in [Format::PcapNg, Format::Microseconds, Format::Nanoseconds] {
        let err = run.refused(&[0], format, "timestamp_absent");
        assert_eq!(err.code, ErrorCode::InvalidTimestamp);
        assert_eq!(err.detail, "0:1,0:4");
    }
    assert!(!run.store.quarantined(&run.object).unwrap());
}

#[test]
fn classic_preserves_original_length_and_refuses_any_rounding() {
    let frame = packet(1);
    let original = frame.len() as u32 + 8;
    let input = PcapNg::big_endian()
        .interface_with_resolution(1, 65535, 9)
        .enhanced_packet(0, 3_000_007_001, original, &frame)
        .bytes();
    let run = Run::index(&input);
    let error = run.refused(&[0], Format::Microseconds, "classic_timestamp");
    assert_eq!(error.code, ErrorCode::InexactTimestamp);
    assert_eq!(error.offset, 1);
    let (exported, _) = run.export(&[0], Format::Nanoseconds).unwrap();
    assert_eq!(
        exported,
        Pcap::new(1)
            .nanosecond()
            .record(3, 7001, original, &frame)
            .bytes()
    );

    let input = PcapNg::new()
        .interface_with_resolution(1, 65535, 9)
        .enhanced_packet(0, 3_000_007_000, original, &frame)
        .bytes();
    let run = Run::index(&input);
    let (exported, _) = run.export(&[0], Format::Microseconds).unwrap();
    assert_eq!(
        exported,
        Pcap::new(1).record(3, 7, original, &frame).bytes()
    );
}

#[test]
fn pcapng_preserves_a_binary_clock_and_negative_offset_that_classic_cannot_encode() {
    let mut options = vec![9, 0, 1, 0, 0x8a, 0, 0, 0, 14, 0, 8, 0];
    options.extend_from_slice(&(-1i64).to_le_bytes());
    options.extend_from_slice(&[0; 4]);
    let frame = packet(1);
    // A fractional nanosecond, a negative second and one second past u32.
    for (ticks, code) in [
        (1025, ErrorCode::InexactTimestamp),
        (0, ErrorCode::InvalidTimestamp),
        (
            (u64::from(u32::MAX) + 2) * 1024,
            ErrorCode::InvalidTimestamp,
        ),
    ] {
        let input = PcapNg::new()
            .interface_with_options(1, 65535, &options)
            .packet(0, ticks, &frame)
            .bytes();
        let run = Run::index(&input);
        let err = run.refused(&[0], Format::Nanoseconds, "classic_timestamp");
        assert_eq!(err.code, code);
        let (exported, _) = run.export(&[0], Format::PcapNg).unwrap();
        assert_eq!(
            packets(&exported),
            [(
                1,
                Timestamp {
                    ticks,
                    resolution: Resolution::Binary(10),
                    offset_seconds: -1
                },
                frame.clone()
            )]
        );
    }
}

#[test]
fn classic_requires_a_single_link_type_across_the_selection() {
    let frame = packet(1);
    let input = PcapNg::new()
        .interface(1, 65535)
        .interface(101, 65535)
        .packet(0, 5, &frame)
        .packet(1, 10, &frame[14..])
        .bytes();
    let run = Run::index(&input);
    for format in [Format::Microseconds, Format::Nanoseconds] {
        run.refused(&[0, 1], format, "classic_link_types");
    }
    let (exported, manifest) = run.export(&[1, 0], Format::PcapNg).unwrap();
    assert_eq!(packets(&exported), packets(&input));
    assert_eq!(manifest.u64_at("packets[0].origin.interface"), 0);
    assert_eq!(manifest.u64_at("packets[1].origin.interface"), 1);
    let (only_raw, _) = run.export(&[1], Format::Microseconds).unwrap();
    assert_eq!(only_raw, Pcap::new(101).packet(0, 10, &frame[14..]).bytes());
}

#[test]
fn section_options_interface_clock_and_record_time_are_checked_only_for_the_selected_section() {
    let frame = packet(1);
    let mut input = PcapNg::new()
        .interface(1, 65535)
        .packet(0, 1, &frame)
        .bytes();
    let section = input.len();
    let mut second = PcapNg::new()
        .interface_with_resolution(1, 65535, 9)
        .packet(0, 2001, &frame)
        .bytes();
    // Add a four-byte SHB comment and opt_endofopt before the trailing length.
    second.splice(24..24, *b"\x01\0\x04\0test\0\0\0\0");
    second[4..8].copy_from_slice(&40u32.to_le_bytes());
    second[36..40].copy_from_slice(&40u32.to_le_bytes());
    input.extend(second);
    let idb = section + 40;
    let epb = idb + 32;
    assert_eq!(input[idb + 20], 9);
    assert_eq!(input[epb], 6);
    for (block, at, detail) in [
        (section, section + 28, "section_block_sha256"),
        (idb, idb + 20, "interpreting_block_sha256"),
        (epb, epb + 16, "record_sha256"),
    ] {
        let run = Run::index(&input);
        let mut changed = input.clone();
        changed[at] ^= 1;
        fs::write(&run.source, changed).unwrap();
        let (exported, manifest) = run.export(&[0], Format::PcapNg).unwrap();
        assert_eq!(packets(&exported), packets(&input)[..1]);
        assert_eq!(manifest.u64_at("packets[0].origin.section"), 0);
        let error = run.refused(&[1], Format::PcapNg, "source_mismatch");
        assert_eq!(error.code, ErrorCode::SourceMismatch);
        assert_eq!(error.offset, block as u64);
        assert_eq!(error.detail, detail);
        assert!(run.store.quarantined(&run.object).unwrap());
        run.refused(&[0], Format::PcapNg, "source_quarantined");
    }
}

#[test]
fn only_a_full_audit_detects_changed_bytes_outside_the_selected_records() {
    let input = Pcap::new(1)
        .packet(1, 0, &packet(1))
        .packet(2, 0, &packet(2))
        .bytes();
    let run = Run::index(&input);
    let length = input.len() as u64;
    let expected = sha256::digest(&input);
    let check = || audit(&run.store, &run.object, length, expected, SOURCE_LIMIT);
    check().unwrap();
    let mut changed = input.clone();
    *changed.last_mut().unwrap() ^= 1;
    fs::write(&run.source, changed).unwrap();
    let (bytes, _) = run.export(&[0], Format::Microseconds).unwrap();
    assert_eq!(bytes, Pcap::new(1).packet(1, 0, &packet(1)).bytes());
    assert!(!run.store.quarantined(&run.object).unwrap());
    let error = check().unwrap_err();
    assert_eq!(error.field, "source_mismatch");
    assert_eq!(error.detail, "source_sha256");
    assert!(run.store.quarantined(&run.object).unwrap());
    fs::write(&run.source, input).unwrap();
    check().unwrap();
    run.refused(&[0], Format::Microseconds, "source_quarantined");
}
