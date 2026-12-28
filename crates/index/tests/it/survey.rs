//! What a declaration has to say about a file, read from the file itself.
use crate::support::*;
use pcap_evidence_core::capture::ParseMode;
use pcap_evidence_core::{sha256, ErrorCode};
use pcap_evidence_index::survey::survey;
use pcap_evidence_index::{IndexConfig, ObjectIdentity, Result};
use pcap_evidence_testkit::capture::PcapNg;
use pcap_evidence_testkit::json::{self, Value};
use pcap_evidence_testkit::{hex, scratch};
use std::fs;
use std::path::Path;

const STATISTICS: u32 = 5;

fn config() -> IndexConfig {
    IndexConfig::new(ObjectIdentity {
        store: String::new(),
        key: String::new(),
        version: String::new(),
    })
}

fn read(directory: &Path, bytes: &[u8], config: &IndexConfig) -> Result<Value> {
    let path = directory.join("capture");
    fs::write(&path, bytes).unwrap();
    Ok(json::document(survey(&path, config)?.encode().as_bytes()))
}

fn option(big: bool, code: u16, value: &[u8]) -> Vec<u8> {
    let short = |v: u16| {
        if big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    };
    let mut out = [short(code), short(value.len() as u16)].concat();
    out.extend_from_slice(value);
    out.resize(out.len().div_ceil(4) * 4, 0);
    out
}

/// A statistics block of one interface with the given counters.
fn statistics(big: bool, interface: u32, counters: &[(u16, u64)]) -> Vec<u8> {
    let mut body = if big {
        interface.to_be_bytes().to_vec()
    } else {
        interface.to_le_bytes().to_vec()
    };
    body.extend_from_slice(&[0; 8]);
    for (code, value) in counters {
        let value = if big {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        };
        body.extend(option(big, *code, &value));
    }
    body.extend_from_slice(&[0; 4]);
    body
}

fn named(big: bool, name: &[u8]) -> Vec<u8> {
    [option(big, 2, name), vec![0; 4]].concat()
}

#[test]
fn a_classic_capture_has_one_interface_without_a_name() {
    let root = scratch!("survey-classic");
    let bytes = pcap(&connection((A, 40_000), (B, 80), 7, 2));
    let found = read(&root, &bytes, &config()).unwrap();
    assert_eq!(found.str_at("schema"), "pcap-evidence.capture-survey.v1");
    assert_eq!(found.str_at("format"), "pcap");
    assert_eq!(found.dec_at("bytes"), bytes.len() as u64);
    assert_eq!(found.str_at("sha256"), hex::encode(&sha256::digest(&bytes)));
    let [interface] = found.array_at("interfaces") else {
        panic!("{found:?}");
    };
    assert_eq!(interface.dec_at("packets"), found.dec_at("packets"));
    assert!(found.dec_at("packets") > 2);
    assert!(interface.get("name").unwrap().is_null());
    assert!(interface.get("isb_ifdrop").unwrap().is_null());
}

#[test]
fn every_section_describes_its_own_interfaces() {
    for big in [false, true] {
        let root = scratch!("survey-sections");
        let start = if big {
            PcapNg::big_endian()
        } else {
            PcapNg::new()
        };
        let frame = [0x11; 80];
        let bytes = start
            .interface_with_options(1, 60, &named(big, b"eth0"))
            .interface(101, 0)
            // Counters go on from file to file, so only the last ones matter.
            .block(STATISTICS, &statistics(big, 0, &[(4, 3), (5, 1), (7, 9)]))
            .packet(0, 5_000_000, &frame)
            .packet(1, 3_000_000, &frame)
            .block(STATISTICS, &statistics(big, 0, &[(4, 7), (5, 2)]))
            .section()
            .interface_with_options(1, 0, &named(big, b"eth0"))
            .simple_packet(80, &frame)
            .bytes();
        let found = read(&root, &bytes, &config()).unwrap();
        assert_eq!(found.str_at("format"), "pcapng");
        assert_eq!(found.dec_at("packets"), 3);
        assert_eq!(found.dec_at("packets_cut_by_snaplen"), 1);
        assert_eq!(found.dec_at("packets_without_timestamp"), 1);
        assert_eq!(found.dec_at("first_timestamp_ns"), 3_000_000_000);
        assert_eq!(found.dec_at("last_timestamp_ns"), 5_000_000_000);
        let interfaces = found.array_at("interfaces");
        let at = |i: usize| {
            let row = &interfaces[i];
            (
                row.u64_at("section"),
                row.u64_at("interface"),
                row.u64_at("link_type"),
                row.dec_at("packets"),
            )
        };
        assert_eq!(interfaces.len(), 3);
        assert_eq!(
            [at(0), at(1), at(2)],
            [(0, 0, 1, 1), (0, 1, 101, 1), (1, 0, 1, 1)]
        );
        assert_eq!(interfaces[0].str_at("name"), "eth0");
        assert!(interfaces[1].get("name").unwrap().is_null());
        assert_eq!(interfaces[0].dec_at("isb_ifrecv"), 7);
        assert_eq!(interfaces[0].dec_at("isb_ifdrop"), 2);
        assert!(interfaces[0].get("isb_osdrop").unwrap().is_null());
        assert!(interfaces[2].get("isb_ifdrop").unwrap().is_null());
        assert_eq!(found.str_at("schema"), "pcap-evidence.capture-survey.v1");
    }
}

#[test]
fn the_recorder_says_when_it_ran_in_the_units_of_its_interface() {
    // Two words, the high one first, whatever the order of the bytes.
    let words = |ticks: u64| ticks.rotate_left(32);
    for (big, start) in [(false, PcapNg::new()), (true, PcapNg::big_endian())] {
        let time = |ticks| if big { ticks } else { words(ticks) };
        let root = scratch!("survey-ran");
        let block = |times: &[(u16, u64)]| statistics(big, 0, times);
        let (begun, ended) = (1_700_000_000_000_001, 1_700_000_060_000_000);
        let milliseconds = [option(big, 9, &[3]), vec![0; 4]].concat();
        let bytes = start
            .interface(1, 0)
            .block(STATISTICS, &block(&[(2, time(begun)), (3, time(ended))]))
            .section()
            .interface_with_options(1, 0, &milliseconds)
            .block(STATISTICS, &block(&[(3, time(1_700_000_061_000))]))
            .bytes();
        let found = read(&root, &bytes, &config()).unwrap();
        let [first, second] = found.array_at("interfaces") else {
            panic!("{found:?}");
        };
        assert_eq!(found.str_at("schema"), "pcap-evidence.capture-survey.v2");
        assert_eq!(first.dec_at("isb_starttime_ns"), begun * 1000);
        assert_eq!(first.dec_at("isb_endtime_ns"), ended * 1000);
        assert!(second.get("isb_starttime_ns").is_none());
        assert_eq!(second.dec_at("isb_endtime_ns"), 1_700_000_061_000_000_000);
        if !big {
            let sample = include_str!("../fixtures/schema_samples/capture-survey.v2.json");
            assert_eq!(found.to_string(), json::document(sample).to_string());
        }
    }
}

#[test]
fn a_file_that_no_declaration_can_describe_is_refused() {
    let root = scratch!("survey-refused");
    let whole = pcap(&connection((A, 40_000), (B, 80), 7, 2));
    let cut = read(&root, &whole[..whole.len() - 1], &config()).unwrap_err();
    assert_eq!(cut.code, ErrorCode::Truncated);

    let nameless = |name: &[u8]| {
        PcapNg::new()
            .interface_with_options(1, 0, &named(false, name))
            .bytes()
    };
    assert!(read(&root, &nameless(b"eth\xff"), &config()).is_err());
    let twice = [option(false, 2, b"a"), option(false, 2, b"b"), vec![0; 4]].concat();
    let twice = PcapNg::new().interface_with_options(1, 0, &twice).bytes();
    assert!(read(&root, &twice, &config()).is_err());

    let mut small = config();
    small.max_source_bytes = whole.len() as u64 - 1;
    assert!(read(&root, &whole, &small).is_err());
    small = config();
    small.max_metadata_records = 1;
    let two = PcapNg::new().interface(1, 0).interface(1, 0).bytes();
    assert!(read(&root, &two, &small).is_err());

    // A file that has no packets yet is still a file of the recorder.
    let empty = read(&root, &PcapNg::new().interface(1, 0).bytes(), &config()).unwrap();
    assert_eq!(empty.dec_at("packets"), 0);
    assert!(empty.get("first_timestamp_ns").unwrap().is_null());
    assert_eq!(config().parse_mode, ParseMode::Strict);
}
