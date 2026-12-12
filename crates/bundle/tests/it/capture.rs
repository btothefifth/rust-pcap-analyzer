use pcap_evidence_bundle::{
    capture,
    reference::{Kind, Reference},
    verify,
};
use pcap_evidence_core::{
    capture::{CaptureIter, ParseMode},
    hex,
    json::Json,
    sha256,
};
use pcap_evidence_testkit::json;
use std::path::PathBuf;

const FC23: &[u8] = include_bytes!("../../../../fixtures/semantics/modbus_fc23_split.pcap");

fn frame(n: u64) -> usize {
    CaptureIter::new(FC23, Default::default(), ParseMode::Strict)
        .unwrap()
        .map(Result::unwrap)
        .find(|r| r.packet().is_some_and(|(m, _)| m.frame == n))
        .unwrap()
        .offset() as usize
}

#[test]
fn request_writes_have_their_own_address_while_response_words_depend_on_the_pair() {
    let bundles = capture(FC23, None, false).unwrap();
    let bundle = &bundles[0];
    let doc = json::document(bundle.json().encode());
    let pair = hex::decode_array(doc.str_at("pairing.reference")).unwrap();
    let start = |name: &str| {
        bundle
            .fields()
            .iter()
            .find(|f| f.name == name)
            .unwrap()
            .reference
    };
    let words = bundle
        .fields()
        .iter()
        .filter(|f| f.name == "register_u16")
        .collect::<Vec<_>>();
    assert_eq!(words.len(), 3);
    for (i, (value, address)) in [(0x9abc, 7), (0x1234, 0xabcd), (0x5678, 0xabce)]
        .into_iter()
        .enumerate()
    {
        let f = words[i];
        assert_eq!(f.value, Json::Number(value));
        assert_eq!(f.address, Some(address));
        let Reference::Derived(d) = &bundle.references()[&f.address_reference.unwrap()] else {
            panic!()
        };
        assert_eq!(d.kind, Kind::Address);
        assert_eq!(
            d.inputs,
            if i == 0 {
                vec![start("write_start_zero_based")]
            } else {
                vec![start("read_start_zero_based"), pair]
            }
        );
    }
    let orphan = [&FC23[..frame(4)], &FC23[frame(6)..]].concat();
    let bundles = capture(&orphan, None, false).unwrap();
    let doc = json::document(bundles[0].json().encode());
    assert_eq!(doc.str_at("pairing.status"), "unpaired");
    let mut count = 0;
    for f in bundles[0]
        .fields()
        .iter()
        .filter(|f| f.name == "register_u16")
    {
        count += 1;
        assert!(f.address.is_none() && f.address_reference.is_none());
    }
    assert_eq!(count, 2);
}

#[test]
fn a_snapped_tail_is_neither_a_decoded_response_nor_a_missing_tcp_interval() {
    let mut raw = FC23[..FC23.len() - 1].to_vec();
    let at = frame(7) + 8;
    let cap = u32::from_le_bytes(raw[at..at + 4].try_into().unwrap());
    raw[at..at + 4].copy_from_slice(&(cap - 1).to_le_bytes());
    let bundles = capture(&raw, None, false).unwrap();
    let doc = json::document(bundles[0].json().encode());
    assert!(doc
        .array_at("observations")
        .iter()
        .any(|r| r.str_at("status") == "truncated"));
    assert!(doc
        .array_at("undecoded")
        .iter()
        .any(|r| r.str_at("reason") == "truncated_capture_record"));
    assert!(!bundles[0].fields().iter().any(|f| f.role == "response"));
}

#[test]
fn every_fixture_witness_resolves_to_bytes_and_each_derivation_replays() {
    for file in [
        "modbus_fc23_split",
        "dnp3_split_valid",
        "dnp3_split_gap",
        "dnp3_split_conflict",
    ] {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join(format!("../../fixtures/semantics/{file}.pcap"));
        let raw = std::fs::read(&path).unwrap();
        let bundles = capture(&raw, None, true).unwrap();
        let b = &bundles[0];
        let mut derived = 0;
        for r in b.references().values() {
            match r {
                Reference::Span(s) => {
                    let at = s.record_offset as usize;
                    let record = &raw[at..at + s.record_length as usize];
                    assert_eq!(sha256::digest(record), s.record_sha256);
                    let start = (s.data_offset + s.packet_offset) as usize;
                    assert_eq!(
                        sha256::digest(&record[start..start + s.length as usize]),
                        s.bytes_sha256
                    );
                }
                Reference::Derived(_) => derived += 1,
            }
        }
        let req = Json::object([
            ("bundle_sha256", hex::encode(&b.digest()).into()),
            (
                "bases",
                Json::array(["source_records".into(), "reproduced_derivation".into()]),
            ),
        ]);
        let result = verify::check(
            b,
            &req.encode(),
            &[(0, path)].into(),
            raw.len() as u64,
            || capture(&raw, None, true),
        )
        .unwrap();
        let doc = json::document(result.encode());
        let rows = doc.array_at("results");
        assert_eq!(rows.len(), 2 * b.references().len());
        assert_eq!(
            rows.iter()
                .filter(|r| r.str_at("outcome") == "verified")
                .count(),
            b.references().len() + derived
        );
        for row in rows.iter().filter(|r| r.str_at("outcome") != "verified") {
            assert_eq!(row.str_at("basis"), "reproduced_derivation");
            assert_eq!(row.str_at("reason"), "no_derivation");
        }
    }
}
