//! Preserve the same TCP bytes and sequence space across a rotation. Only a
//! declared gap should prevent pairing a complete FC23 request and response.
use pcap_evidence_bundle::{
    reference::{Kind, Reference},
    replay, verify, Bundle, Digest,
};
use pcap_evidence_core::{
    capture::{CaptureIter, ParseMode},
    hex,
    json::Json,
    sha256,
};
use pcap_evidence_export::{
    export_session,
    selection::{Options, Selection},
    source::Local,
    writer::Format,
    Limits,
};
use pcap_evidence_index::{
    build::{RANGE_INDEX, SESSIONS},
    chain::{
        declaration::{Declaration, Header, LogicalInterface, Mapping, Member},
        Chain,
    },
    IndexConfig, ObjectIdentity,
};
use pcap_evidence_testkit::{json, scratch};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

const FC23: &[u8] = include_bytes!("../../../../fixtures/semantics/modbus_fc23_split.pcap");
const SNAPSHOT: Digest = [9; 32];

struct Rotation {
    dest: PathBuf,
    indexes: BTreeMap<u32, PathBuf>,
    sources: BTreeMap<u32, PathBuf>,
}

impl Rotation {
    fn export(root: &Path, after: u64, gap: bool) -> Self {
        let split = CaptureIter::new(
            FC23,
            pcap_evidence_core::Limits {
                max_input_bytes: 1024,
                max_records: 8,
                ..Default::default()
            },
            ParseMode::Strict,
        )
        .unwrap()
        .map(Result::unwrap)
        .find(|r| r.packet().is_some_and(|(p, _)| p.frame == after + 1))
        .unwrap()
        .offset() as usize;
        let last = if gap { 3 } else { 2 };
        let header = Header {
            capture_point: "tap".into(),
            epoch: [1; 32],
            interfaces: vec![LogicalInterface {
                id: 12,
                link_type: 1,
                name: None,
            }],
            lines: vec![],
        };
        let members: Vec<_> = (1..=last)
            .map(|sequence| Member {
                sequence,
                object: ObjectIdentity {
                    store: "archive".into(),
                    key: "rotation".into(),
                    version: format!("v{sequence}"),
                },
                expected_sha256: None,
                mappings: vec![Mapping {
                    section: 0,
                    interface: 0,
                    logical: 12,
                }],
            })
            .collect();
        let mut config = IndexConfig::new(members[0].object.clone());
        config.max_source_bytes = 1024;
        config.max_sessions = 8;
        config.max_metadata_records = 8;
        config.max_work_bytes = 2 << 20;
        config.sort_memory_bytes = 128 << 10;
        let chain = Chain::open(root, Declaration { header, members }, config).unwrap();
        let mut store = Local::new(root);
        let mut sources = BTreeMap::new();
        let mut indexes = BTreeMap::new();
        for (n, data) in [
            (1, FC23[..split].to_vec()),
            (last, [&FC23[..24], &FC23[split..]].concat()),
        ] {
            if n == 3 {
                assert!(chain.prepare_gap(2, 1, 1).unwrap().commit().unwrap());
            }
            let object = &chain.declaration().members[n as usize - 1].object;
            let path = root.join(&object.version);
            fs::write(&path, data).unwrap();
            store.original(object, &path).unwrap();
            assert!(chain.prepare(n, &path).unwrap().commit().unwrap());
            sources.insert(n, path);
            indexes.insert(n, chain.resolve(1, n).unwrap().directory.join(RANGE_INDEX));
        }
        let rows = json::lines(
            fs::read(chain.resolve(1, last).unwrap().directory.join(SESSIONS)).unwrap(),
        );
        let session = rows.iter().find(|r| r.dec_at("frames.count") > 0).unwrap();
        let options = Options {
            sessions: vec![session.str_at("identity").to_owned()],
            with_predecessors: true,
            ..Default::default()
        };
        let limits = Limits {
            max_packets: 8,
            max_ranges: 16,
            max_bytes: 65536,
            max_document_bytes: 1 << 20,
            max_metadata_records: 8,
            ..Default::default()
        };
        let selection = Selection::chain(&chain, 1, None, &options, &limits).unwrap();
        let dest = root.join("export");
        fs::create_dir(&dest).unwrap();
        let manifest = export_session(
            &selection,
            &store,
            &dest,
            Format::PcapNg,
            Some(SNAPSHOT),
            &limits,
        )
        .unwrap();
        let doc = json::document(manifest.encode());
        assert_eq!(doc.array_at("packets").len(), 7);
        assert_eq!(
            doc.array_at("boundaries")
                .iter()
                .any(|b| b.str_at("reason") == "chain_gap"),
            gap
        );
        Self {
            dest,
            indexes,
            sources,
        }
    }

    fn bundles(&self) -> Vec<Bundle> {
        replay(&self.dest, &self.indexes, Some(SNAPSHOT), false).unwrap()
    }

    fn check(&self, b: &Bundle, id: Digest) -> json::Value {
        let req = Json::object([
            ("bundle_sha256", hex::encode(&b.digest()).into()),
            ("references", Json::array([hex::encode(&id).into()])),
            (
                "bases",
                Json::array([
                    "stored_bundle".into(),
                    "source_records".into(),
                    "reproduced_derivation".into(),
                ]),
            ),
        ]);
        let len = fs::metadata(self.dest.join(Format::PcapNg.filename()))
            .unwrap()
            .len();
        let result = verify::check(b, &req.encode(), &self.sources, len, || {
            replay(&self.dest, &self.indexes, Some(SNAPSHOT), false)
        })
        .unwrap();
        json::document(result.encode())
    }
}

#[test]
fn rotated_field_witnesses_are_original_records_and_bases_are_independent() {
    let root = scratch!("bundle-rotation");
    let mut run = Rotation::export(&root, 4, false);
    let bundles = run.bundles();
    assert_eq!(bundles.len(), 1);
    let b = &bundles[0];
    let field = b
        .fields()
        .iter()
        .find(|f| f.name == "read_start_zero_based")
        .unwrap();
    assert_eq!(field.value, Json::Number(0xabcd));
    let Reference::Derived(d) = &b.references()[&field.reference] else {
        panic!()
    };
    assert_eq!(d.kind, Kind::Field);
    assert_eq!(d.inputs, field.witnesses);
    assert_eq!(field.witnesses.len(), 2);
    for (id, (member, frame, byte)) in field.witnesses.iter().zip([(1, 4, 0xab), (2, 1, 0xcd)]) {
        let Reference::Span(s) = &b.references()[id] else {
            panic!()
        };
        assert_eq!((s.member, s.frame, s.length), (member, frame, 1));
        assert_eq!(s.object.as_ref().unwrap().version, format!("v{member}"));
        let bytes = fs::read(&run.sources[&member]).unwrap();
        assert_eq!(s.source_sha256, sha256::digest(&bytes));
        let start = s.record_offset as usize;
        let record = &bytes[start..start + s.record_length as usize];
        assert_eq!(s.record_sha256, sha256::digest(record));
        assert_eq!(record[(s.data_offset + s.packet_offset) as usize], byte);
        assert_eq!(s.bytes_sha256, sha256::digest(&[byte]));
    }
    let result = run.check(b, field.reference);
    assert_eq!(result.array_at("results").len(), 3);
    assert!(result
        .array_at("results")
        .iter()
        .all(|row| row.str_at("outcome") == "verified"));

    // Alter only the timestamp in the second original. The committed #8
    // export remains available as the input to a fresh producer replay.
    let path = &run.sources[&2];
    let mut bytes = fs::read(path).unwrap();
    bytes[24] ^= 1;
    fs::write(path, &bytes).unwrap();
    let result = run.check(b, field.reference);
    for row in result.array_at("results") {
        if row.str_at("basis") == "source_records" {
            assert_eq!(row.str_at("outcome"), "contradicted");
            assert_eq!(row.str_at("reason"), "record_sha256");
        } else {
            assert_eq!(row.str_at("outcome"), "verified");
        }
    }
    run.sources.remove(&2);
    let result = run.check(b, field.reference);
    let row = result
        .array_at("results")
        .iter()
        .find(|r| r.str_at("basis") == "source_records")
        .unwrap();
    assert_eq!(row.str_at("outcome"), "unavailable");
    assert_eq!(row.str_at("object_version"), "v2");
}

#[test]
fn chain_gap_explains_unpaired_request_while_ordinary_rotation_keeps_the_pair() {
    for gap in [false, true] {
        let root = scratch!("bundle-gap");
        let run = Rotation::export(&root, 5, gap);
        let bundles = run.bundles();
        let request = bundles
            .iter()
            .find(|b| b.fields().iter().any(|f| f.name == "read_start_zero_based"))
            .unwrap();
        let doc = json::document(request.json().encode());
        assert_eq!(
            doc.str_at("pairing.status"),
            if gap { "unpaired" } else { "paired" }
        );
        let boundaries = doc.array_at("pairing.boundaries");
        if gap {
            assert!(
                boundaries.iter().any(|v| v.as_str() == Some("chain_gap")),
                "{boundaries:?}"
            );
            for bundle in &bundles {
                assert!(!bundle
                    .fields()
                    .iter()
                    .any(|f| f.role == "response" && f.address.is_some()));
            }
        } else {
            assert!(boundaries.is_empty());
            assert!(request.fields().iter().any(|f| f.role == "response"
                && f.address == Some(0xabcd)
                && f.address_reference.is_some()));
        }
        let id = hex::decode_array(doc.str_at("pairing.reference")).unwrap();
        let Reference::Derived(pair) = &request.references()[&id] else {
            panic!()
        };
        assert_eq!(pair.kind, Kind::Pairing);
        assert_eq!(pair.parameters.values().any(|v| v == "chain_gap"), gap);
        let result = run.check(request, id);
        assert!(
            result
                .array_at("results")
                .iter()
                .all(|row| row.str_at("outcome") == "verified"),
            "{result}"
        );
    }
}

#[test]
fn a_gap_between_the_address_bytes_prevents_a_cross_member_field() {
    let root = scratch!("bundle-split-gap");
    let run = Rotation::export(&root, 4, true);
    let bundles = run.bundles();
    assert!(!bundles.is_empty());
    for bundle in bundles {
        assert!(!bundle
            .fields()
            .iter()
            .any(|f| f.name == "read_start_zero_based"));
        let mut members = bundle.references().values().filter_map(|r| match r {
            Reference::Span(s) => Some(s.member),
            Reference::Derived(_) => None,
        });
        let first = members.next().unwrap();
        assert!(members.all(|member| member == first));
        let doc = json::document(bundle.json().encode());
        assert_ne!(doc.str_at("pairing.status"), "paired");
    }
}
