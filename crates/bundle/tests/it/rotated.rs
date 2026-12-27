//! Follow the independent rotation oracle from session identity to the exact
//! member-local bytes. No replay-local frame number is an original coordinate.
use pcap_evidence_bundle::{
    mapped_replay,
    model::Maps,
    reference::{Kind, Reference},
    replay, verify, Bundle, Field,
};
use pcap_evidence_core::{hex, json::Json, sha256};
use pcap_evidence_export::{
    export_session, replay_session,
    selection::{Options, Selection},
    source::{Local, Store},
    writer::Format,
    Limits,
};
use pcap_evidence_index::{
    build::RANGE_INDEX,
    chain::{declaration::Declaration, Chain},
    IndexConfig, LedgerFull,
};
use pcap_evidence_testkit::{
    json::{self, Value},
    scratch,
};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Break {
    None,
    Gap(u32),
    Cut,
}

struct Run {
    dest: PathBuf,
    indexes: BTreeMap<u32, PathBuf>,
    sources: BTreeMap<u32, PathBuf>,
    store: Local,
    target: Value,
}

impl Run {
    fn export(root: &Path, fixture: &str, stop: Break) -> Self {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/rotated")
            .join(fixture);
        let expected = json::document(fs::read(dir.join("expected.json")).unwrap());
        let target = expected.at("sessions.target").clone();
        let declaration = Declaration::read(&dir.join("chain.json")).unwrap();
        let mut config = IndexConfig::new(declaration.members[0].object.clone());
        config.max_source_bytes = 4 << 10;
        config.max_work_bytes = 2 << 20;
        config.sort_memory_bytes = 128 << 10;
        config.max_metadata_records = 16;
        config.max_sessions = 16;
        if stop == Break::Cut {
            config.ledger_full = LedgerFull::Cut;
            config.max_sessions = 1;
        }
        let chain = Chain::open(root, declaration, config).unwrap();
        let mut store = Local::new(root);
        let mut sources = BTreeMap::new();
        let mut indexes = BTreeMap::new();
        for member in &chain.declaration().members {
            let n = member.sequence;
            if stop == Break::Gap(n) {
                assert!(chain.prepare_gap(n, 1, 1).unwrap().commit().unwrap());
                continue;
            }
            let path = dir.join(format!("{n}.pcap"));
            store.original(&member.object, &path).unwrap();
            assert!(chain.prepare(n, &path).unwrap().commit().unwrap());
            sources.insert(n, path);
            indexes.insert(n, chain.resolve(1, n).unwrap().directory.join(RANGE_INDEX));
        }
        let identity = if stop == Break::None {
            "identity"
        } else {
            "resume_identity"
        };
        let options = Options {
            sessions: vec![target.str_at(identity).to_owned()],
            with_predecessors: true,
            ..Default::default()
        };
        let limits = Limits {
            max_packets: 32,
            max_ranges: 64,
            max_bytes: 65536,
            max_document_bytes: 2 << 20,
            max_metadata_records: 16,
            ..Default::default()
        };
        let selection = Selection::chain(&chain, 1, None, &options, &limits).unwrap();
        let dest = root.join("export");
        fs::create_dir(&dest).unwrap();
        let manifest =
            export_session(&selection, &store, &dest, Format::PcapNg, None, &limits).unwrap();
        let doc = json::document(manifest.encode());
        let records = target
            .array_at("packets")
            .iter()
            .filter(|p| stop != Break::Gap(p.u64_at("member") as u32))
            .collect::<Vec<_>>();
        assert_eq!(doc.array_at("packets").len(), records.len());
        for (row, record) in doc.array_at("packets").iter().zip(records) {
            for key in [
                "member",
                "frame",
                "object",
                "source_sha256",
                "record_offset",
                "record_sha256",
                "data_offset",
                "section",
                "interface",
            ] {
                assert_eq!(row.at("origin").at(key), record.at(key), "{key}");
            }
        }
        if stop != Break::None {
            let replay = json::document(replay_session(&dest, None, &limits).unwrap().encode());
            let reason = if stop == Break::Cut {
                "cut_by_budget"
            } else {
                "chain_gap"
            };
            let markers = replay.array_at("applied_boundaries");
            let break_at = markers
                .iter()
                .find(|b| b.str_at("reason") == reason)
                .unwrap_or_else(|| panic!("missing {reason} in {markers:?}"));
            assert_eq!(break_at.str_at("kind"), "reconstruction-limiting");
            assert_eq!(break_at.str_at("missing_bytes"), "unknown");
            assert!(markers
                .iter()
                .any(|b| b.str_at("reason") == "midstream_start"));
            if fixture == "boundary" {
                assert!(markers.iter().any(|b| b.str_at("reason") == "session_link"));
            }
        }
        Self {
            dest,
            indexes,
            sources,
            store,
            target,
        }
    }

    fn bundles(&self) -> Vec<Bundle> {
        replay(&self.dest, &self.indexes, None, false).unwrap()
    }

    fn mapped(&self) -> Vec<Bundle> {
        let maps = Maps::parse(include_str!(
            "../fixtures/schema_samples/register-model.v2.json"
        ))
        .unwrap();
        mapped_replay(&self.dest, &self.indexes, None, false, &maps, "local").unwrap()
    }

    fn packet(&self, member: u64, frame: u64) -> &Value {
        self.target
            .array_at("packets")
            .iter()
            .find(|p| p.u64_at("member") == member && p.dec_at("frame") == frame)
            .unwrap()
    }

    fn check_bundle(&self, b: &Bundle) -> Value {
        let doc = json::document(b.json().encode());
        assert!(!doc.array_at("packets").is_empty());
        for packet in doc.array_at("packets") {
            let original = self.packet(packet.u64_at("member"), packet.dec_at("frame"));
            assert_eq!(packet.at("unix_ns"), original.at("timestamp_ns"));
            let bytes = hex::decode(packet.str_at("hex")).unwrap();
            assert_eq!(
                hex::encode(&sha256::digest(&bytes)),
                original.str_at("packet_sha256")
            );
        }
        assert!(doc
            .array_at("fields")
            .iter()
            .all(|f| f.str_at("status") == "observed"));
        let observations = doc.array_at("observations");
        assert!(!observations.is_empty());
        assert!(observations
            .iter()
            .all(|a| a.str_at("status") == "observed" && !a.array_at("witnesses").is_empty()));
        doc
    }

    fn check_field(&self, b: &Bundle, expected: &Value) {
        let field = b
            .fields()
            .iter()
            .find(|f| {
                f.role == expected.str_at("role")
                    && f.name == expected.str_at("name")
                    && f.value == Json::Number(expected.u64_at("value"))
            })
            .unwrap_or_else(|| panic!("no field matching {expected}"));
        let Reference::Derived(recipe) = &b.references()[&field.reference] else {
            panic!()
        };
        assert_eq!(recipe.kind, Kind::Field);
        assert_eq!(recipe.inputs, field.witnesses);
        let spans = expected.array_at("spans");
        assert_eq!(field.witnesses.len(), spans.len());
        for (id, want) in field.witnesses.iter().zip(spans) {
            let Reference::Span(s) = &b.references()[id] else {
                panic!()
            };
            assert_eq!(u64::from(s.member), want.u64_at("member"));
            assert_eq!(s.frame, want.dec_at("frame"));
            let p = self.packet(u64::from(s.member), s.frame);
            let object = s.object.as_ref().unwrap();
            assert_eq!(&json::document(object.json().encode()), p.at("object"));
            assert_eq!(hex::encode(&s.source_sha256), p.str_at("source_sha256"));
            assert_eq!(s.record_offset, p.dec_at("record_offset"));
            assert_eq!(u64::from(s.record_length), p.u64_at("record_length"));
            assert_eq!(hex::encode(&s.record_sha256), p.str_at("record_sha256"));
            assert_eq!(u64::from(s.data_offset), p.u64_at("data_offset"));
            assert_eq!(u64::from(s.packet_offset), want.u64_at("packet_offset"));
            assert_eq!(u64::from(s.length), want.u64_at("length"));
            let loc = self.store.locate(object).unwrap();
            let start = s.record_offset + u64::from(s.data_offset + s.packet_offset);
            let bytes = self
                .store
                .read(&loc, start..start + u64::from(s.length))
                .unwrap()
                .bytes;
            assert_eq!(hex::encode(&bytes), want.str_at("hex"));
            assert_eq!(sha256::digest(&bytes), s.bytes_sha256);
            assert_eq!(hex::encode(&s.bytes_sha256), want.str_at("bytes_sha256"));
        }
    }

    fn check_claims(&self, b: &Bundle, field: &Field) {
        let reference = hex::encode(&field.reference);
        let bases = ["stored_bundle", "source_records", "reproduced_derivation"];
        let request = Json::object([
            ("bundle_sha256", hex::encode(&b.digest()).into()),
            (
                "claims",
                Json::array([0xabcd, 0xdead].map(|n| {
                    Json::object([
                        ("reference", reference.as_str().into()),
                        ("asserted_value", Json::Number(n)),
                        ("asserted_status", "observed".into()),
                    ])
                })),
            ),
            ("bases", Json::array(bases.map(Json::string))),
        ]);
        let size = fs::metadata(self.dest.join(Format::PcapNg.filename()))
            .unwrap()
            .len();
        let result = verify::check(b, &request.encode(), &self.sources, size, || {
            replay(&self.dest, &self.indexes, None, false)
        })
        .unwrap();
        let doc = json::document(result.encode());
        let rows = doc.array_at("results");
        assert_eq!(rows.len(), 6);
        for basis in bases {
            for (i, outcome, why) in [
                (0, "verified", "match"),
                (1, "contradicted", "asserted_value"),
            ] {
                let row = rows
                    .iter()
                    .find(|r| r.str_at("basis") == basis && r.u64_at("claim") == i)
                    .unwrap();
                assert_eq!(row.str_at("reference"), reference);
                assert_eq!(row.str_at("outcome"), outcome);
                assert_eq!(row.str_at("reason"), why);
            }
        }
    }
}

#[test]
fn fc23_crosses_objects_and_uses_the_paired_request_to_address_response_words() {
    let root = scratch!("rotated-fc23");
    let run = Run::export(&root, "modbus", Break::None);
    let bundles = run.bundles();
    let [b] = bundles.as_slice() else { panic!() };
    let doc = run.check_bundle(b);
    assert_eq!(doc.str_at("pairing.status"), "paired");
    assert!(doc.array_at("undecoded").is_empty());
    let expected = run.target.array_at("fields");
    assert_eq!(b.fields().len(), expected.len());
    for f in expected {
        run.check_field(b, f);
    }
    let address = b
        .fields()
        .iter()
        .find(|f| f.name == "read_start_zero_based")
        .unwrap();
    assert_eq!(address.value, Json::Number(0xabcd));
    assert_eq!(address.witnesses.len(), 2);
    run.check_claims(b, address);
    let register = b
        .fields()
        .iter()
        .find(|f| f.role == "response" && f.address == Some(0xabcd))
        .unwrap();
    assert_eq!(register.value, Json::Number(0x1234));
    assert_eq!(register.witnesses.len(), 2);
    let Reference::Derived(d) = &b.references()[&register.address_reference.unwrap()] else {
        panic!()
    };
    assert_eq!(d.kind, Kind::Address);
    let pairing = hex::decode_array(doc.str_at("pairing.reference")).unwrap();
    assert_eq!(d.inputs, [address.reference, pairing]);

    let mapped = run.mapped();
    let [overlay] = mapped.as_slice() else {
        panic!()
    };
    let model = run.check_bundle(overlay);
    assert_eq!(doc.at("fields"), model.at("fields"));
    assert!(doc.array_at("interpretations").is_empty());
    let rows = model.array_at("interpretations");
    assert_eq!(rows.len(), 2);
    for (name, role, address, raw, value) in [
        ("counter", "response", 0xabcd, "12345678", "305419896"),
        ("setpoint", "request", 7, "9abc", "19806/5"),
    ] {
        let row = rows.iter().find(|r| r.str_at("name") == name).unwrap();
        assert_eq!(row.str_at("status"), "interpreted");
        assert_eq!(row.str_at("role"), role);
        assert_eq!(row.u64_at("address"), address);
        assert_eq!(row.str_at("raw_bits"), raw);
        assert_eq!(row.str_at("value"), value);
        let words = b
            .fields()
            .iter()
            .filter(|f| f.role == role && f.name == "register_u16")
            .map(|f| Value::String(hex::encode(&f.reference)))
            .collect::<Vec<_>>();
        assert_eq!(row.array_at("field_references"), words);
    }
}

#[test]
fn dnp3_iin_bytes_resolve_to_the_original_objects_in_wire_order() {
    let root = scratch!("rotated-iin");
    let run = Run::export(&root, "dnp3", Break::None);
    let bundles = run.bundles();
    let [b] = bundles.as_slice() else { panic!() };
    run.check_bundle(b);
    let [iin] = run.target.array_at("fields") else {
        panic!()
    };
    assert_eq!(iin.str_at("name"), "iin");
    assert_eq!(iin.u64_at("value"), 0x0890);
    assert_eq!(iin.array_at("spans").len(), 2);
    run.check_field(b, iin);
}

fn isolated_side(run: &Run, b: &Bundle, role: &str, reason: &str, member: u64) {
    let doc = run.check_bundle(b);
    let expected = run
        .target
        .array_at("fields")
        .iter()
        .filter(|r| r.u64_at("transaction") == 42 && r.str_at("role") == role)
        .collect::<Vec<_>>();
    assert!(!expected.is_empty());
    assert_eq!(b.fields().len(), expected.len());
    for field in expected {
        run.check_field(b, field);
    }
    // The second request's split 0xdead is absent. Even a partial field or
    // an observation from the other side would contradict the boundary.
    assert!(doc
        .array_at("packets")
        .iter()
        .all(|p| p.u64_at("member") == member));
    assert!(doc
        .array_at("pairing.boundaries")
        .iter()
        .any(|r| r.as_str() == Some(reason)));
    let pairing = hex::decode_array(doc.str_at("pairing.reference")).unwrap();
    let Reference::Derived(pair) = &b.references()[&pairing] else {
        panic!()
    };
    assert_eq!(pair.kind, Kind::Pairing);
    assert!(pair.parameters.values().any(|v| v == reason));

    let [tail] = doc.array_at("undecoded") else {
        panic!("expected one incomplete request")
    };
    assert_eq!(tail.str_at("reason"), reason);
    let [index] = tail.array_at("ranges") else {
        panic!()
    };
    let range = &doc.array_at("observations")[index.as_u64().unwrap() as usize];
    assert_eq!(range.u64_at("direction"), 0);
    let id = hex::decode_array(tail.str_at("reference")).unwrap();
    let Reference::Derived(undecoded) = &b.references()[&id] else {
        panic!()
    };
    assert_eq!(undecoded.kind, Kind::Undecoded);
    assert_eq!(undecoded.parameters["reason"], reason);
    assert_eq!(
        undecoded.parameters["manifest"],
        pair.parameters["manifest"]
    );
    assert!(pair.inputs.contains(&id));
    assert_eq!(undecoded.inputs.len(), 1);
    let Reference::Span(bytes) = &b.references()[&undecoded.inputs[0]] else {
        panic!()
    };
    assert_eq!(u64::from(bytes.member), member);

    if role == "request" {
        assert_eq!(doc.str_at("pairing.status"), "unpaired");
        assert_eq!(
            doc.str_at("pairing.reason"),
            "response_may_lie_in_another_flow"
        );
        assert_eq!(range.dec_at("offset"), 19);
        assert_eq!(bytes.length, 9);
    } else {
        // The suffix has no MBAP header, so its message was never read whole. It
        // may belong to the missing request, and establishes neither a pair nor
        // an address.
        assert_eq!(doc.str_at("pairing.status"), "unpaired");
        assert_eq!(
            doc.str_at("pairing.reason"),
            "request_may_lie_in_transport_loss"
        );
        assert_eq!(range.dec_at("offset"), 0);
        assert_eq!(bytes.length, 10);
        assert!(b
            .fields()
            .iter()
            .all(|f| f.address.is_none() && f.address_reference.is_none()));
        let [row] = doc.array_at("interpretations") else {
            panic!()
        };
        assert_eq!(row.str_at("role"), "response");
        assert_eq!(row.str_at("status"), "unavailable");
        assert_eq!(row.str_at("reason"), "address_not_established");
        assert!(row.at("address").is_null());
        assert!(row.at("value").is_null());
    }
}

#[test]
fn missing_first_member_preserves_only_the_unanchored_tail_and_unaddressed_response() {
    let root = scratch!("rotated-missing");
    let run = Run::export(&root, "modbus", Break::Gap(1));
    let bundles = run.mapped();
    let [response] = bundles.as_slice() else {
        panic!()
    };
    isolated_side(&run, response, "response", "chain_gap", 2);
}

#[test]
fn contiguous_sequence_numbers_do_not_bridge_a_gap_or_a_budget_cut() {
    for (stop, reason) in [(Break::Gap(2), "chain_gap"), (Break::Cut, "cut_by_budget")] {
        let root = scratch!("rotated-boundary");
        let run = Run::export(&root, "boundary", stop);
        let bundles = run.mapped();
        assert_eq!(bundles.len(), 2);
        for (role, member) in [("request", 1), ("response", 3)] {
            let side = bundles
                .iter()
                .find(|b| b.fields().iter().any(|f| f.role == role))
                .unwrap();
            isolated_side(&run, side, role, reason, member);
        }
    }
}

/// The desktop passes the files of a long rotation in a list, which has no length limit of the
/// operating system.
#[test]
fn a_list_of_files_means_the_same_as_the_options() {
    let root = scratch!("rotated-list");
    let run = Run::export(&root, "modbus", Break::None);
    let call = |args: &[&str]| {
        let done = std::process::Command::new(env!("CARGO_BIN_EXE_pcap-bundle"))
            .args(["build", run.dest.to_str().unwrap(), "--export"])
            .args(args)
            .output()
            .unwrap();
        (done.status.success(), done.stdout, done.stderr)
    };
    let mut options = Vec::new();
    let mut rows = Vec::new();
    for (member, path) in &run.indexes {
        let path = path.to_str().unwrap();
        options.extend(["--index".to_owned(), member.to_string(), path.to_owned()]);
        rows.push(format!(r#"{{"index":"{path}","member":{member}}}"#));
    }
    let options = options.iter().map(String::as_str).collect::<Vec<_>>();
    let expected = call(&options);
    assert!(expected.0);

    let list = root.join("files.json");
    let list = list.to_str().unwrap();
    let write = |rows: &[String]| {
        fs::write(list, format!(r#"{{"files":[{}]}}"#, rows.join(","))).unwrap();
    };
    write(&rows);
    assert_eq!(call(&["--files", list]), expected);
    let twice = [&rows[..], &rows[..1]].concat();
    for bad in [
        &rows[1..],
        &twice[..],
        &["{}".to_owned()],
        &["1".to_owned()],
    ] {
        write(bad);
        assert!(!call(&["--files", list]).0, "{bad:?}");
    }
    write(&[rows[0].replace("index", "indexes")]);
    assert!(!call(&["--files", list]).0);
}
