use super::*;
use pcap_evidence_core::capture::{CaptureIter, ParseMode};
use pcap_evidence_index::{range::RangeWriter, sort::DiskBudget, ObjectIdentity};
use pcap_evidence_testkit::{
    capture::{Pcap, PcapNg},
    scratch::Scratch,
};

type Sources = BTreeMap<u32, PathBuf>;

fn fixture(dir: &Scratch, indexed: bool) -> (Bundle, Sources, Vec<u8>) {
    let frame = [0, 0xab, 0xcd, 1];
    let bytes = if indexed {
        PcapNg::new()
            .interface(1, 65535)
            .packet(0, 123, &frame)
            .bytes()
    } else {
        Pcap::new(1).packet(123, 0, &frame).bytes()
    };
    let path = dir.write("source", &bytes);
    let index = dir.join("ranges");
    let object = ObjectIdentity {
        store: "offline".into(),
        key: "test".into(),
        version: "v5".into(),
    };
    let mut writer = RangeWriter::create(&index, &DiskBudget::new(4096), 8).unwrap();
    let mut metadata = vec![];
    let mut references = References::new();
    for record in CaptureIter::new(&bytes, Default::default(), ParseMode::Strict).unwrap() {
        let record = record.unwrap();
        writer.record(&record).unwrap();
        if let Some((meta, packet)) = record.packet() {
            let s = Reference::Span(Span {
                object: indexed.then_some(object.clone()),
                source_sha256: hash(&bytes),
                frame: meta.frame,
                member: 0,
                record_offset: record.offset(),
                record_length: record.raw().len() as u32,
                record_sha256: hash(record.raw()),
                data_offset: meta.data_offset as u32,
                packet_offset: 1,
                length: 2,
                bytes_sha256: hash(&packet[1..3]),
            });
            references.insert(s.digest().unwrap(), s);
        } else {
            metadata.push((
                record.offset(),
                record.raw().len() as u32,
                hash(record.raw()),
            ));
        }
    }
    writer
        .finish(
            &object,
            bytes.len() as u64,
            &hash(&bytes),
            metadata.len() as u64 + 1,
        )
        .unwrap();
    let witnesses = references.keys().copied().collect::<Vec<_>>();
    let d = Reference::Derived(Derived {
        kind: Kind::Field,
        component: PRODUCER.into(),
        version: VERSION.into(),
        profile_sha256: [1; 32],
        inputs: witnesses.clone(),
        model: None,
        parameters: Default::default(),
        output_sha256: hash(&[0xab, 0xcd]),
    });
    let reference = d.digest().unwrap();
    references.insert(reference, d);
    let fields = vec![Field {
        name: "value".into(),
        role: "request".into(),
        value: J::Number(43981),
        reference,
        witnesses,
        address: None,
        address_reference: None,
    }];
    let bundle = Bundle {
        digest: hash(&bytes),
        references,
        fields,
        document: J::Null,
        ranges: [(0, index)].into(),
        metadata: [(1, metadata)].into(),
    };
    (bundle, [(0, path)].into(), bytes)
}

fn request(b: &Bundle, bases: &[&str]) -> String {
    J::object([
        ("bundle_sha256", name(&b.digest).into()),
        (
            "references",
            J::array([name(&b.fields[0].reference).into()]),
        ),
        ("bases", J::array(bases.iter().map(|s| J::from(*s)))),
    ])
    .encode()
}

fn source(b: &Bundle, s: &Sources) -> String {
    check(b, &request(b, &["source_records"]), s, 0, || {
        panic!("producer should not run")
    })
    .unwrap()
    .encode()
}

#[test]
fn record_hash_detects_timestamp_change_even_with_equal_witness_bytes() {
    let dir = Scratch::new("bundle-timestamp");
    let (b, s, mut bytes) = fixture(&dir, false);
    assert!(source(&b, &s).contains(r#""outcome":"verified""#));
    bytes[24] ^= 1;
    assert_eq!(&bytes[41..43], &[0xab, 0xcd]);
    dir.write("source", &bytes);
    let row = source(&b, &s);
    assert!(row.contains(r#""outcome":"contradicted""#));
    assert!(row.contains(r#""reason":"record_sha256""#));
    bytes[0] ^= 1;
    dir.write("source", &bytes);
    assert!(source(&b, &s).contains("interpreting_block_sha256"));
}

#[test]
fn original_index_checks_pcapng_section_interface_and_record() {
    let dir = Scratch::new("bundle-pcapng");
    let (mut b, s, bytes) = fixture(&dir, true);
    assert!(source(&b, &s).contains(r#""outcome":"verified""#));
    let missing = source(&b, &Sources::new());
    assert!(missing.contains(r#""outcome":"unavailable""#));
    assert!(missing.contains(r#""object_version":"v5""#));
    for (at, expected) in [
        (0, "section_block_sha256"),
        (b.metadata[&1][1].0 as usize, "interpreting_block_sha256"),
        (bytes.len() - 1, "record_sha256"),
    ] {
        let mut changed = bytes.clone();
        changed[at] ^= 1;
        dir.write("source", &changed);
        assert!(source(&b, &s).contains(expected));
        dir.write("source", &bytes[..at]);
        let short = source(&b, &s);
        assert!(short.contains(r#""reason":"source_truncated""#));
        assert!(short.contains(&format!(r#""field":"{expected}""#)));
    }
    dir.write("source", &bytes);
    assert!(source(&b, &[(0, dir.to_path_buf())].into()).contains(r#""reason":"source_read""#));
    b.ranges.clear();
    assert!(source(&b, &s).contains(r#""reason":"range_index""#));
    assert!(source(&b, &[(0, dir.join("missing"))].into()).contains(r#""object_version":"v5""#));
}

#[test]
fn selected_hash_is_checked_even_when_record_matches() {
    let dir = Scratch::new("bundle-subspan");
    let (mut b, s, _) = fixture(&dir, false);
    let id = b.fields[0].witnesses[0];
    let Reference::Span(mut span) = b.references[&id].clone() else {
        panic!()
    };
    span.bytes_sha256 = [5; 32];
    let changed = Reference::Span(span);
    let id = changed.digest().unwrap();
    b.references.insert(id, changed);
    let req = J::object([
        ("bundle_sha256", name(&b.digest).into()),
        ("references", J::array([name(&id).into()])),
        ("bases", J::array(["source_records".into()])),
    ])
    .encode();
    let out = check(&b, &req, &s, 0, || panic!()).unwrap().encode();
    assert!(out.contains(r#""reason":"bytes_sha256""#));
}

fn assertion(b: &Bundle, v: J, status: &str) -> J {
    J::object([
        ("reference", name(&b.fields[0].reference).into()),
        ("asserted_value", v),
        ("asserted_status", status.into()),
    ])
}

#[test]
fn claim_values_are_typed_and_unavailable_basis_stays_unavailable() {
    let dir = Scratch::new("bundle-claim");
    let (b, _, _) = fixture(&dir, false);
    let req = J::object([
        ("bundle_sha256", name(&b.digest).into()),
        (
            "claims",
            J::array([
                assertion(&b, 43981u32.into(), "observed"),
                assertion(&b, "43981".into(), "observed"),
                assertion(&b, 43981u32.into(), "conflicting"),
                assertion(&b, 43982u32.into(), "observed"),
            ]),
        ),
        (
            "bases",
            J::array([
                "stored_bundle".into(),
                "source_records".into(),
                "reproduced_derivation".into(),
            ]),
        ),
    ])
    .encode();
    let mut calls = 0;
    let out = check(&b, &req, &Sources::new(), 11, || {
        calls += 1;
        Ok(vec![b.clone()])
    })
    .unwrap()
    .encode();
    assert_eq!(calls, 1);
    let result = Receipt::parse(&out).unwrap();
    assert_eq!(result.array_len("results").unwrap(), 12);
    for (i, reason) in [
        "match",
        "asserted_value",
        "asserted_status",
        "asserted_value",
    ]
    .iter()
    .enumerate()
    {
        for (j, expected) in [*reason, "source_read", *reason].iter().enumerate() {
            let key = format!("results.{}", i * 3 + j);
            assert_eq!(result.raw(&format!("{key}.claim")).unwrap(), i.to_string());
            assert_eq!(result.string(&format!("{key}.reason")).unwrap(), *expected);
        }
    }
}

#[test]
fn producer_replay_uses_binding_and_output_independently() {
    let dir = Scratch::new("bundle-replay");
    let (b, s, _) = fixture(&dir, false);
    let req = request(&b, &["reproduced_derivation"]);
    let id = b.fields[0].reference;
    let mut fresh = b.clone();
    let Reference::Derived(mut d) = fresh.references.remove(&id).unwrap() else {
        panic!()
    };
    d.output_sha256 = [3; 32];
    let changed = Reference::Derived(d);
    fresh.references.insert(changed.digest().unwrap(), changed);
    let out = check(&b, &req, &s, 2, || Ok(vec![fresh])).unwrap().encode();
    assert!(out.contains(r#""reason":"output_sha256""#));
    let missing = check(&b, &req, &s, 2, || Err(bad("producer_input")))
        .unwrap()
        .encode();
    assert!(missing.contains(r#""outcome":"unavailable""#));
    let err = check(&b, &req, &s, (64 << 20) + 1, || panic!()).unwrap_err();
    assert_eq!(err.field, "producer_input_bytes");
}

#[test]
fn default_is_stored_only_and_malformed_requests_fail_without_rows() {
    let dir = Scratch::new("bundle-request");
    let (b, s, _) = fixture(&dir, false);
    let req = format!("{{ \"bundle_sha256\" : \"{}\" }}\n", name(&b.digest));
    assert_eq!(requested_bundle(&req).unwrap(), b.digest);
    let out = check(&b, &req, &Sources::new(), 0, || panic!())
        .unwrap()
        .encode();
    assert_eq!(out.matches("stored_bundle").count(), b.references.len());
    for invalid in [
        r#""claims":["free text"]"#,
        r#""references":["not-a-digest"]"#,
        r#""bases":["other"]"#,
        r#""references":[],"references":[]"#,
        r#""source":"unexpected""#,
    ] {
        let request = format!(r#"{{"bundle_sha256":"{}",{invalid}}}"#, name(&b.digest));
        assert!(check(&b, &request, &s, 0, || panic!()).is_err());
    }
    let wrong = req.replace(&name(&b.digest), &name(&[0; 32]));
    assert_eq!(
        check(&b, &wrong, &s, 0, || panic!()).unwrap_err().field,
        "bundle_sha256"
    );
}
