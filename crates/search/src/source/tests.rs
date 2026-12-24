use super::*;
use pcap_evidence_export::{
    export_session, retrieval_plan,
    selection::{Options, Selection},
    source::audit,
    writer::Format,
    Limits as ExportLimits,
};
use pcap_evidence_index::build::SESSIONS;
use pcap_evidence_testkit::{
    json,
    scratch::Scratch,
    tiny_capture::{capture, tcp},
};
use std::fs;

const MAX: u64 = 64 << 10;
fn objects(root: &Path) -> Objects {
    Objects::open(
        root,
        Limits {
            max_source_bytes: MAX,
            max_document_bytes: 64 << 10,
            max_projection_bytes: 128 << 10,
            ..Limits::default()
        },
    )
    .unwrap()
}

fn object(version: &str) -> ObjectIdentity {
    ObjectIdentity {
        store: "cold".into(),
        key: "a/b".into(),
        version: version.into(),
    }
}

#[test]
fn exact_versions_delete_markers_and_conditional_reads() {
    let root = Scratch::new("versioned");
    let source = objects(&root);
    let path = root.write("immutable", b"123456789");
    for version in ["", "null", "  ", &"v".repeat(1025)] {
        assert_eq!(
            source
                .import(&object(version), &path, None)
                .unwrap_err()
                .field,
            "object_version"
        );
        assert_eq!(
            source.locate(&object(version)).unwrap_err().field,
            "object_version"
        );
    }
    let id = object("v+1.=/");
    let binding = source.import(&id, &path, None).unwrap();
    assert_eq!(source.import(&id, &path, None).unwrap(), binding);
    assert_eq!(
        source.checksum(&id).unwrap(),
        Checksum {
            kind: "FULL_OBJECT_CRC32",
            value: "cbf43926".into()
        }
    );
    let mut bytes = vec![];
    assert_eq!(source.stream(&id, &mut bytes).unwrap(), binding);
    assert_eq!(bytes, b"123456789");
    let mut location = source.locate(&id).unwrap();
    let response = source.read(&location, 2..6).unwrap();
    assert_eq!(response.version, id.version);
    assert_eq!(response.validator, location.validator);
    assert_eq!(response.range, 2..6);
    assert_eq!(response.bytes, b"3456");
    assert_eq!(response.total, 9);
    assert!(source.read(&location, 3..10).is_err());
    location.validator.push('x');
    assert_eq!(
        source.read(&location, 2..6).err().unwrap().field,
        "if_match"
    );
    source.delete_marker(&object("v2")).unwrap();
    assert_eq!(
        source.locate(&object("v2")).unwrap_err().field,
        "delete_marker"
    );
    assert_eq!(
        source.locate(&object("v3")).unwrap_err().field,
        "missing_key"
    );
    assert_eq!(source.binding(&id).unwrap(), binding);
    let changed = root.write("different", b"923456789");
    let err = source.import(&id, &changed, None).unwrap_err();
    assert_eq!(
        (err.code, err.field),
        (ErrorCode::SourceMismatch, "object_version")
    );
    assert_eq!(source.binding(&id).unwrap(), binding);
    let small = Objects::open(
        &root,
        Limits {
            max_source_bytes: 8,
            ..Limits::default()
        },
    )
    .unwrap();
    assert_eq!(small.locate(&id).unwrap_err().field, "source_bytes");
    assert_eq!(
        small.import(&object("new"), &path, None).unwrap_err().field,
        "source_bytes"
    );
    assert_eq!(
        source.locate(&object("new")).unwrap_err().field,
        "missing_key"
    );
}

#[test]
fn damaged_records_fail_closed_even_on_reregistration() {
    for (dir, field) in [
        ("versions", "object_version_binding"),
        ("checksums", "object_checksum"),
    ] {
        let root = Scratch::new("source-bindings");
        let source = objects(&root);
        let id = object("1");
        let path = root.write("source", b"123");
        source.import(&id, &path, None).unwrap();
        let sealed = source
            .db
            .root()
            .join("objects")
            .join(dir)
            .join(name(&key(&id).unwrap()));
        let mut bytes = fs::read(&sealed).unwrap();
        bytes[0] ^= 1;
        fs::write(&sealed, bytes).unwrap();
        assert_eq!(source.binding(&id).unwrap_err().field, field);
        fs::remove_file(&sealed).unwrap();
        assert_eq!(source.import(&id, &path, None).unwrap_err().field, field);
        assert!(!sealed.exists());
    }
}

#[test]
fn migration_verifies_before_switch_composes_and_preserves_pinned_locations() {
    let root = Scratch::new("source-migrate");
    let source = objects(&root);
    let (original, first, second) = (object("original"), object("first"), object("second"));
    let point = Some("edge");
    let path = root.write("initial", b"abc");
    let binding = source.import(&original, &path, point).unwrap();
    let initial = source.locate(&original).unwrap();
    for bad in [b"ab".as_slice(), b"xyz"] {
        let path = root.write("failed", bad);
        assert_eq!(
            source.migrate(&original, &first, &path).unwrap_err().code,
            ErrorCode::SourceMismatch
        );
        assert_eq!(source.locate(&original).unwrap(), initial);
        assert!(source.locate(&first).is_err());
    }
    let path1 = root.write("first", b"abc");
    let pin = source.migrate(&original, &first, &path1).unwrap();
    assert_eq!(source.migrate(&original, &first, &path1).unwrap(), pin);
    let path2 = root.write("second", b"abc");
    assert_eq!(
        source.migrate(&first, &second, &path2).unwrap_err().field,
        "original_object"
    );
    let new = source.migrate(&original, &second, &path2).unwrap();
    let source = objects(&root);
    assert_eq!(source.locate(&original).unwrap(), new);
    assert_eq!(source.read(&pin, 0..3).unwrap().bytes, b"abc");
    assert_eq!(source.read(&initial, 0..3).unwrap().bytes, b"abc");
    assert_eq!(source.binding(&original).unwrap(), binding);
    assert_eq!(
        source.import(&second, &path2, point).unwrap_err().field,
        "original_object"
    );
    let row = source.locator_json(&original).unwrap().encode();
    assert!(!row.contains(root.to_str().unwrap()));
    let row = json::document(row);
    assert_eq!(row.str_at("destination.version"), "second");
    assert_eq!(row.str_at("original.version"), "original");
    assert_eq!(row.dec_at("bytes"), 3);
    assert_eq!(row.str_at("source_sha256"), name(&hash(b"abc")));
    let manifest = source
        .db
        .root()
        .join("objects/migrations")
        .join(row.str_at("migration_manifest_sha256"));
    fs::write(manifest, b"tampered").unwrap();
    assert_eq!(
        source.locate(&original).unwrap_err().field,
        "migration_manifest"
    );
}

fn config(id: &ObjectIdentity, point: Option<&str>) -> IndexConfig {
    let mut cfg = IndexConfig::new(id.clone());
    cfg.capture_point = point.map(str::to_owned);
    cfg.max_source_bytes = MAX;
    cfg.max_work_bytes = 2 << 20;
    cfg.max_sessions = 8;
    cfg.max_metadata_records = 16;
    cfg.sort_memory_bytes = 128 << 10;
    cfg
}

fn session(run: &Built) -> String {
    let rows = json::lines(fs::read(run.directory.join(SESSIONS)).unwrap());
    assert_eq!(rows.len(), 1);
    rows[0].str_at("identity").into()
}

fn export(
    selected: &Selection,
    source: &Objects,
    limits: &ExportLimits,
) -> Result<(Vec<u8>, String)> {
    let out = Scratch::new("source-export");
    let format = Format::PcapNg;
    let manifest = export_session(selected, source, &out, format, None, limits)?;
    Ok((fs::read(out.join(format.filename()))?, manifest.encode()))
}

#[test]
fn migration_preserves_lone_capture_receipt_session_and_export() {
    for point in [None, Some("declared")] {
        let root = Scratch::new("source-reindex");
        let db = objects(&root);
        let id = object("v1");
        let copy = ObjectIdentity {
            store: "new".into(),
            key: "newkey".into(),
            version: "v2".into(),
        };
        let mut bytes = capture(&[tcp(false, 100, 0, 0x18, b"abc")]);
        let path = root.write("capture", &bytes);
        let binding = db.import(&id, &path, point).unwrap();
        let mut cfg = config(&id, point);
        let index = root.join("index");
        let before = db.reindex(&index, &cfg).unwrap();
        let actual = fs::read(index.join("versions").join(name(&key(&id).unwrap()))).unwrap();
        assert_eq!(
            actual,
            db.db
                .read(&format!("versions/{}", name(&key(&id).unwrap())))
                .unwrap()
                .unwrap()
        );
        let sid = session(&before);
        let options = Options {
            sessions: vec![sid.clone()],
            ..Default::default()
        };
        let limits = ExportLimits {
            max_packets: 16,
            max_ranges: 16,
            max_bytes: MAX,
            max_metadata_records: 16,
            max_document_bytes: 1 << 20,
            ..Default::default()
        };
        let selected = Selection::single(&before.directory, &options, &limits).unwrap();
        let original_export = export(&selected, &db, &limits).unwrap();
        let destination = root.write("copy", &bytes);
        fs::remove_file(path).unwrap();
        db.migrate(&id, &copy, &destination).unwrap();
        let db = objects(&root);
        assert_eq!(export(&selected, &db, &limits).unwrap(), original_export);
        let plan = json::document(retrieval_plan(&selected, &db, &limits).unwrap().encode());
        let member = &plan.array_at("members")[0];
        assert_eq!(member.str_at("object.version"), "v1");
        assert_eq!(member.str_at("location.object.version"), "v2");
        let reused = db.reindex(&index, &cfg).unwrap();
        assert!(reused.reused);
        assert_eq!(reused.receipt, before.receipt);
        cfg.community_id_seed = 1;
        let after = db.reindex(&index, &cfg).unwrap();
        assert_ne!(after.directory, before.directory);
        assert_eq!(session(&after), sid);
        cfg.capture_point = if point.is_none() {
            Some("invented".into())
        } else {
            None
        };
        assert_eq!(
            db.reindex(&index, &cfg).err().unwrap().field,
            "capture_point"
        );
        assert_eq!(
            db.reindex(&index, &config(&copy, point))
                .err()
                .unwrap()
                .field,
            "original_object"
        );
        *bytes.last_mut().unwrap() ^= 1;
        fs::write(&destination, &bytes).unwrap();
        assert_eq!(
            export(&selected, &db, &limits).unwrap_err().code,
            ErrorCode::SourceMismatch
        );
        let db = objects(&root);
        assert!(db.quarantined(&id).unwrap());
        assert_eq!(
            db.registered_path(&id, point).unwrap_err().field,
            "source_quarantined"
        );
        *bytes.last_mut().unwrap() ^= 1;
        fs::write(&destination, &bytes).unwrap();
        audit(&db, &id, binding.bytes, binding.sha256, MAX).unwrap();
        assert_eq!(
            export(&selected, &db, &limits).unwrap_err().field,
            "source_quarantined"
        );
        // The damaged copy keeps its record. Another copy restores the source.
        let fresh = ObjectIdentity {
            version: "v3".into(),
            ..copy.clone()
        };
        let path = root.write("fresh", &bytes);
        db.migrate(&id, &fresh, &path).unwrap();
        assert!(!db.quarantined(&id).unwrap());
        assert!(db.quarantined(&copy).unwrap());
        assert_eq!(export(&selected, &db, &limits).unwrap(), original_export);
        db.migrate(&id, &copy, &destination).unwrap();
        assert_eq!(
            export(&selected, &db, &limits).unwrap_err().field,
            "source_quarantined"
        );
    }
}

#[test]
fn unavailable_is_retryable_but_a_confirmed_truncation_quarantines_that_copy() {
    let root = Scratch::new("source-truncated");
    let db = objects(&root);
    let original = object("1");
    let copy = object("2");
    let bytes = vec![0x5a; (32 << 10) + 1];
    let path = root.write("initial", &bytes);
    let bound = db.import(&original, &path, None).unwrap();
    assert_eq!(bound.sha256, hash(&bytes));
    let mut received = Vec::new();
    db.stream(&original, &mut received).unwrap();
    assert_eq!(bytes, received);
    let path = root.write("copy", &bytes);
    let location = db.migrate(&original, &copy, &path).unwrap();
    fs::remove_file(&path).unwrap();
    assert!(db.read(&location, 1..5).is_err());
    assert!(!db.quarantined(&original).unwrap());
    fs::write(&path, &bytes[..3]).unwrap();
    let response = db.read(&location, 1..5).unwrap();
    assert_eq!(response.range, 1..3);
    assert_eq!(response.total, 3);
    assert_eq!(response.bytes, bytes[1..3]);
    assert!(db.quarantined(&original).unwrap());
    assert!(db.quarantined(&copy).unwrap());
    let path = root.write("fresh", &bytes);
    let location = db.migrate(&original, &object("3"), &path).unwrap();
    assert!(!db.quarantined(&original).unwrap());
    assert_eq!(db.read(&location, 1..5).unwrap().bytes, bytes[1..5]);
}

#[test]
fn reindex_under_new_profile_refuses_changed_source_before_publication() {
    let root = Scratch::new("source-refuse-change");
    let db = objects(&root);
    let id = object("immutable");
    let path = root.write("source", capture(&[tcp(false, 100, 0, 0x18, b"abc")]));
    let bound = db.import(&id, &path, None).unwrap();
    let mut cfg = config(&id, None);
    let index = root.join("index");
    db.reindex(&index, &cfg).unwrap();
    cfg.community_id_seed = 2;
    fs::write(path, capture(&[tcp(false, 100, 0, 0x18, b"xyz")])).unwrap();
    let err = db.reindex(&index, &cfg).err().unwrap();
    assert_eq!(
        (err.code, err.field),
        (ErrorCode::SourceMismatch, "object_version")
    );
    assert_eq!(db.binding(&id).unwrap(), bound);
    assert_eq!(fs::read_dir(index.join("runs")).unwrap().count(), 1);
    assert!(db.quarantined(&id).unwrap());
}

#[test]
fn competing_imports_commit_only_one_complete_version() {
    let root = Scratch::new("source-race");
    let db = objects(&root);
    let id = object("same-key");
    let a = root.write("a", b"first");
    let b = root.write("b", b"second");
    let barrier = std::sync::Barrier::new(2);
    let import = |path: &Path| {
        barrier.wait();
        db.import(&id, path, None)
    };
    let (one, two) = std::thread::scope(|scope| {
        let left = scope.spawn(|| import(&a));
        let right = scope.spawn(|| import(&b));
        (left.join().unwrap(), right.join().unwrap())
    });
    let (winner, loser, path) = match (one, two) {
        (Ok(bound), Err(error)) => (bound, error, a),
        (Err(error), Ok(bound)) => (bound, error, b),
        other => panic!("unexpected import results {other:?}"),
    };
    assert_eq!(
        (loser.code, loser.field),
        (ErrorCode::SourceMismatch, "object_version")
    );
    let reopened = objects(&root);
    assert_eq!(reopened.binding(&id).unwrap(), winner);
    assert_eq!(
        reopened.verified_path(&id, None).unwrap(),
        path.canonicalize().unwrap()
    );
}

#[test]
fn composite_uses_ordered_part_digests_and_never_replaces_the_full_binding() {
    let root = Scratch::new("source-composite");
    let db = objects(&root);
    let id = object("multipart");
    let mut bytes = b"abc".to_vec();
    bytes.extend([b'x'; 32769]);
    bytes.extend(b"yz");
    let path = root.write("multipart", &bytes);
    // Independent hashlib vector, including a part spanning the read buffer.
    let supplied = CompositeSha256 {
        part_lengths: vec![3, 32769, 2],
        sha256: pcap_evidence_core::hex::decode_array(
            "2adcfab506a537626d4777d45af997bfc7f6ab5e51a45b651dff5b1035c910f8",
        )
        .unwrap(),
    };
    let register =
        |parts: &CompositeSha256| db.import_with_composite(&id, &path, None, Some(parts));
    for lengths in [
        vec![],
        vec![0, 32774],
        vec![32773],
        vec![u64::MAX, 1],
        vec![1; 10001],
    ] {
        let bad = CompositeSha256 {
            part_lengths: lengths,
            ..supplied.clone()
        };
        assert_eq!(register(&bad).unwrap_err().field, "checksum_parts");
    }
    let mut wrong = supplied.clone();
    wrong.sha256 = hash(&bytes);
    assert_eq!(register(&wrong).unwrap_err().field, "composite_sha256");
    let mut reordered = supplied.clone();
    reordered.part_lengths.reverse();
    assert_eq!(register(&reordered).unwrap_err().field, "composite_sha256");
    assert_eq!(db.binding(&id).unwrap_err().field, "missing_key");
    let binding = register(&supplied).unwrap();
    assert_eq!(binding.sha256, hash(&bytes));
    assert_ne!(binding.sha256, supplied.sha256);
    assert_eq!(register(&supplied).unwrap(), binding);
    assert_eq!(
        db.import(&id, &path, None).unwrap_err().field,
        "object_checksum"
    );
    let db = objects(&root);
    assert_eq!(db.composite(&id).unwrap(), Some(supplied));
    assert_eq!(db.checksum(&id).unwrap().kind, "FULL_OBJECT_CRC32");
    let copy = root.write("copy", &bytes);
    db.migrate(&id, &object("destination"), &copy).unwrap();
    let mut received = Vec::new();
    assert_eq!(db.stream(&id, &mut received).unwrap(), binding);
    assert_eq!(received, bytes);
    bytes[100] ^= 1;
    fs::write(copy, bytes).unwrap();
    assert_eq!(
        db.verified_path(&id, None).unwrap_err().field,
        "object_version"
    );
    assert!(db.quarantined(&id).unwrap());
}
