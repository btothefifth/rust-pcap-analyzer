use super::*;
use pcap_evidence_testkit::scratch::Scratch;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Fault {
    Item(usize),
    Refresh,
    BeforeSwap,
    AfterSwap,
}

impl Native {
    /// One injection, shared by clones of this handle only.
    pub(crate) fn fail_item(&self, index: usize) {
        *self.fault.lock().unwrap() = Some(Fault::Item(index));
    }

    pub(crate) fn delay_refresh(&self) {
        *self.fault.lock().unwrap() = Some(Fault::Refresh);
    }

    pub(super) fn take_fault(&self, requested: Fault) -> bool {
        let mut fault = self.fault.lock().unwrap();
        if *fault != Some(requested) {
            return false;
        }
        *fault = None;
        true
    }
}

const A: Digest = [1; 32];
const B: Digest = [2; 32];
const C: Digest = [3; 32];

fn open(root: &Path) -> Native {
    Native::open(
        root,
        Limits {
            max_documents: 8,
            max_document_bytes: 128,
            max_projection_bytes: 2048,
            max_indices: 4,
            max_shards: 4,
            max_members: 8,
            ..Default::default()
        },
    )
    .unwrap()
}

fn docs() -> Documents {
    [
        (name(&A), r#"{"value":1}"#.into()),
        (name(&B), r#"{"value":2}"#.into()),
    ]
    .into()
}

fn prepare(db: &Native, id: Digest) {
    db.stage(id).unwrap();
    db.bulk(id, &docs())
        .unwrap()
        .into_iter()
        .collect::<Result<()>>()
        .unwrap();
    db.refresh(id).unwrap();
}

#[test]
fn immutable_objects_are_create_only_and_stay_in_their_namespace() {
    let root = Scratch::new("immutable");
    let db = open(&root);
    for key in ["", "/abs", "x//y", "x/../y", "x/.", "x\\y", "x/é"] {
        assert_eq!(db.create(key, b"bad").unwrap_err().field, "object_key");
        assert!(db.current(key).is_err());
    }
    assert_eq!(db.read("manifests/id").unwrap(), None);
    db.create("manifests/id", b"one").unwrap();
    let again = open(&root);
    again.create("manifests/id", b"one").unwrap();
    assert_eq!(
        again.create("manifests/id", b"two").unwrap_err().field,
        "object_conflict"
    );
    assert_eq!(db.read("manifests/id").unwrap().unwrap(), b"one");
    assert_eq!(
        db.create("too-big", &[0; 2049]).unwrap_err().code,
        ErrorCode::LimitExceeded
    );
    fs::write(root.join("objects/manifests/id"), [1; 2049]).unwrap();
    assert_eq!(
        db.read("manifests/id").unwrap_err().code,
        ErrorCode::LimitExceeded
    );
}

#[test]
fn replaced_values_never_restore_an_old_token_even_after_reopening() {
    let root = Scratch::new("generation");
    let db = open(&root);
    db.swap("marker", None, b"same").unwrap();
    db.swap("other", None, b"same").unwrap();
    let first = db.current("marker").unwrap().unwrap().0;
    assert_ne!(db.current("other").unwrap().unwrap().0, first);
    for i in 0..20 {
        let token = db.current("marker").unwrap().unwrap().0;
        db.swap(
            "marker",
            Some(&token),
            if i % 2 == 0 { b"next" } else { b"same" },
        )
        .unwrap();
    }
    let db = open(&root);
    let (latest, body) = db.current("marker").unwrap().unwrap();
    assert_eq!(body, b"same");
    assert_ne!(latest, first);
    for token in [None, Some(&first)] {
        assert_eq!(
            db.swap("marker", token, b"old").unwrap_err().field,
            "generation_conflict"
        );
    }
    assert_eq!(db.current("marker").unwrap().unwrap().0, latest);
}

#[test]
fn exactly_one_conditional_write_wins_from_the_same_generation() {
    use std::sync::Barrier;
    let root = Scratch::new("concurrent");
    let db = open(&root);
    db.swap("cursor", None, b"start").unwrap();
    let token = db.current("cursor").unwrap().unwrap().0;
    let gate = Barrier::new(4);
    let results = std::thread::scope(|scope| {
        let mut tasks = Vec::new();
        for n in 0..4u8 {
            let writer = open(&root);
            let expected = &token;
            let gate = &gate;
            tasks.push(scope.spawn(move || {
                gate.wait();
                writer.swap("cursor", Some(expected), &[n])
            }));
        }
        tasks
            .into_iter()
            .map(|t| t.join().unwrap())
            .collect::<Vec<_>>()
    });
    let bytes = db.current("cursor").unwrap().unwrap().1;
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert!(results[bytes[0] as usize].is_ok());
    for e in results.into_iter().filter_map(Result::err) {
        assert_eq!(e.field, "generation_conflict");
    }
}

#[test]
fn partial_bulk_is_retried_per_item_and_refresh_is_explicit_and_final() {
    let root = Scratch::new("bulk");
    let db = open(&root);
    db.stage(A).unwrap();
    db.fail_item(1);
    let results = db.bulk(A, &docs()).unwrap();
    assert!(results[0].is_ok());
    assert_eq!(results[1].as_ref().unwrap_err().field, "bulk_failed");
    let db = open(&root);
    db.stage(A).unwrap();
    let mut changed = docs();
    changed.insert(name(&A), "{}".into());
    let results = db.bulk(A, &changed).unwrap();
    assert_eq!(results[0].as_ref().unwrap_err().field, "document_conflict");
    assert!(results[1].is_ok());
    db.delay_refresh();
    assert!(db.refresh(A).is_err());
    assert_eq!(db.documents(A).unwrap_err().field, "index_not_refreshed");
    assert_eq!(
        db.update_alias(None, &[], &[A], B).unwrap_err().field,
        "index_not_refreshed"
    );
    assert!(db.read_alias().unwrap().is_none());
    let db = open(&root);
    prepare(&db, A);
    prepare(&db, A);
    assert_eq!(db.documents(A).unwrap(), docs());
    let more = [(name(&C), "{}".into())].into();
    assert_eq!(
        db.bulk(A, &more).unwrap()[0].as_ref().unwrap_err().field,
        "index_refreshed"
    );
    assert_eq!(open(&root).documents(A).unwrap(), docs());
}

#[test]
fn malformed_or_oversized_items_do_not_discard_good_items() {
    let root = Scratch::new("bad-items");
    let db = open(&root);
    db.stage(B).unwrap();
    let mut batch = docs();
    batch.insert(name(&B), "{}\n{}".into());
    batch.insert(name(&C), "x".repeat(129));
    batch.insert("not-an-id".into(), "{}".into());
    let results = db.bulk(B, &batch).unwrap();
    assert_eq!(results.len(), 4);
    assert!(results[0].is_ok());
    assert!(results[1..].iter().all(Result::is_err));
    db.refresh(B).unwrap();
    assert_eq!(
        db.documents(B).unwrap(),
        [(name(&A), docs()[&name(&A)].clone())].into()
    );
}

#[test]
fn removing_a_nonmember_or_stale_marker_fails_the_entire_request() {
    let root = Scratch::new("alias");
    let db = open(&root);
    for id in [A, B, C] {
        prepare(&db, id);
    }
    let start = db.update_alias(None, &[], &[A, B], A).unwrap();
    assert_eq!(
        db.update_alias(Some(&start), &[A, C], &[C], C)
            .unwrap_err()
            .field,
        "alias_conflict"
    );
    assert_eq!(open(&root).read_alias().unwrap().as_ref(), Some(&start));
    let middle = db.update_alias(Some(&start), &[B], &[C], B).unwrap();
    assert_eq!(middle.indices, [A, C].into());
    // A is still present, so the stale marker alone must veto this request.
    assert_eq!(
        db.update_alias(Some(&start), &[A], &[B], C)
            .unwrap_err()
            .field,
        "alias_conflict"
    );
    assert_eq!(db.read_alias().unwrap().unwrap(), middle);
}

#[test]
fn crash_on_either_side_of_the_link_exposes_one_complete_alias() {
    let root = Scratch::new("crash");
    let db = open(&root);
    for id in [A, B, C] {
        prepare(&db, id);
    }
    let old = db.update_alias(None, &[], &[A, B], A).unwrap();
    fs::write(
        root.join("visibility/.pcap-evidence-0-0.partial"),
        b"interrupted",
    )
    .unwrap();
    *db.fault.lock().unwrap() = Some(Fault::BeforeSwap);
    assert!(db.update_alias(Some(&old), &[A, B], &[C], C).is_err());
    assert_eq!(open(&root).read_alias().unwrap().as_ref(), Some(&old));
    *db.fault.lock().unwrap() = Some(Fault::AfterSwap);
    assert!(db.update_alias(Some(&old), &[A, B], &[C], C).is_err());
    let current = open(&root).read_alias().unwrap().unwrap();
    assert_eq!(current.sequence, 2);
    assert_eq!(current.manifest, C);
    assert_eq!(current.indices, [C].into());
}

#[test]
fn only_retired_projection_bytes_are_collected_and_a_partial_sweep_resumes() {
    let root = Scratch::new("cleanup");
    let db = open(&root);
    db.create("prepared/member", b"evidence").unwrap();
    for id in [A, B, C] {
        prepare(&db, id);
    }
    let old = db.update_alias(None, &[], &[A], A).unwrap();
    assert!(!db.remove_index(A, 0).unwrap());
    let path = root.join("indices").join(name(&A));
    fs::File::open(&path)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH)
        .unwrap();
    db.update_alias(Some(&old), &[A], &[B], B).unwrap();
    assert!(!db.remove_index(A, 60).unwrap());
    assert!(db.remove_index(A, 0).unwrap());
    assert!(!db.remove_index(A, 0).unwrap());
    assert_eq!(open(&root).alias_at(1).unwrap(), old);
    assert!(db.alias_at(0).is_err());
    assert!(db.alias_at(3).is_err());
    assert_eq!(db.indices().unwrap(), [B, C]);
    let dir = root.join("indices");
    let retired = dir.join(format!("retired-{}", name(&C)));
    fs::rename(dir.join(name(&C)), &retired).unwrap();
    let db = open(&root);
    assert!(db.documents(C).is_err());
    db.remove_index(C, 0).unwrap();
    assert!(!retired.exists());
    assert_eq!(db.indices().unwrap(), [B]);
    assert_eq!(db.documents(B).unwrap(), docs());
    assert_eq!(db.read("prepared/member").unwrap().unwrap(), b"evidence");
}

#[test]
fn changed_or_over_budget_generations_cannot_be_loaded() {
    let root = Scratch::new("corrupt");
    let db = open(&root);
    prepare(&db, A);
    db.update_alias(None, &[], &[A], B).unwrap();
    let mut tight = db.limits().clone();
    tight.max_document_bytes = 2;
    assert_eq!(
        Native::open(&root, tight)
            .unwrap()
            .documents(A)
            .unwrap_err()
            .code,
        ErrorCode::LimitExceeded
    );
    for dir in [root.join("indices").join(name(&A)), root.join("visibility")] {
        let slot = dir.join("g00000000000000000001");
        let mut bytes = fs::read(&slot).unwrap();
        bytes[0] ^= 1;
        fs::write(slot, bytes).unwrap();
    }
    assert_eq!(db.documents(A).unwrap_err().field, "generation_seal");
    assert_eq!(db.read_alias().unwrap_err().field, "generation_seal");
}

#[test]
fn competing_alias_publishers_never_combine_their_replacements() {
    let root = Scratch::new("competing-alias");
    let db = open(&root);
    for id in [A, B, C] {
        prepare(&db, id);
    }
    let first = db.update_alias(None, &[], &[A], A).unwrap();
    let gate = std::sync::Barrier::new(2);
    let publish = |next| {
        let applier = open(&root);
        gate.wait();
        applier.update_alias(Some(&first), &[A], &[next], next)
    };
    let results = std::thread::scope(|scope| {
        let a = scope.spawn(|| publish(B));
        let b = scope.spawn(|| publish(C));
        [a.join().unwrap(), b.join().unwrap()]
    });
    let marker = db.read_alias().unwrap().unwrap();
    assert_eq!(marker.sequence, 2);
    assert_eq!(marker.indices, [marker.manifest].into());
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    for result in results {
        match result {
            Ok(winner) => assert_eq!(winner, marker),
            Err(error) => assert_eq!(error.field, "alias_conflict"),
        }
    }
}

#[test]
fn a_lower_shard_limit_refuses_the_whole_alias_change() {
    let root = Scratch::new("shard-limit");
    let db = open(&root);
    for id in [A, B] {
        prepare(&db, id);
    }
    let old = db.update_alias(None, &[], &[A], A).unwrap();
    let mut limits = db.limits().clone();
    limits.max_shards = 1;
    let limited = Native::open(&root, limits).unwrap();
    assert_eq!(
        limited
            .update_alias(Some(&old), &[], &[B], B)
            .unwrap_err()
            .code,
        ErrorCode::LimitExceeded
    );
    assert_eq!(db.read_alias().unwrap().unwrap(), old);
}
