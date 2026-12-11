use super::*;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;

const HEADER: Digest = [0xaa; 32];

// Tokens deliberately have no ordering or Clone implementation.
struct Token(u64);

#[derive(Default)]
struct Fake {
    generation: Cell<u64>,
    cursor: RefCell<Option<Vec<u8>>>,
    data: RefCell<HashMap<Key, Vec<u8>>>,
    refuse: Cell<usize>,
    reads: Cell<usize>,
}

impl Store for Fake {
    type Token = Token;

    fn read_cursor(&self) -> Result<Option<(Token, Vec<u8>)>> {
        Ok(self
            .cursor
            .borrow()
            .as_ref()
            .map(|b| (Token(!self.generation.get()), b.clone())))
    }

    fn compare_and_swap(&self, expected: Option<&Token>, bytes: &[u8]) -> Result<bool> {
        assert!(bytes.len() <= MAX_RECORD_BYTES);
        if self.refuse.get() > 0 {
            self.refuse.set(self.refuse.get() - 1);
            return Ok(false);
        }
        if expected.map(|t| t.0)
            != self
                .cursor
                .borrow()
                .as_ref()
                .map(|_| !self.generation.get())
        {
            return Ok(false);
        }
        self.generation.set(self.generation.get() + 1);
        self.cursor.replace(Some(bytes.to_vec()));
        Ok(true)
    }

    fn read(&self, key: Key) -> Result<Vec<u8>> {
        self.reads.set(self.reads.get() + 1);
        self.data
            .borrow()
            .get(&key)
            .cloned()
            .ok_or_else(|| invalid("missing"))
    }

    fn create(&self, key: Key, bytes: &[u8]) -> Result<()> {
        assert!(bytes.len() <= MAX_RECORD_BYTES);
        let mut data = self.data.borrow_mut();
        if data.entry(key).or_insert_with(|| bytes.to_vec()) != bytes {
            return Err(invalid("history_conflict"));
        }
        Ok(())
    }
}

fn snapshot(store: &Fake) -> Snapshot<Token> {
    let s = load(store, HEADER).unwrap();
    assert_eq!(s.sequence(), store.generation.get());
    s
}

fn prepared<T>(s: &Snapshot<T>, repair: bool, status: Status) -> Prepared {
    let (revision, member, before) = if repair {
        let p = s.pending().unwrap();
        (p.revision, p.next_member, p.head)
    } else {
        (s.revision(), s.next_member(), s.head())
    };
    Prepared {
        header: HEADER,
        revision,
        predecessor: before.map(|h| h.checkpoint),
        entry: Entry {
            revision,
            member,
            status,
            receipt: [member as u8; 32],
            checkpoint: [(member as u8).wrapping_add((16 * revision) as u8); 32],
        },
    }
}

fn commit(store: &Fake, repair: bool, status: Status) {
    let s = snapshot(store);
    assert!(s.commit(store, prepared(&s, repair, status)).unwrap());
}

#[test]
fn only_cas_commits_and_a_retry_checks_every_binding() {
    let db = Fake::default();
    let s = snapshot(&db);
    let work = prepared(&s, false, Status::Committed);
    assert!(s.commit(&db, work).unwrap());
    assert!(!s.commit(&db, work).unwrap());
    let next = snapshot(&db);
    assert_eq!(next.lookup(&db, 1, 1).unwrap(), work.entry);
    assert!(next.commit(&db, work).is_err());
    assert!(load(&db, [0; 32]).is_err());
    let good = prepared(&next, false, Status::Committed);
    for bad in [
        Prepared {
            header: [0; 32],
            ..good
        },
        Prepared {
            predecessor: None,
            ..good
        },
        Prepared {
            revision: 2,
            ..good
        },
        Prepared {
            entry: Entry {
                member: 3,
                ..good.entry
            },
            ..good
        },
    ] {
        assert!(next.commit(&db, bad).is_err());
    }
    assert_eq!(snapshot(&db).sequence(), 1);
    db.cursor.borrow_mut().as_mut().unwrap()[9] ^= 1;
    assert!(load(&db, HEADER).is_err());
}

#[test]
fn page_precedes_cas_conflicts_stop_publication_and_lookups_do_not_scan() {
    let db = Fake::default();
    for _ in 0..PAGE_SIZE {
        commit(&db, false, Status::Committed);
    }
    let s = snapshot(&db);
    let work = prepared(&s, false, Status::Committed);
    let key = Key::Page(1, 1);
    db.refuse.set(1);
    assert!(!s.commit(&db, work).unwrap());
    let bytes = db.read(key).unwrap();
    assert!(snapshot(&db).lookup(&db, 1, PAGE_SIZE + 1).is_err());
    db.data.borrow_mut().get_mut(&key).unwrap()[0] ^= 1;
    assert!(s.commit(&db, work).is_err());
    db.data.borrow_mut().insert(key, bytes);
    assert!(s.commit(&db, work).unwrap());
    for _ in 0..PAGE_SIZE * 4 {
        commit(&db, false, Status::Committed);
    }
    let s = snapshot(&db);
    db.reads.set(0);
    assert_eq!(s.lookup(&db, 1, 1).unwrap().member, 1);
    assert_eq!(db.reads.get(), 2);
    db.data.borrow_mut().get_mut(&key).unwrap()[40] ^= 1;
    assert!(s.lookup(&db, 1, 1).is_err());
    assert_eq!(s.state.current.tail.len(), 0);
}

#[test]
fn repair_uses_fixed_target_under_sustained_ingest_then_switches_once() {
    let db = Fake::default();
    for member in 1..=5 {
        commit(
            &db,
            false,
            if member == 2 {
                Status::Gap
            } else {
                Status::Committed
            },
        );
    }
    let limits = RepairLimits {
        drain_members: 0,
        ..Default::default()
    };
    assert_eq!(
        snapshot(&db).begin_repair(&db, 2, limits).unwrap(),
        Start::Pending
    );
    for _ in 2..=5 {
        commit(&db, false, Status::Committed);
        commit(&db, true, Status::Committed);
    }
    let s = snapshot(&db);
    assert!(s.needs_fence());
    assert!(s.lookup(&db, 2, 2).is_err());
    assert_eq!(s.lookup(&db, 1, 2).unwrap().status, Status::Gap);
    assert!(s
        .commit(&db, prepared(&s, true, Status::Committed))
        .is_err());
    let stale = prepared(&s, false, Status::Committed);
    db.refuse.set(2);
    assert!(fence(&db, HEADER, 2).unwrap());
    assert!(snapshot(&db).switch(&db).is_err());
    assert!(snapshot(&db).commit(&db, stale).is_err());
    for _ in 0..4 {
        commit(&db, true, Status::Committed);
    }
    let ready = snapshot(&db);
    assert!(ready.fail(&db, Failure::MemberGone).is_err());
    db.refuse.set(1);
    assert!(!ready.switch(&db).unwrap());
    assert_eq!(snapshot(&db).revision(), 1);
    assert!(ready.switch(&db).unwrap());
    let current = snapshot(&db);
    assert!(!s.commit(&db, stale).unwrap());
    assert!(current.commit(&db, stale).is_err());
    assert_eq!(
        current.outcome(),
        Some(Outcome::Switched {
            revision: 2,
            before_fence: 4,
            lag: 4,
            failed_swaps: 2
        })
    );
    assert_eq!(current.lookup(&db, 2, 2).unwrap().status, Status::Committed);
    assert_eq!(current.lookup(&db, 1, 2).unwrap().status, Status::Gap);
    db.cursor.take();
    assert_eq!(
        historical(&db, HEADER, 1, 9).unwrap(),
        ready.head().unwrap()
    );
    assert!(historical(&db, HEADER, 1, 10).is_err());
}

#[test]
fn forks_inherit_full_pages_and_copy_only_the_prefix_of_a_rewritten_page() {
    let db = Fake::default();
    let first = PAGE_SIZE + 1;
    let second = PAGE_SIZE * 2 + 5;
    for member in 1..=PAGE_SIZE * 3 + 1 {
        commit(
            &db,
            false,
            if [first, second].contains(&member) {
                Status::Gap
            } else {
                Status::Committed
            },
        );
    }
    for (start, revision) in [(first, 2), (second, 3)] {
        let limits = RepairLimits {
            drain_members: 500,
            ..Default::default()
        };
        assert_eq!(
            snapshot(&db).begin_repair(&db, start, limits).unwrap(),
            Start::Pending
        );
        let s = snapshot(&db);
        assert_eq!(
            s.pending_lookup(&db, start - 1).unwrap(),
            s.pending().unwrap().head.unwrap()
        );
        assert!(fence(&db, HEADER, revision).unwrap());
        for m in start..s.next_member() {
            commit(
                &db,
                true,
                if m == second && revision == 2 {
                    Status::Gap
                } else {
                    Status::Committed
                },
            );
        }
        assert!(snapshot(&db).switch(&db).unwrap());
    }
    let s = snapshot(&db);
    assert_eq!(s.lookup(&db, 3, 1).unwrap().revision, 1);
    assert_eq!(s.lookup(&db, 3, first).unwrap().revision, 2);
    assert_eq!(s.lookup(&db, 3, second - 1).unwrap().revision, 2);
    assert_eq!(s.lookup(&db, 3, second).unwrap().revision, 3);
    assert_eq!(s.lookup(&db, 2, second).unwrap().status, Status::Gap);
    assert_eq!(s.lookup(&db, 2, 1).unwrap().revision, 1);
    assert!(!db.data.borrow().contains_key(&Key::Page(3, 2)));
}

#[test]
fn horizon_contention_and_failed_drain_leave_ingest_available() {
    let db = Fake::default();
    commit(&db, false, Status::Gap);
    let s = snapshot(&db);
    let mut limits = RepairLimits {
        horizon_members: 0,
        ..Default::default()
    };
    assert_eq!(
        s.begin_repair(&db, 1, limits).unwrap(),
        Start::LateMemberOutsideHorizon
    );
    assert_eq!(snapshot(&db).sequence(), 1);
    limits.horizon_members = 1;
    assert_eq!(s.begin_repair(&db, 1, limits).unwrap(), Start::Pending);
    db.refuse.set(limits.switch_attempts as usize);
    assert!(!fence(&db, HEADER, 2).unwrap());
    let failed = snapshot(&db);
    assert_eq!(
        failed.outcome(),
        Some(Outcome::RepairFailed {
            revision: 2,
            reason: Failure::FenceContention,
            failed_swaps: limits.switch_attempts
        })
    );
    assert_eq!(failed.begin_repair(&db, 1, limits).unwrap(), Start::Pending);
    assert!(fence(&db, HEADER, 3).unwrap());
    assert!(snapshot(&db).fail(&db, Failure::MemberGone).unwrap());
    assert_eq!(snapshot(&db).revision(), 1);
    assert!(snapshot(&db).pending().is_none());
    commit(&db, false, Status::Committed);
}

#[test]
fn projection_and_pinned_artifact_survive_switch() {
    struct Guard {
        recorded: Option<Holder>,
        pin: Option<Holder>,
        referenced: bool,
        deleted: bool,
    }
    impl Retention for Guard {
        fn pin(&self, _: Item) -> Result<Option<Holder>> {
            Ok(self.pin)
        }
        fn referenced(&self, _: Item) -> Result<bool> {
            Ok(self.referenced)
        }
        fn record_pinned(&mut self, _: Item, holder: Holder) -> Result<()> {
            self.recorded = Some(holder);
            Ok(())
        }
        fn delete(&mut self, _: Item) -> Result<()> {
            self.deleted = true;
            Ok(())
        }
    }
    let db = Fake::default();
    commit(&db, false, Status::Gap);
    snapshot(&db)
        .begin_repair(&db, 1, RepairLimits::default())
        .unwrap();
    assert!(fence(&db, HEADER, 2).unwrap());
    assert_eq!(
        snapshot(&db).json().encode(),
        include_str!("../../../tests/fixtures/schema_samples/chain-cursor.v1.json").trim_end()
    );
    commit(&db, true, Status::Committed);
    assert!(snapshot(&db).switch(&db).unwrap());
    let mut guard = Guard {
        recorded: None,
        pin: Some(Holder::UserSnapshot([7; 32])),
        referenced: false,
        deleted: false,
    };
    let item = Item::History(Key::Page(1, 1));
    let result = remove(&snapshot(&db), &mut guard, item).unwrap();
    assert_eq!(
        result,
        RetentionDecision::RetainedPinnedByCase(guard.recorded.unwrap())
    );
    assert_eq!(result.as_str(), "retained_pinned_by_case");
    guard.pin = Some(Holder::CaseRevision {
        case: [8; 32],
        revision: 4,
    });
    let artifact = Item::Artifact {
        revision: 1,
        digest: [1; 32],
    };
    remove(&snapshot(&db), &mut guard, artifact).unwrap();
    assert_eq!(guard.recorded, guard.pin);
    assert!(!guard.deleted);
    assert_eq!(historical(&db, HEADER, 1, 1).unwrap().status, Status::Gap);
    guard.pin = None;
    guard.referenced = true;
    assert_eq!(
        remove(&snapshot(&db), &mut guard, item).unwrap(),
        RetentionDecision::RetainedReferenced
    );
    guard.referenced = false;
    assert!(remove(
        &snapshot(&db),
        &mut guard,
        Item::History(Key::Revision(2, [0; 32]))
    )
    .is_err());
    assert!(!guard.deleted);
    assert_eq!(
        remove(&snapshot(&db), &mut guard, artifact).unwrap(),
        RetentionDecision::Removed
    );
    assert!(guard.deleted);
}

#[test]
fn racing_ingestion_cannot_unset_an_early_fence_decision() {
    let db = Fake::default();
    commit(&db, false, Status::Gap);
    commit(&db, false, Status::Committed);
    let limits = RepairLimits {
        drain_members: 1,
        switch_attempts: 1,
        ..Default::default()
    };
    snapshot(&db).begin_repair(&db, 1, limits).unwrap();
    commit(&db, true, Status::Committed);
    assert!(snapshot(&db).needs_fence());
    commit(&db, false, Status::Committed);
    assert!(snapshot(&db).needs_fence());
    db.refuse.set(1);
    assert!(!fence(&db, HEADER, 2).unwrap());
    assert!(snapshot(&db).pending().is_none());
}

#[test]
fn two_local_writers_racing_the_same_generation_have_one_winner() {
    use crate::chain::Local;
    use std::{sync::Barrier, thread};
    let root = pcap_evidence_testkit::scratch::Scratch::new("cursor-cas");
    let db = Local::new(&root, "capture-point", [9; 32]).unwrap();
    let start = Barrier::new(2);
    for sequence in 1..=2 {
        let s = load(&db, HEADER).unwrap();
        let work = prepared(&s, false, Status::Committed);
        let run = || {
            start.wait();
            s.commit(&db, work).unwrap()
        };
        thread::scope(|scope| {
            let first = scope.spawn(run);
            let second = scope.spawn(run);
            assert_ne!(first.join().unwrap(), second.join().unwrap());
        });
        let read = load(&db, HEADER).unwrap();
        assert_eq!(read.sequence(), sequence);
        assert_eq!(read.head(), Some(work.entry));
    }
}

#[test]
fn a_lost_repair_start_does_not_reserve_the_revision_for_its_gap() {
    let db = Fake::default();
    for _ in 0..=PAGE_SIZE {
        commit(&db, false, Status::Gap);
    }
    // The first attempt creates an immutable root inheriting page one, then
    // loses the cursor race. A different repair can still start in page one.
    db.refuse.set(1);
    let attempt = |member| {
        snapshot(&db)
            .begin_repair(&db, member, RepairLimits::default())
            .unwrap()
    };
    assert_eq!(attempt(PAGE_SIZE + 1), Start::Contended);
    assert_eq!(attempt(1), Start::Pending);
    assert_eq!(snapshot(&db).pending().unwrap().first, 1);
}
