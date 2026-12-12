use super::*;
use pcap_evidence_index::{
    build::{build, RANGE_INDEX},
    IndexConfig,
};
use pcap_evidence_testkit::scratch::Scratch;
use source::{Location, Response};
use std::cell::Cell;

const PCAP: &[u8] = include_bytes!("../../../../fixtures/semantics/modbus_fc23_split.pcap");
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    None,
    Short,
    Offset,
    WrongVersion,
    Timeout,
    Validator,
    Server,
    Length,
    Flip(usize),
}

struct Fake {
    fault: Cell<Fault>,
    quarantined: Cell<bool>,
    reads: Cell<usize>,
    bytes: Cell<usize>,
}
impl Fake {
    fn new() -> Self {
        Self {
            fault: Cell::new(Fault::None),
            quarantined: Cell::new(false),
            reads: Cell::new(0),
            bytes: Cell::new(0),
        }
    }
}

impl Store for Fake {
    fn locate(&self, original: &ObjectIdentity) -> Result<Location> {
        Ok(Location {
            object: original.clone(),
            validator: "fixed".into(),
        })
    }
    fn read(&self, loc: &Location, range: Range<u64>) -> Result<Response> {
        assert_eq!(loc.validator, "fixed");
        self.reads.set(self.reads.get() + 1);
        self.bytes
            .set(self.bytes.get() + (range.end - range.start) as usize);
        let mut response = Response {
            version: loc.object.version.clone(),
            validator: loc.validator.clone(),
            bytes: PCAP[range.start as usize..range.end as usize].to_vec(),
            total: PCAP.len() as u64,
            range,
        };
        match self.fault.get() {
            Fault::None => {}
            Fault::Short => {
                response.bytes.pop();
            }
            Fault::Offset => {
                response.range.start += 1;
                response.range.end += 1;
            }
            Fault::WrongVersion => response.version.push('x'),
            Fault::Timeout => return Err(std::io::Error::from(std::io::ErrorKind::TimedOut).into()),
            Fault::Validator => response.validator.push('x'),
            Fault::Server => return Err(std::io::Error::other("503").into()),
            Fault::Length => response.total -= 1,
            Fault::Flip(n) => {
                if response.range.contains(&(n as u64)) {
                    response.bytes[n - response.range.start as usize] ^= 1;
                }
            }
        }
        Ok(response)
    }
    fn quarantined(&self, _: &ObjectIdentity) -> Result<bool> {
        Ok(self.quarantined.get())
    }
    fn quarantine(&self, _: &ObjectIdentity, _: &Error) -> Result<()> {
        self.quarantined.set(true);
        Ok(())
    }
}

fn index(dir: &std::path::Path) -> RangeIndex {
    let file = dir.join("capture.pcap");
    std::fs::write(&file, PCAP).unwrap();
    let mut cfg = IndexConfig::new(ObjectIdentity {
        store: "local".into(),
        key: "one".into(),
        version: "v1".into(),
    });
    cfg.max_source_bytes = 4096;
    cfg.max_sessions = 4;
    cfg.max_work_bytes = 1 << 20;
    cfg.sort_memory_bytes = 192 << 10;
    let run = build(&file, dir, &cfg).unwrap();
    RangeIndex::open(&run.directory.join(RANGE_INDEX), 16).unwrap()
}

#[test]
fn transport_failures_do_not_quarantine_or_prevent_a_healthy_retry() {
    let root = Scratch::new("range-retry");
    let mut index = index(&root);
    let store = Fake::new();
    let plan = Plan::build(
        &store,
        1,
        &mut index,
        [1, 3],
        &Limits::default(),
        &mut Usage::default(),
    )
    .unwrap();
    for fault in [
        Fault::Short,
        Fault::Offset,
        Fault::WrongVersion,
        Fault::Timeout,
        Fault::Validator,
        Fault::Server,
    ] {
        store.fault.set(fault);
        let error = plan.fetch(&store).err().unwrap();
        assert_eq!(error.field, "source_read_failed", "{fault:?}");
        assert!(!store.quarantined.get());
        store.fault.set(Fault::None);
        assert_eq!(plan.fetch(&store).unwrap().len(), 2);
    }
}

#[test]
fn record_header_payload_and_total_length_contradictions_quarantine_the_version() {
    let root = Scratch::new("range-mismatch");
    let mut index = index(&root);
    for fault in [Fault::Flip(24), Fault::Flip(55), Fault::Length] {
        let store = Fake::new();
        let mut plan = |frame| {
            Plan::build(
                &store,
                1,
                &mut index,
                [frame],
                &Limits::default(),
                &mut Usage::default(),
            )
            .unwrap()
        };
        let selected = plan(1);
        let sibling = plan(2);
        store.fault.set(fault);
        let error = selected.fetch(&store).err().unwrap();
        assert_eq!(
            error.field,
            if fault == Fault::Length {
                "source_length_mismatch"
            } else {
                "source_mismatch"
            }
        );
        store.fault.set(Fault::None);
        assert_eq!(
            sibling.fetch(&store).err().unwrap().field,
            "source_quarantined"
        );
    }
}

#[test]
fn verified_ranges_leave_unread_bytes_for_the_separate_source_audit() {
    let root = Scratch::new("range-audit");
    let mut index = index(&root);
    let store = Fake::new();
    let plan = Plan::build(
        &store,
        1,
        &mut index,
        [1, 3],
        &Limits::default(),
        &mut Usage::default(),
    )
    .unwrap();
    store.fault.set(Fault::Flip(97));
    assert_eq!(plan.fetch(&store).unwrap().len(), 2);
    assert_eq!(store.reads.get(), 2);
    assert!(!store.quarantined.get());
    assert_eq!(
        source::audit(
            &store,
            index.object(),
            index.source_bytes(),
            index.source_sha256(),
            4096
        )
        .unwrap_err()
        .field,
        "source_mismatch"
    );
    assert!(store.quarantined.get());
}

#[test]
fn exact_range_packet_and_byte_limits_count_headers_and_coalesced_gaps() {
    let root = Scratch::new("range-limits");
    let mut index = index(&root);
    let store = Fake::new();
    let mut plan = |limits| {
        Plan::build(
            &store,
            1,
            &mut index,
            [1, 3],
            &limits,
            &mut Usage::default(),
        )
    };
    let exact = Limits {
        max_packets: 2,
        max_bytes: 164,
        max_ranges: 2,
        ..Default::default()
    };
    assert_eq!(plan(exact.clone()).unwrap().ranges, [0..94, 164..234]);
    for (limits, field) in [
        (
            Limits {
                max_packets: 1,
                ..exact.clone()
            },
            "export_packets",
        ),
        (
            Limits {
                max_ranges: 1,
                ..exact.clone()
            },
            "export_ranges",
        ),
        (
            Limits {
                max_bytes: 163,
                ..exact.clone()
            },
            "export_bytes",
        ),
        (
            Limits {
                coalesce_bytes: 70,
                max_bytes: 233,
                ..exact.clone()
            },
            "export_bytes",
        ),
    ] {
        assert_eq!(plan(limits).err().unwrap().field, field);
    }
    let mut measured = Usage::default();
    let joined = Plan::build(
        &store,
        1,
        &mut index,
        [1, 3],
        &Limits {
            max_ranges: 1,
            max_bytes: 234,
            coalesce_bytes: 70,
            ..exact
        },
        &mut measured,
    )
    .unwrap();
    assert_eq!(measured.overread_bytes, 70);
    assert_eq!(joined.ranges.len(), 1);
    assert_eq!(joined.ranges[0], 0..234);
    assert_eq!(joined.fetch(&store).unwrap().len(), 2);
    assert_eq!(store.reads.get(), 1);
    assert_eq!(store.bytes.get(), 234);
}

fn selection(root: &Scratch) -> crate::selection::Selection {
    use crate::selection::{Options, Selection};
    use pcap_evidence_testkit::json;
    index(root);
    let directory = std::fs::read_dir(root.join("runs"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let rows = json::lines(std::fs::read(directory.join("sessions.ndjson")).unwrap());
    Selection::single(
        &directory,
        &Options {
            sessions: vec![rows[0].str_at("identity").into()],
            ..Default::default()
        },
        &Limits::default(),
    )
    .unwrap()
}

#[test]
fn failed_responses_leave_no_export_and_retry_in_the_same_directory() {
    use crate::{export_session, replay_session, writer::Format};
    let root = Scratch::new("response-retry");
    let selected = selection(&root);
    let store = Fake::new();
    let limits = Limits::default();
    for fault in [
        Fault::Short,
        Fault::Offset,
        Fault::WrongVersion,
        Fault::Timeout,
        Fault::Server,
        Fault::Validator,
    ] {
        let dest = Scratch::under(&root, "dest");
        let export = || export_session(&selected, &store, &dest, Format::PcapNg, None, &limits);
        store.fault.set(fault);
        assert_eq!(export().unwrap_err().field, "source_read_failed");
        assert!(!store.quarantined.get());
        assert_eq!(std::fs::read_dir(&dest).unwrap().count(), 0);
        store.fault.set(Fault::None);
        export().unwrap();
        replay_session(&dest, None, &limits).unwrap();
    }
}

#[test]
fn migration_changes_only_the_plan_and_failed_publication_leaves_no_commit_marker() {
    use crate::{export_session, replay_session, retrieval_plan, source::Local, writer::Format};
    use std::fs;
    let root = Scratch::new("verified-copy");
    let selected = selection(&root);
    let object = &selected.members()[0].object;
    let mut primary = Local::new(&root);
    primary
        .original(object, &root.join("capture.pcap"))
        .unwrap();
    let mut secondary = Local::new(&root);
    secondary
        .register(
            object,
            Location {
                object: ObjectIdentity {
                    store: "mirror".into(),
                    key: "rotated".into(),
                    version: "copy-2".into(),
                },
                validator: "new-validator".into(),
            },
            &root.write("copy", PCAP),
        )
        .unwrap();
    let limits = Limits::default();
    let first = Scratch::under(&root, "first");
    let second = Scratch::under(&root, "second");
    let export = |store: &Local, dest: &Scratch, l: &Limits| {
        export_session(&selected, store, dest, Format::PcapNg, None, l)
    };
    let blocker = first.write("manifest.json.partial", b"preexisting");
    assert!(export(&primary, &first, &limits).is_err());
    assert_eq!(fs::read(&blocker).unwrap(), b"preexisting");
    assert_eq!(fs::read_dir(&first).unwrap().count(), 1);
    assert_eq!(
        replay_session(&first, None, &limits).unwrap_err().field,
        "export_not_committed"
    );
    fs::remove_file(blocker).unwrap();
    let doc = export(&primary, &first, &limits).unwrap();
    let data = fs::read(first.join("session.pcapng")).unwrap();
    let mut exact = Limits {
        max_bytes: data.len() as u64 - 1,
        ..limits.clone()
    };
    assert_eq!(
        export(&secondary, &second, &exact).unwrap_err().field,
        "export_bytes"
    );
    assert_eq!(fs::read_dir(&second).unwrap().count(), 0);
    exact.max_bytes += 1;
    assert_eq!(doc, export(&secondary, &second, &exact).unwrap());
    assert_ne!(
        retrieval_plan(&selected, &primary, &limits).unwrap(),
        retrieval_plan(&selected, &secondary, &limits).unwrap()
    );
    for name in ["session.pcapng", "manifest.json"] {
        assert_eq!(
            fs::read(first.join(name)).unwrap(),
            fs::read(second.join(name)).unwrap()
        );
    }
    assert_eq!(
        replay_session(&first, None, &limits).unwrap(),
        replay_session(&second, None, &limits).unwrap()
    );
    let mut modified = data;
    modified[44] ^= 1;
    fs::write(second.join("session.pcapng"), modified).unwrap();
    assert_eq!(
        replay_session(&second, None, &limits).unwrap_err().field,
        "export_digest"
    );
    assert!(export(&primary, &first, &limits).is_err());
}
