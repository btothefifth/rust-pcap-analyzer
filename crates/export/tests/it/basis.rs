//! The receipts in a manifest name the files that an export follows from. The same
//! export comes out of these files alone, and whatever the rotation gains later.
use pcap_evidence_core::Error;
use pcap_evidence_export::{
    export_session,
    parts::{resumed_parts, session_parts, Plan, Size},
    selection::{Members, Options, Part, Selection, Sessions},
    source::Local,
    writer::Format,
    Limits,
};
use pcap_evidence_index::{
    build::SESSIONS,
    chain::{
        declaration::{Declaration, Header, LogicalInterface, Mapping, Member},
        Chain,
    },
    IndexConfig, LedgerFull, ObjectIdentity,
};
use pcap_evidence_testkit::{
    capture::{Pcap, LINKTYPE_ETHERNET},
    json::{self, Value},
    packet::{Ethernet, Ipv4, Tcp, Udp, ETHERTYPE_IPV4},
    scratch::Scratch,
    tiny_capture::ipv4_fragment,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
};

const CLIENT: [u8; 4] = [10, 0, 0, 1];
const SERVER: [u8; 4] = [10, 0, 0, 2];
/// The recorder lost this file.
const GAP: u32 = 7;
const LONG: u16 = 1000;
const REUSED: u16 = 1001;
const QUIET: u16 = 1002;
/// Not seen before the lost file, nor in the first one after it.
const LATE: u16 = 1003;

fn ip(protocol: u8, back: bool, payload: impl Fn([u8; 4], [u8; 4]) -> Vec<u8>) -> Vec<u8> {
    let (from, to) = if back {
        (SERVER, CLIENT)
    } else {
        (CLIENT, SERVER)
    };
    Ethernet::new(ETHERTYPE_IPV4).frame(&Ipv4::new(from, to, protocol).packet(&payload(from, to)))
}

fn tcp(port: u16, back: bool, sequence: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let (from, to) = if back { (502, port) } else { (port, 502) };
    ip(6, back, |a, b| {
        Tcp {
            sequence,
            acknowledgment: ack,
            flags,
            ..Tcp::new(from, to)
        }
        .segment_ipv4(a, b, payload)
    })
}

fn udp(port: u16) -> Vec<u8> {
    ip(17, false, |a, b| {
        Udp::new(port, 9).datagram_ipv4(a, b, b"x")
    })
}

/// A whole connection on one tuple. A second one makes some packets ambiguous.
fn connection(c: u32) -> Vec<Vec<u8>> {
    let s = c + 10_000;
    [
        (false, c, 0, 2, &b""[..]),
        (true, s, c + 1, 0x12, b""),
        (false, c + 1, s + 1, 0x10, b""),
        (false, c + 1, s + 1, 0x18, b"abc"),
        (false, c + 4, s + 1, 0x11, b""),
        (true, s + 1, c + 5, 0x11, b""),
        (false, c + 5, s + 2, 0x10, b""),
    ]
    .map(|(back, seq, ack, flags, data)| tcp(REUSED, back, seq, ack, flags, data))
    .to_vec()
}

struct Rotation {
    root: Scratch,
    chain: Chain,
    store: Local,
    /// Each session with the packets it has in all files.
    sessions: BTreeMap<String, u64>,
    /// The files with packets of each session.
    members: BTreeMap<String, BTreeSet<u32>>,
}

impl Rotation {
    fn new(files: Vec<Vec<Vec<u8>>>) -> Self {
        let root = Scratch::new("export-basis");
        let members: Vec<_> = (1..=files.len() as u32)
            .map(|sequence| Member {
                sequence,
                object: ObjectIdentity {
                    store: "local".into(),
                    key: format!("{sequence}.pcap"),
                    version: "v1".into(),
                },
                expected_sha256: None,
                mappings: vec![Mapping {
                    section: 0,
                    interface: 0,
                    logical: 0,
                }],
            })
            .collect();
        let mut config = IndexConfig::new(members[0].object.clone());
        config.max_sessions = 6;
        config.ledger_full = LedgerFull::Cut;
        config.idle_timeout_ns = 13_000_000_000;
        let header = Header {
            capture_point: "tap".into(),
            epoch: [3; 32],
            interfaces: vec![LogicalInterface {
                id: 0,
                link_type: 1,
                name: None,
            }],
        };
        let chain = Chain::open(&root, Declaration { header, members }, config).unwrap();
        let mut store = Local::new(&root);
        let mut sessions = BTreeMap::new();
        let mut members = BTreeMap::<_, BTreeSet<u32>>::new();
        for (n, packets) in (1..).zip(files) {
            let object = chain.declaration().members[n as usize - 1].object.clone();
            // The clock jumps back once, in the tenth file.
            let start = 4 * n + if n < 10 { 1000 } else { 500 };
            let raw = Pcap::new(LINKTYPE_ETHERNET)
                .packets(&packets, |i| (start, i as u32))
                .bytes();
            let path = root.write(&object.key, raw);
            store.original(&object, &path).unwrap();
            let ready = if n == GAP {
                chain.prepare_gap(n, 1, 1)
            } else {
                chain.prepare(n, &path)
            };
            assert!(ready.unwrap().commit().unwrap());
            let directory = chain.resolve(1, n).unwrap().directory;
            for row in json::lines(fs::read(directory.join(SESSIONS)).unwrap()) {
                if n != GAP {
                    let (id, count) = (row.str_at("identity"), row.dec_at("frames.count"));
                    *sessions.entry(id.to_owned()).or_default() += count;
                    if count > 0 {
                        members.entry(id.to_owned()).or_default().insert(n);
                    }
                }
            }
        }
        Self {
            root,
            chain,
            store,
            sessions,
            members,
        }
    }

    fn select(&self, options: &Options, cursor: Option<u64>) -> Result<Selection, Error> {
        Selection::chain(&self.chain, 1, cursor, options, &Limits::default())
    }

    /// The manifest and the packets.
    fn export(&self, options: &Options, cursor: Option<u64>) -> Result<(String, Vec<u8>), Error> {
        let selection = self.select(options, cursor)?;
        let dest = self.root.join("export");
        fs::create_dir(&dest).unwrap();
        let format = Format::PcapNg;
        let limits = &Limits::default();
        let doc = export_session(&selection, &self.store, &dest, format, None, limits);
        let raw = fs::read(dest.join(format.filename()));
        fs::remove_dir_all(dest).unwrap();
        Ok((doc?.encode(), raw.unwrap()))
    }

    /// Check one export and return its manifest and the files it follows from.
    fn check(&self, options: &Options) -> (Value, Members) {
        let whole = self.export(options, None).unwrap();
        let manifest = json::document(&whole.0);
        let members: Vec<_> = (manifest.array_at("pins.receipts").iter())
            .map(|r| r.u64_at("member") as u32)
            .collect();
        let (first, last) = (members[0], *members.last().unwrap());
        assert_eq!(members, (first..=last).collect::<Vec<_>>());
        let among = |members: Members| Options {
            members: Some(members),
            ..options.clone()
        };
        assert_eq!(self.export(&among(first..=last), None).unwrap(), whole);
        let end = self.chain.declaration().members.len() as u32;
        for later in [last, last + 1, end] {
            let later = later.min(end);
            assert_eq!(self.export(&among(1..=later), None).unwrap(), whole);
            let cursor = Some(later.into());
            assert_eq!(self.export(options, cursor).unwrap(), whole);
        }
        // None of them can be left out. A file less at the end gives the earlier export.
        if first < last {
            let error = self.export(&among(first + 1..=last), None).unwrap_err();
            let expected = [
                "export_members",
                "export_session_link",
                "export_session_missing",
            ];
            assert!(expected.contains(&error.field), "{error}");
            let shorter = self.export(&among(first..=last - 1), None);
            assert_ne!(shorter.ok(), Some(whole));
        }
        (manifest, first..=last)
    }
}

/// Fourteen files: a connection that breaks for every reason there is, and others that
/// begin, end or lie idle around it.
fn files() -> Vec<Vec<Vec<u8>>> {
    let talk = |port: u16| {
        let mut sequence = [100u32, 7000];
        move |packets: usize| -> Vec<Vec<u8>> {
            (0..packets)
                .map(|i| {
                    let back = i % 2 == 1;
                    let [mine, other] = [usize::from(back), usize::from(!back)];
                    let packet = tcp(port, back, sequence[mine], sequence[other], 0x18, &[7; 10]);
                    sequence[mine] += 10;
                    packet
                })
                .collect()
        }
    };
    let (mut long, mut quiet) = (talk(LONG), talk(QUIET));
    let old = connection(1000);
    let mut reused = connection(1_005);
    // A late copy from the old connection. The new one can have sent it as well.
    reused.insert(4, old[2].clone());
    let mut files = vec![
        [vec![udp(11)], long(150)].concat(),
        long(150),
        long(151),
        vec![udp(12)],
        [long(160), old].concat(),
        [long(20), quiet(10), reused].concat(),
        vec![],
        [long(330), vec![udp(13)]].concat(),
        [long(40), quiet(330), talk(LATE)(4)].concat(),
        long(10),
        long(10),
        // More connections than the index holds at a time.
        [long(5), (20..30).map(udp).collect()].concat(),
        long(10),
        vec![udp(14)],
    ];
    // Bytes that were not captured, and a fragment without the rest of its datagram.
    files[1].remove(0);
    let whole = tcp(LONG, false, 1, 1, 0x18, &[7; 64]);
    files[2].insert(70, ipv4_fragment(&whole, 24..48, true));
    files
}

#[test]
fn an_export_follows_from_the_files_that_its_receipts_name() {
    let run = Rotation::new(files());
    let end = run.chain.declaration().members.len() as u32;
    let mut reasons = BTreeSet::new();
    let mut ranges = BTreeSet::new();
    let mut parted = BTreeSet::new();
    for (id, &packets) in &run.sessions {
        for (with_predecessors, include_ambiguous) in [(false, false), (true, false), (false, true)]
        {
            let options = Options {
                sessions: vec![id.clone()],
                with_predecessors,
                include_ambiguous,
                ..Default::default()
            };
            let (manifest, members) = run.check(&options);
            for row in manifest.array_at("boundaries") {
                reasons.insert(row.str_at("reason").to_owned());
            }
            if !with_predecessors {
                ranges.insert((*members.start(), *members.end()));
            }
        }
        if packets < 300 {
            continue;
        }
        let limits = Limits::default();
        let size = Size {
            packets: 50,
            payload_bytes: 1 << 20,
        };
        let plan = |members| {
            let ids = std::slice::from_ref(id);
            let sessions = Sessions::chain(&run.chain, 1, None, members, ids, &limits).unwrap();
            session_parts(sessions, &run.store, size, &limits).unwrap()[0].encode()
        };
        let parts = plan(None);
        for row in json::document(&parts).array_at("parts") {
            let options = Options {
                sessions: vec![id.clone()],
                part: Some(Part {
                    first: row.dec_at("first"),
                    last: row.dec_at("last"),
                    start: None,
                    later: None,
                }),
                ..Default::default()
            };
            let (manifest, members) = run.check(&options);
            parted.insert((*members.start(), *members.end()));
            let last = row.dec_at("last") == packets;
            assert!(!last || !manifest.bool_at("part.continues"));
            assert!(!last || plan(Some(1..=*members.end())) == parts);
        }
    }
    // Not even the lost file before it, or the last one with an earlier packet, counts for
    // a part that starts well after the birth.
    for alone in [(2, 5), (GAP + 1, GAP + 1), (GAP + 2, GAP + 2)] {
        assert!(parted.contains(&alone), "{parted:?}");
    }
    let expected = [
        "ambiguous_excluded",
        "chain_gap",
        "cut_by_budget",
        "fragment_unassigned",
        "member_boundary",
        "midstream_start",
        "sequence_gap",
        "session_link",
        "time_reversal",
    ];
    assert_eq!(reasons.iter().collect::<Vec<_>>(), expected);
    // A connection that lies idle until it ends in a later file does not need that file.
    assert!(
        ranges.contains(&(1, 1)) && ranges.contains(&(end, end)),
        "{ranges:?}"
    );
}

#[test]
fn members_that_are_missing_or_not_there_are_refused() {
    let run = Rotation::new(files());
    let (id, _) = run.sessions.iter().max_by_key(|(_, n)| **n).unwrap();
    let options = |members| Options {
        sessions: vec![id.clone()],
        members: Some(members),
        ..Default::default()
    };
    #[allow(clippy::reversed_empty_ranges)]
    for members in [0..=3, 2..=1, 1..=15, 15..=15, 2..=GAP] {
        let error = run.select(&options(members.clone()), None).unwrap_err();
        assert_eq!(error.field, "export_members", "{members:?}");
    }
    let error = run.select(&options(1..=3), Some(2)).unwrap_err();
    assert_eq!(error.field, "export_members");
}

#[test]
fn a_plan_goes_on_after_the_files_that_an_earlier_one_read() {
    let run = Rotation::new(files());
    let end = run.chain.declaration().members.len() as u32;
    let limits = Limits::default();
    let size = Size {
        packets: 40,
        payload_bytes: 300,
    };
    // The files before the first one are not even there.
    let store = |first| {
        let mut store = Local::new(&run.root);
        for member in &run.chain.declaration().members[first as usize - 1..] {
            let path = run.root.join(&member.object.key);
            store.original(&member.object, &path).unwrap();
        }
        store
    };
    let plan = |ids: &[String], states: &[Option<Vec<u8>>], members: Members| {
        let first = *members.start();
        let sessions = Sessions::chain(&run.chain, 1, None, Some(members), ids, &limits)?;
        resumed_parts(sessions, &store(first), size, &limits, states)
    };
    let one = |id: &String, state: Option<Vec<u8>>, members| {
        let plans = plan(std::slice::from_ref(id), &[state], members);
        plans.map(|mut plans| plans.remove(0))
    };
    let text = |plan: &Plan| (plan.document.encode(), plan.state.clone().unwrap());
    let mut resumed = 0;
    let mut ended: Vec<BTreeMap<String, Plan>> = Vec::new();
    for read in (1..=end).filter(|n| *n != GAP) {
        let known = run.members.iter().filter(|(_, m)| m.first() <= Some(&read));
        let plans = known.map(|(id, _)| (id.clone(), one(id, None, 1..=read).unwrap()));
        ended.push(plans.collect());
    }
    let ended: BTreeMap<_, _> = (1..=end).filter(|n| *n != GAP).zip(ended).collect();
    for (&read, plans) in &ended {
        for (id, plan) in plans {
            for (&through, whole) in ended.range(read..) {
                let packets =
                    |members: Members| run.members[id].iter().any(|n| members.contains(n));
                if !packets(read + 1..=through) {
                    // Without packets a plan stays as it is.
                    let whole = &whole[id].document;
                    assert_eq!(whole.encode(), plan.document.encode());
                    continue;
                }
                for first in [read + 1, read.max(1), 1] {
                    let after = one(id, plan.state.clone(), first..=through).unwrap();
                    assert_eq!(text(&after), text(&whole[id]), "{read} {first} {through}");
                    resumed += 1;
                }
                // Neither may a file between the two be left out.
                if packets(read + 2..=through) {
                    let error = one(id, plan.state.clone(), read + 2..=through);
                    assert_eq!(error.err().unwrap().field, "planner_state");
                }
                // Nor is there a way back.
                if packets(1..=read) {
                    let error = one(id, whole[id].state.clone(), 1..=read);
                    assert_eq!(error.err().unwrap().field, "planner_state");
                }
            }
        }
    }
    assert!(resumed > 100, "{resumed}");
    // Several at once can have stopped after different files, or not have begun.
    let ids: Vec<_> = (run.members.iter())
        .filter(|(_, members)| members.len() > 2)
        .map(|(id, _)| id.clone())
        .collect();
    assert!(ids.len() > 1);
    let states: Vec<_> = (ids.iter().enumerate())
        .map(|(i, id)| {
            let read = run.members[id].iter().nth(i % 3)?;
            (i != 1).then(|| ended[read][id].state.clone().unwrap())
        })
        .collect();
    for (id, plan) in ids.iter().zip(plan(&ids, &states, 1..=end).unwrap()) {
        assert_eq!(text(&plan), text(&ended[&end][id]));
    }
}
