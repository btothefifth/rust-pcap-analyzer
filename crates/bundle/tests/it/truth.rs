//! Random connections with everything that disturbs a decoder, and the truth about them. A
//! pair that is called certain must be a true one, however the connection is divided.
use crate::parts::{answer, is_sure, messages, request, Link, Run};
use pcap_evidence_testkit::json::Value;
use std::collections::BTreeMap;

/// A small deterministic generator (xorshift).
struct Random(u64);
impl Random {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
    /// `n` times in a thousand.
    fn chance(&mut self, n: u64) -> bool {
        self.below(1000) < n
    }
}

/// How often something happens to a message or a packet, in a thousand times.
#[derive(Clone, Copy, Debug, Default)]
struct Habits {
    /// So many transaction identifiers are used in turn.
    identifiers: u16,
    /// So many requests can wait at a time.
    depth: u64,
    /// The device never answers, or only after the next request.
    silent: u64,
    late: u64,
    /// The device answers nothing for a while, and then everything.
    stalled: u64,
    /// The device answers a request twice.
    twice: u64,
    /// The answer comes up to a hundred polls later.
    slow: u64,
    /// A request or an answer comes in two segments, or two messages come in one.
    split: [u64; 2],
    joined: u64,
    /// The two sides send each other packets without data before the answer.
    pause: u64,
    /// A segment is sent again later.
    again: u64,
    /// The capture has two packets in the wrong order, or lacks one.
    swapped: u64,
    lost: u64,
    /// A side that has nothing to say sends its last byte again to see whether the other one
    /// is still there, and puts anything into it.
    kept: u64,
}

/// One packet: its direction, its place in the stream, the acknowledgment and its bytes.
#[derive(Clone)]
struct Packet {
    side: usize,
    sequence: u32,
    acknowledged: u32,
    bytes: Vec<u8>,
}

#[derive(Default)]
struct Wire {
    next: [u32; 2],
    packets: Vec<Packet>,
}

impl Wire {
    fn send(&mut self, side: usize, bytes: &[u8]) {
        self.packets.push(Packet {
            side,
            sequence: self.next[side],
            acknowledged: self.next[1 - side],
            bytes: bytes.to_vec(),
        });
        self.next[side] += bytes.len() as u32;
    }

    fn message(&mut self, side: usize, bytes: &[u8], habits: Habits, random: &mut Random) {
        let last = self.packets.last_mut().filter(|p| p.side == side);
        if let Some(last) = last.filter(|p| !p.bytes.is_empty() && random.chance(habits.joined)) {
            last.bytes.extend_from_slice(bytes);
            self.next[side] += bytes.len() as u32;
        } else if random.chance(habits.split[side]) {
            let cut = 1 + random.below(bytes.len() as u64 - 1) as usize;
            self.send(side, &bytes[..cut]);
            self.send(side, &bytes[cut..]);
        } else {
            self.send(side, bytes);
        }
    }
}

/// A connection as its capture has it, and as it was.
struct Connection {
    capture: Vec<u8>,
    /// By the sequence number of its first byte, the polls that were sent, and whether the
    /// capture has all bytes of the answer.
    polls: BTreeMap<u32, (u16, bool)>,
}

/// A connection with so many polls. Poll N reads register N, whose value is N.
fn connection(polls: u16, habits: Habits, random: &mut Random) -> Connection {
    let mut wire = Wire::default();
    let mut waiting = Vec::new();
    let mut slow = Vec::new();
    let mut stalled = 0;
    let mut messages = [vec![None; polls.into()], vec![None; polls.into()]];
    let mut send = |wire: &mut Wire, side: usize, n: u16, random: &mut Random| {
        let id = n % habits.identifiers;
        let bytes = [request(id, n), answer(id, n)][side].clone();
        let from = wire.next[side];
        wire.message(side, &bytes, habits, random);
        messages[side][usize::from(n)] = Some(from..wire.next[side]);
    };
    for n in 0..polls {
        send(&mut wire, 0, n, random);
        if random.chance(habits.slow) {
            slow.push((n + random.below(100) as u16, n));
        } else if !random.chance(habits.silent) {
            waiting.push(n);
        }
        let mut most = random.below(habits.depth) as usize;
        most += usize::from(random.chance(habits.late));
        if stalled == 0 && random.chance(habits.stalled) {
            stalled = 40 + random.below(60);
        }
        if n + 1 == polls {
            most = 0;
        } else if stalled > 0 {
            stalled -= 1;
            most = waiting.len();
        }
        let ready = waiting.len().saturating_sub(most);
        let due = |(due, _): &(u16, u16)| *due <= n || n + 1 == polls;
        let late = slow.iter().filter(|s| due(s)).map(|(_, n)| *n);
        let ready: Vec<_> = waiting.drain(..ready).chain(late).collect();
        if random.chance(habits.pause) {
            let packets = 60 + random.below(200) as usize;
            (0..packets).for_each(|at| wire.send(at % 2, &[]));
        }
        slow.retain(|s| !due(s));
        for n in ready {
            for _ in 0..=u8::from(random.chance(habits.twice)) {
                send(&mut wire, 1, n, random);
            }
        }
        if random.chance(300) {
            wire.send(0, &[]);
        }
        if waiting.is_empty() && random.chance(habits.kept) {
            let side = random.below(2) as usize;
            wire.send(1 - side, &[]);
            wire.next[side] -= 1;
            wire.send(side, &[random.below(256) as u8]);
            wire.send(1 - side, &[]);
        }
    }
    let mut packets: Vec<Packet> = Vec::new();
    for (at, packet) in wire.packets.iter().enumerate() {
        packets.push(packet.clone());
        if random.chance(habits.again) {
            // The sender has got more since it sent this one first.
            let old = &wire.packets[at - random.below(12).min(at as u64) as usize];
            let mut later = wire.packets[..=at].iter().rev();
            let later = later.find(|p| p.side == old.side).unwrap_or(old);
            packets.push(Packet {
                acknowledged: later.acknowledged,
                ..old.clone()
            });
        }
    }
    for at in 1..packets.len() {
        if random.chance(habits.swapped) {
            packets.swap(at - 1, at);
        }
    }
    let mut link = Link::new();
    let start = link.sequence;
    let mut captured = vec![false; wire.next[1] as usize];
    for packet in packets {
        if !random.chance(habits.lost) {
            if packet.side == 1 {
                let from = packet.sequence as usize;
                captured[from..from + packet.bytes.len()].fill(true);
            }
            link.sequence[packet.side] = start[packet.side] + packet.sequence;
            link.sequence[1 - packet.side] = start[1 - packet.side] + packet.acknowledged;
            link.packet(packet.side, 0x18, &packet.bytes);
        }
    }
    let [asked, answered] = messages;
    let polls = (0..polls).zip(asked).zip(answered);
    let polls = polls.map(|((n, asked), answered)| {
        let whole = answered.is_some_and(|bytes: std::ops::Range<u32>| {
            bytes.into_iter().all(|at| captured[at as usize])
        });
        (start[0] + asked.unwrap().start, (n, whole))
    });
    Connection {
        capture: link.source.bytes(),
        polls: polls.collect(),
    }
}

/// How many polls `docs` call unanswered. Each of them must be without an answer in the
/// capture. `later` is what the planner says of the packets after those of `docs`.
fn unanswered(connection: &Connection, docs: &[Value], later: Option<&str>) -> usize {
    let mut found = 0;
    for doc in docs {
        let reported = doc.get("reported").map(|r| r.array_at("requests").len());
        if doc.str_at("pairing.reason") != "response_not_observed" || reported == Some(0) {
            continue;
        }
        let fields = doc.array_at("fields").iter();
        let mut asked = fields.filter(|f| f.str_at("name") == "starting_address_zero_based");
        let asked = asked.next().unwrap().u64_at("value");
        let mut polls = connection.polls.iter();
        let (sequence, (_, answered)) = polls.find(|(_, (n, _))| u64::from(*n) == asked).unwrap();
        let named = |text: String| later.is_some_and(|all| all.split(',').any(|one| one == text));
        if named(sequence.to_string()) {
            assert!(answered, "nothing answered poll {asked}");
        } else if later.is_some() && !named(format!("?{sequence}")) {
            assert!(!answered, "poll {asked} was answered");
            found += 1;
        }
    }
    found
}

/// The polls that `docs` pair for certain.
fn certain(docs: &[Value]) -> Vec<u64> {
    let mut polls = Vec::new();
    for doc in docs {
        let reported = doc.get("reported").map(|r| r.array_at("requests").len());
        let pairing = ["status", "reason"].map(|k| doc.str_at(&format!("pairing.{k}")).to_owned());
        let [status, reason] = pairing;
        if !is_sure(&&(String::new(), status.clone(), reason)) || reported == Some(0) {
            continue;
        }
        assert_eq!(status, "paired");
        let of = |role: &str, name: &str| -> Vec<u64> {
            let fields = doc.array_at("fields").iter();
            let fields = fields.filter(|f| (f.str_at("role"), f.str_at("name")) == (role, name));
            fields.map(|f| f.u64_at("value")).collect()
        };
        let asked = of("request", "starting_address_zero_based");
        let answered = of("response", "register_u16");
        assert_eq!(asked.len(), 1);
        let expected = [asked[0], 0x0102];
        assert_eq!(answered, expected, "a certain pair is not a true one");
        polls.push(asked[0]);
    }
    polls.sort_unstable();
    polls
}

/// The polls that each part pairs for certain.
fn in_parts(run: &Run, size: u64) -> Vec<Vec<u64>> {
    let parts = run.parts(size, 1 << 20).into_iter();
    parts
        .map(|part| certain(&run.bundles(Some(part))))
        .collect()
}

/// A device that answers nothing for a while leaves no quiet place, so a part has to begin among
/// requests. If that is inside one, the packets of the part show only its end, and perhaps the
/// capture lacks the rest. Another request has the same identifier, and gets no answer.
#[test]
fn a_part_that_begins_inside_a_request_is_not_certain() {
    for (requests, same, missing, sizes) in [
        (80, [37, 57], None, 82..=88),
        (120, [2, 99], Some(66), 30..=36),
    ] {
        let mut link = Link::new();
        let id = |n| if n == same[1] { same[0] } else { n };
        (1000..1020).for_each(|n| link.poll(n, n));
        for n in 0..requests {
            // All of them come in two pieces, or only one does and its end is lost.
            let (cuts, lost): (&[usize], &[usize]) = match missing {
                None => (&[8], &[]),
                Some(m) if m == n => (&[8, 10], &[2]),
                Some(_) => (&[], &[]),
            };
            link.send(0, &request(id(n), n), cuts, lost);
        }
        for n in (0..requests).filter(|n| *n != same[1]) {
            link.send(1, &answer(id(n), n), &[], &[]);
        }
        (2000..2020).for_each(|n| link.poll(n, n));
        let run = Run::new(&link.source.bytes());
        for size in sizes {
            assert!(in_parts(&run, size).concat().len() >= 20);
        }
    }
}

/// The capture lacks a request, and the device answers nothing for a while. The requests after the
/// lost one are only read once it is clear that it stays lost. The answer that waited with them
/// is not one to a request that was sent after it.
#[test]
fn an_answer_belongs_to_no_request_that_was_sent_after_it() {
    let mut link = Link::new();
    (1000..1010).for_each(|n| link.poll(n, n));
    let mut polls = BTreeMap::new();
    let id = |n| if n == 0 || n == 50 { 7 } else { 100 + n };
    for n in 0..90 {
        polls.insert(link.sequence[0], (n, true));
        let lost: &[usize] = if n == 1 { &[0] } else { &[] };
        link.send(0, &request(id(n), n), &[], lost);
        if n == 1 {
            link.send(1, &answer(id(0), 0), &[], &[]);
        }
    }
    (1..90).for_each(|n| link.send(1, &answer(id(n), n), &[], &[]));
    let capture = link.source.bytes();
    let run = Run::new(&capture);
    let asked = polls.iter().find(|(_, (n, _))| *n == 50);
    let name = format!("?{}", asked.unwrap().0);
    let connection = Connection { capture, polls };
    for size in [30, 40, 50] {
        let mut named = 0;
        for part in run.parts(size, 1 << 20) {
            let later = part.later.clone();
            named += usize::from(
                later
                    .iter()
                    .any(|all| all.split(',').any(|one| one == name)),
            );
            unanswered(&connection, &run.bundles(Some(part)), later.as_deref());
        }
        assert_eq!(named, 1, "{size}");
    }
}

/// Once it is clear that a request was lost, nobody can read answers that come in two packets.
/// They can be those to requests that wait for a second lost one, and so are read after them.
#[test]
fn an_answer_that_nobody_can_read_may_be_the_one_to_a_request_that_waits() {
    let mut link = Link::new();
    (1000..1010).for_each(|n| link.poll(n, n));
    let mut polls = BTreeMap::new();
    for n in 0..120 {
        polls.insert(link.sequence[0], (n, true));
        let lost: &[usize] = if [1, 75].contains(&n) { &[0] } else { &[] };
        link.send(0, &request(n, n), &[], lost);
    }
    (0..120).for_each(|n| link.send(1, &answer(n, n), &[5], &[]));
    let capture = link.source.bytes();
    let run = Run::new(&capture);
    let connection = Connection { capture, polls };
    for size in [20, 30, 40] {
        let parts = run.parts(size, 1 << 20);
        assert!(parts.len() > 3);
        for part in parts {
            let later = part.later.clone();
            unanswered(&connection, &run.bundles(Some(part)), later.as_deref());
        }
    }
}

/// While a device thinks, both sides only tell each other that they are there. The packets before
/// a part then have no data of the client, which must not let two parts report one answer.
#[test]
fn an_answer_after_packets_without_data_is_reported_once() {
    for (quiet, size) in [(20, 30), (70, 40), (110, 40), (130, 80)] {
        let mut link = Link::new();
        (0..15).for_each(|n| link.poll(n, n));
        link.send(0, &request(500, 500), &[], &[]);
        (0..quiet).for_each(|n| link.packet(n % 2, 0x10, &[]));
        link.send(1, &answer(500, 500), &[], &[]);
        (15..30).for_each(|n| link.poll(n, n));
        let run = Run::new(&link.source.bytes());
        let parts = run.parts(size, 1 << 20).into_iter();
        let mut found: Vec<_> = parts
            .flat_map(|part| messages(run.bundles(Some(part))))
            .collect();
        found.sort_unstable();
        assert_eq!(found, messages(run.bundles(None)), "{quiet} {size}");
    }
}

/// A device sends one answer twice. Only the polls with the same identifier are in doubt, because
/// any of them could have the answer to an earlier one.
#[test]
fn a_second_answer_casts_doubt_on_its_identifier_only() {
    let mut link = Link::new();
    for n in 0..200 {
        link.poll(n % 40, n);
        if n == 20 {
            link.send(1, &answer(n, n), &[], &[]);
        }
    }
    let run = Run::new(&link.source.bytes());
    let others: Vec<_> = (0..200).filter(|n| n % 40 != 20).collect();
    assert_eq!(certain(&run.bundles(None)), others);
    let parts = in_parts(&run, 50);
    assert!(parts.len() > 10);
    assert_eq!(parts.concat(), others);
}

/// So many connections of each kind. A longer run with another seed is worth it after a change
/// to the rules: `TRUTH_RUNS=60 TRUTH_SEED=7 cargo test -p pcap-evidence-bundle a_certain_pair`
const RUNS: u64 = 3;
const SEED: u64 = 0x5bd1_e995_9e37_79b9;

fn setting(name: &str, usual: u64) -> u64 {
    std::env::var(name).map_or(usual, |text| text.parse().unwrap())
}

#[test]
fn a_certain_pair_is_a_true_one_however_the_connection_is_divided() {
    let runs = setting("TRUTH_RUNS", RUNS);
    let mut random = Random(setting("TRUTH_SEED", SEED));
    let calm = Habits {
        identifiers: 1,
        depth: 1,
        ..Habits::default()
    };
    let unique = Habits {
        identifiers: 1000,
        ..calm
    };
    let crowded = Habits {
        identifiers: 40,
        depth: 12,
        split: [200, 200],
        joined: 200,
        ..calm
    };
    let unruly = Habits {
        split: [200, 200],
        joined: 100,
        again: 60,
        swapped: 40,
        ..calm
    };
    let silent = Habits {
        silent: 40,
        late: 40,
        ..calm
    };
    let stalled = Habits {
        identifiers: 30,
        split: [500, 500],
        silent: 200,
        stalled: 50,
        ..calm
    };
    let twice = Habits {
        identifiers: 40,
        twice: 5,
        split: [100, 100],
        swapped: 40,
        ..calm
    };
    // Of the polls so many of a hundred have to be certain: in the whole, and in parts. An
    // edge between two halves of a message, or two packets in the wrong order, costs some.
    let cases = [
        ("calm", calm, [100, 100]),
        ("unique", unique, [100, 100]),
        ("crowded", crowded, [100, 95]),
        ("unruly", unruly, [100, 85]),
        ("silent", silent, [0, 0]),
        ("idle", Habits { kept: 100, ..calm }, [100, 100]),
        (
            "paused",
            Habits {
                pause: 20,
                ..silent
            },
            [0, 0],
        ),
        (
            "halves",
            Habits {
                split: [0, 1000],
                stalled: 30,
                ..unique
            },
            [0, 0],
        ),
        ("stalled", stalled, [0, 0]),
        (
            "stalled",
            Habits {
                identifiers: 1,
                ..stalled
            },
            [0, 0],
        ),
        ("twice", twice, [90, 85]),
        ("slow", Habits { slow: 60, ..silent }, [0, 0]),
        (
            "slow",
            Habits {
                slow: 60,
                silent: 40,
                ..unique
            },
            [85, 80],
        ),
    ];
    let kinds = cases.into_iter().flat_map(|(name, habits, least)| {
        let disturbed = least[1] < 100;
        let lossy = Habits { lost: 5, ..habits };
        let many = Habits {
            identifiers: 7,
            depth: 3,
            late: 100,
            // Nothing shows which of several answers is the second one of the same request.
            twice: 0,
            ..habits
        };
        [
            (name, habits, least),
            (name, many, if disturbed { [0, 0] } else { [100, 90] }),
            (name, lossy, [0, 0]),
            (name, Habits { lost: 5, ..many }, [0, 0]),
        ]
    });
    for (name, habits, least) in kinds {
        let (mut all, mut whole, mut parts) = (0, 0, 0);
        let mut silent = [0, 0];
        for _ in 0..runs {
            let connection = connection(120, habits, &mut random);
            let run = Run::new(&connection.capture);
            all += 120;
            let docs = run.bundles(None);
            whole += certain(&docs).len();
            silent[0] += unanswered(&connection, &docs, Some("none"));
            let size = 20 + random.below(120);
            let mut all_docs = Vec::new();
            for part in run.parts(size, 1 << 20) {
                let later = part.later.clone();
                let docs = run.bundles(Some(part));
                silent[1] += unanswered(&connection, &docs, later.as_deref());
                all_docs.extend(docs);
            }
            // Every message is reported once, by one of the parts.
            let mut found = messages(all_docs.clone());
            let mut expected = messages(docs);
            found.sort_unstable();
            expected.sort_unstable();
            for two in found.windows(2) {
                assert_ne!(two[0], two[1], "{name}");
            }
            if habits.lost == 0 {
                assert_eq!(found, expected, "{name}");
            }
            let polls = certain(&all_docs);
            assert!(polls.windows(2).all(|two| two[0] != two[1]), "{name}");
            parts += polls.len();
        }
        println!("{name} {habits:?}: {whole} of {all} certain in the whole, {parts} in parts, {silent:?} unanswered");
        for (certain, least) in [whole, parts].into_iter().zip(least) {
            assert!(certain * 100 >= all * least, "{name}");
        }
    }
}
