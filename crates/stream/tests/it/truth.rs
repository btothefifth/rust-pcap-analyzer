//! Random DNP3 and IEC 104 connections with everything that disturbs a decoder, and the truth
//! about them. Both engines read each of them.
//!
//! What a message is about is known by its place in the stream of its side, because the bytes of
//! many messages are the same. No engine may
//! - call a pair certain that is not a true one,
//! - say that a request has no answer if the capture has a part of the answer or shows that it
//!   lacks it, or that an answer has no request if the capture has the request,
//! - or say something else than the other engine, if both read the connection as a whole and
//!   may go by its port.
//!
//! A device does one thing after the other, so it answers in the order of the requests.
mod cases;
mod dnp3;
mod engines;
mod iec104;
mod windows;

use engines::Reading;
use pcap_evidence_testkit::talk::{Captured, Network, Random, Wire};
use std::collections::BTreeMap;
use std::ops::Range;

/// What a message is: the request or an answer of an exchange, or neither.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum What {
    Request(usize),
    Answer(usize),
    Other,
}

/// Where a message begins: its side, and the place in the stream of that side.
type At = (usize, u32);

/// One exchange or one message without a counterpart, as an engine reports it.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Reported {
    reason: String,
    requests: Vec<At>,
    responses: Vec<At>,
    others: Vec<At>,
}

/// How often a side or the network does something, in a thousand times.
#[derive(Clone, Copy, Debug, Default)]
struct Habits {
    network: Network,
    /// So many stations have one connection. (IEC 104: also so many operators.)
    stations: u16,
    /// The device never answers, after a long time, or twice.
    silent: u64,
    late: u64,
    twice: u64,
    /// The client asks once more after such a silence.
    retries: u64,
    /// A side sends something without being asked: reports, link checks, tests.
    unasked: u64,
    /// The device wants a confirmation of its answer (DNP3), or refuses (IEC 104).
    confirm: u64,
    /// An answer comes in several messages (DNP3), or a command in two steps (IEC 104).
    parts: u64,
    /// A request that nobody answers (DNP3), or that goes to every station (IEC 104).
    everyone: u64,
    /// A function that nobody knows, or an answer of another kind than usual (DNP3); a command
    /// that is taken back, a read, or a refusal that does not say of what (IEC 104).
    strange: u64,
    /// A byte of a message is damaged.
    damaged: u64,
    /// The device has another port than usual.
    foreign: bool,
    /// The capture lacks so many packets at the start, and the end of the last message.
    skipped: usize,
    cut: bool,
}

/// A connection while it goes on.
struct Talk<'a, E> {
    habits: Habits,
    random: &'a mut Random,
    wire: Wire,
    said: Vec<(usize, Range<u32>, What)>,
    /// The number of exchanges so far.
    asked: usize,
    now: u64,
    /// What happens later, by its time and the order in which it was planned.
    due: BTreeMap<(u64, usize), E>,
    planned: usize,
    /// When the device has done all it has to do.
    free: u64,
}
impl<'a, E> Talk<'a, E> {
    fn new(habits: Habits, random: &'a mut Random) -> Self {
        Self {
            habits,
            random,
            wire: Wire::default(),
            said: Vec::new(),
            asked: 0,
            now: 0,
            due: BTreeMap::new(),
            planned: 0,
            free: 0,
        }
    }

    fn plan(&mut self, after: u64, event: E) {
        self.planned += 1;
        self.due.insert((self.now + after, self.planned), event);
    }

    /// `event` happens after a time in that range.
    fn soon(&mut self, after: Range<u64>, event: E) {
        let after = after.start + self.random.below(after.end - after.start);
        self.plan(after, event);
    }

    /// `event` happens when the device has done what it was asked before.
    fn device(&mut self, event: impl Fn() -> E) {
        if self.random.chance(self.habits.silent) {
            return;
        }
        for _ in 0..=u8::from(self.random.chance(self.habits.twice)) {
            let late = self.random.chance(self.habits.late);
            let time = if late { SILENCE } else { 1 } + self.random.below(20);
            self.free = self.free.max(self.now) + time;
            self.plan(self.free - self.now, event());
        }
    }

    fn next(&mut self) -> Option<E> {
        let ((now, _), event) = self.due.pop_first()?;
        self.now = now;
        Some(event)
    }

    /// Whether the other side can read it.
    fn say(&mut self, side: usize, mut bytes: Vec<u8>, what: What, spoil: Spoil) -> bool {
        let damaged = self.random.chance(self.habits.damaged);
        if damaged {
            let at = spoil(&bytes, self.random);
            bytes[at] ^= 1 + self.random.below(255) as u8;
        }
        let from = self.wire.next[side];
        self.wire
            .message(side, &bytes, self.habits.network, self.random);
        self.said.push((side, from..self.wire.next[side], what));
        // Some damage is only in the capture.
        !damaged || self.random.chance(500)
    }

    fn end(mut self, port: u16, last: Vec<u8>, what: What) -> (Captured, Truth) {
        if self.habits.cut {
            let from = self.wire.next[1];
            self.wire.send(1, &last[..last.len() / 2]);
            self.said.push((1, from..self.wire.next[1], what));
        }
        let network = self.habits.network;
        let skipped = self.habits.skipped;
        let port = if self.habits.foreign { 40404 } else { port };
        let captured = self.wire.capture(port, skipped, network, self.random);
        let truth = Truth {
            asked: self.asked,
            said: self.said,
        };
        (captured, truth)
    }
}

/// What a pair is called: the first two if it is certain.
const PAIRS: [&str; 4] = [
    "matching_identifiers_not_causality",
    "matched_by_order",
    "candidate_unverified_boundary",
    "matched_by_order_unverified_boundary",
];

/// How long a client waits.
const SILENCE: u64 = 60;

/// The place of a byte whose damage a reader can notice.
type Spoil = fn(&[u8], &mut Random) -> usize;

struct Truth {
    asked: usize,
    said: Vec<(usize, Range<u32>, What)>,
}
impl Truth {
    fn at(&self, at: &At) -> What {
        let mut said = self.said.iter();
        let found = said.find(|(side, range, _)| (*side, range.start) == *at);
        found.map_or(What::Other, |(_, _, what)| *what)
    }

    /// Whether the capture has all bytes of one of the messages, and whether it has any or
    /// shows that it lacks them.
    fn held(&self, captured: &Captured, wanted: What) -> (bool, bool) {
        let said = self.said.iter().filter(|(_, _, what)| *what == wanted);
        let held = said.map(|(side, range, _)| {
            let held = &captured.held[*side][range.start as usize..range.end as usize];
            let sent = captured.before[*side]..captured.shown[*side];
            (
                held.iter().all(|h| *h),
                held.contains(&true) || sent.contains(&range.start),
            )
        });
        held.fold((false, false), |a, b| (a.0 || b.0, a.1 || b.1))
    }

    /// How many pairs are certain, and how many are likely.
    fn check(&self, captured: &Captured, reported: &[Reported], name: &str) -> [usize; 2] {
        let mut pairs = [0, 0];
        for one in reported {
            let asked: Vec<What> = one.requests.iter().map(|at| self.at(at)).collect();
            let told: Vec<What> = one.responses.iter().map(|at| self.at(at)).collect();
            match one.reason.as_str() {
                reason if PAIRS[..2].contains(&reason) => {
                    let ([What::Request(asked)], [What::Answer(told)]) = (&asked[..], &told[..])
                    else {
                        panic!("{name}: {one:?} is {asked:?} and {told:?}");
                    };
                    assert_eq!(asked, told, "{name}: {one:?}");
                    pairs[0] += 1;
                }
                reason if PAIRS[2..].contains(&reason) => pairs[1] += 1,
                "response_not_observed" => {
                    for what in asked {
                        let What::Request(n) = what else { continue };
                        let (_, some) = self.held(captured, What::Answer(n));
                        assert!(!some, "{name}: {one:?} has an answer");
                    }
                }
                "request_not_observed" => {
                    for what in told {
                        let What::Answer(n) = what else { continue };
                        let (all, _) = self.held(captured, What::Request(n));
                        assert!(!all, "{name}: {one:?} has a request");
                    }
                }
                _ => {}
            }
        }
        pairs
    }
}

/// So many connections of each kind. A longer run with another seed is worth it after a change
/// to the rules: `TRUTH_RUNS=60 TRUTH_SEED=7 cargo test -p pcap-evidence-stream truth`
const RUNS: u64 = 3;
const SEED: u64 = 0x5bd1_e995_9e37_79b9;
/// So many exchanges in a connection.
const EXCHANGES: usize = 60;

fn setting(name: &str, usual: u64) -> u64 {
    std::env::var(name).map_or(usual, |text| text.parse().unwrap())
}

const CALM: Habits = Habits {
    network: ORDERLY,
    stations: 1,
    silent: 0,
    late: 0,
    twice: 0,
    retries: 0,
    unasked: 0,
    confirm: 0,
    parts: 0,
    everyone: 0,
    strange: 0,
    foreign: false,
    damaged: 0,
    skipped: 0,
    cut: false,
};
const ORDERLY: Network = Network {
    split: [0, 0],
    joined: 0,
    again: 0,
    swapped: 0,
    lost: 0,
};
const UNRULY: Network = Network {
    split: [200, 200],
    joined: 200,
    again: 60,
    swapped: 40,
    lost: 0,
};
/// With everything that a protocol knows.
const BUSY: Habits = Habits {
    unasked: 200,
    confirm: 300,
    parts: 300,
    everyone: 60,
    ..CALM
};
const SILENT: Habits = Habits {
    silent: 40,
    late: 40,
    ..BUSY
};

const STRANGE: Habits = Habits {
    strange: 200,
    ..SILENT
};

/// Kinds of connections. Of a hundred exchanges, so many have to be certain pairs (DNP3, IEC 104)
/// with the usual seed.
/// Without the start of the connection none can be, so there the likely ones count.
const KINDS: [(&str, Habits, [usize; 2]); 18] = [
    ("calm", CALM, [100, 100]),
    ("busy", BUSY, [90, 85]),
    (
        "stations",
        Habits {
            stations: 3,
            ..BUSY
        },
        [90, 50],
    ),
    (
        "unruly",
        Habits {
            network: UNRULY,
            stations: 2,
            ..BUSY
        },
        [90, 65],
    ),
    ("silent", SILENT, [70, 60]),
    (
        "silent stations",
        Habits {
            stations: 3,
            ..SILENT
        },
        [80, 40],
    ),
    (
        "retries",
        Habits {
            retries: 1000,
            ..SILENT
        },
        [40, 50],
    ),
    ("twice", Habits { twice: 10, ..BUSY }, [80, 70]),
    (
        "damaged",
        Habits {
            damaged: 10,
            ..BUSY
        },
        [20, 35],
    ),
    (
        "damaged stations",
        Habits {
            damaged: 10,
            stations: 3,
            network: UNRULY,
            ..SILENT
        },
        [20, 20],
    ),
    ("cut", Habits { cut: true, ..BUSY }, [90, 85]),
    ("strange", STRANGE, [50, 80]),
    (
        "strange and damaged",
        Habits {
            damaged: 5,
            retries: 500,
            stations: 2,
            ..STRANGE
        },
        [35, 30],
    ),
    (
        "strange and lost",
        Habits {
            network: Network { lost: 5, ..UNRULY },
            retries: 500,
            ..STRANGE
        },
        [4, 35],
    ),
    (
        "lost",
        Habits {
            network: Network { lost: 5, ..ORDERLY },
            ..CALM
        },
        [60, 45],
    ),
    (
        "lost and busy",
        Habits {
            network: Network { lost: 5, ..UNRULY },
            stations: 2,
            ..SILENT
        },
        [35, 10],
    ),
    (
        "no start",
        Habits {
            skipped: 7,
            ..SILENT
        },
        [80, 70],
    ),
    (
        "no start and lost",
        Habits {
            skipped: 9,
            network: Network { lost: 5, ..UNRULY },
            ..SILENT
        },
        [70, 25],
    ),
];

fn compare(protocol: &str, talk: fn(Habits, &mut Random) -> (Captured, Truth), which: usize) {
    let runs = setting("TRUTH_RUNS", RUNS);
    let mut random = Random(setting("TRUTH_SEED", SEED));
    for (name, habits, least) in KINDS {
        let (mut all, mut found) = (0, [0, 0]);
        for run in 0..runs {
            // Every second time only what the messages look like tells the protocol.
            let habits = Habits {
                foreign: run % 2 == 1,
                ..habits
            };
            let (captured, truth) = talk(habits, &mut random);
            let name = format!("{protocol} {name} {run}");
            let snapshot = engines::snapshot(&captured, protocol);
            let stream = engines::stream(&captured, protocol, Reading::WHOLE);
            all += truth.asked;
            for (reading, engine) in [
                (Reading::WITHOUT_PORTS, "stream without ports"),
                (Reading::in_windows(50), "stream in windows"),
            ] {
                let reported = engines::stream(&captured, protocol, reading);
                truth.check(&captured, &reported, &format!("{name} {engine}"));
            }
            for (reported, engine) in [(&snapshot, "snapshot"), (&stream, "stream")] {
                let pairs = truth.check(&captured, reported, &format!("{name} {engine}"));
                if engine == "snapshot" {
                    found = [found[0] + pairs[0], found[1] + pairs[1]];
                }
            }
            if habits.foreign {
                continue;
            }
            for (one, two) in snapshot.iter().zip(&stream) {
                assert_eq!(one, two, "{name}");
            }
            assert_eq!(snapshot.len(), stream.len(), "{name}");
        }
        let [certain, likely] = found;
        println!("{protocol} {name}: {certain} of {all} certain, {likely} likely");
        let pairs = if habits.skipped > 0 {
            assert_eq!(certain, 0, "{protocol} {name}");
            likely
        } else {
            certain
        };
        let usual = std::env::var("TRUTH_SEED").is_err();
        assert!(
            !usual || pairs * 100 >= all * least[which],
            "{protocol} {name}"
        );
    }
}

#[test]
fn what_both_engines_say_of_dnp3_is_true() {
    compare("dnp3", dnp3::talk, 0);
}

#[test]
fn what_both_engines_say_of_iec_104_is_true() {
    compare("iec104", iec104::talk, 1);
}
