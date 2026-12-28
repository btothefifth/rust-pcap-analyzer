//! Random DNP3 and IEC 104 connections with everything that disturbs a decoder, and the truth
//! about them.
//!
//! What a message is about is known by its place in the stream of its side, because the bytes of
//! many messages are the same. A device does one thing after the other, so it answers in the order
//! of the requests.
pub mod dnp3;
pub mod iec104;
pub mod modbus;

use crate::talk::{Captured, Network, Random, Wire};
use std::collections::BTreeMap;
use std::ops::Range;

/// What a message is: the request or an answer of an exchange, or neither.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum What {
    Request(usize),
    Answer(usize),
    Other,
}

/// Where a message begins: its side, and the place in the stream of that side.
pub type At = (usize, u32);

/// One exchange or one message without a counterpart, as an engine reports it.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Reported {
    pub reason: String,
    pub requests: Vec<At>,
    pub responses: Vec<At>,
    pub others: Vec<At>,
}

/// How often a side or the network does something, in a thousand times.
#[derive(Clone, Copy, Debug, Default)]
pub struct Habits {
    pub network: Network,
    /// So many stations have one connection. (IEC 104: also so many operators.)
    pub stations: u16,
    /// The device never answers, after a long time, or twice.
    pub silent: u64,
    pub late: u64,
    pub twice: u64,
    /// The client asks once more after such a silence.
    pub retries: u64,
    /// A side sends something without being asked: reports, link checks, tests.
    pub unasked: u64,
    /// The device wants a confirmation of its answer (DNP3), or refuses (IEC 104).
    pub confirm: u64,
    /// An answer comes in several messages (DNP3), or a command in two steps (IEC 104).
    pub parts: u64,
    /// A request that nobody answers (DNP3), or that goes to every station (IEC 104).
    pub everyone: u64,
    /// A function that nobody knows, or an answer of another kind than usual (DNP3); a command
    /// that is taken back, a read, or a refusal that does not say of what (IEC 104).
    pub strange: u64,
    /// A byte of a message is damaged.
    pub damaged: u64,
    /// The other side says that it got a message, in a packet without data.
    pub told: u64,
    /// The device has another port than usual.
    pub foreign: bool,
    /// The capture lacks so many packets at the start, and the end of the last message.
    pub skipped: usize,
    pub cut: bool,
    /// There are so many exchanges.
    pub exchanges: usize,
    /// The connection is closed or broken off, perhaps while somebody waits.
    pub ends: bool,
}

/// A connection while it goes on.
struct Talk<'a, E> {
    habits: Habits,
    random: &'a mut Random,
    wire: Wire,
    said: Vec<(usize, Range<u32>, What)>,
    refusals: Vec<At>,
    damaged: Vec<At>,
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
            refusals: Vec::new(),
            damaged: Vec::new(),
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
        let tired = self.habits.ends && self.asked >= self.habits.exchanges;
        if tired && self.random.chance(100) {
            return None;
        }
        let ((now, _), event) = self.due.pop_first()?;
        self.now = now;
        Some(event)
    }

    /// As [`Self::say`] for an answer that refuses.
    fn refuse(&mut self, bytes: Vec<u8>, what: What, spoil: Spoil) -> bool {
        self.refusals.push((1, self.wire.next[1]));
        self.say(1, bytes, what, spoil)
    }

    /// Whether the other side can read it.
    fn say(&mut self, side: usize, mut bytes: Vec<u8>, what: What, spoil: Spoil) -> bool {
        let from = self.wire.next[side];
        let damaged = self.random.chance(self.habits.damaged);
        if damaged {
            self.damaged.push((side, from));
            let at = spoil(&bytes, self.random);
            bytes[at] ^= 1 + self.random.below(255) as u8;
        }
        self.wire
            .message(side, &bytes, self.habits.network, self.random);
        self.said.push((side, from..self.wire.next[side], what));
        if self.habits.told > 0 && self.random.chance(self.habits.told) {
            self.wire.send(1 - side, &[]);
        }
        // Some damage is only in the capture.
        !damaged || self.random.chance(500)
    }

    fn end(mut self, port: u16, last: Vec<u8>, what: What) -> (Captured, Truth) {
        if self.habits.cut {
            let from = self.wire.next[1];
            self.wire.send(1, &last[..last.len() / 2]);
            self.said.push((1, from..self.wire.next[1], what));
        }
        if self.habits.ends {
            let side = self.random.below(2) as usize;
            match self.random.below(3) {
                0 => self.wire.close(side),
                kind => self.wire.reset(side, kind == 1),
            }
        }
        let network = self.habits.network;
        let skipped = self.habits.skipped;
        let port = if self.habits.foreign { 40404 } else { port };
        let captured = self.wire.capture(port, skipped, network, self.random);
        let truth = Truth {
            asked: self.asked,
            said: self.said,
            refusals: self.refusals,
            damaged: self.damaged,
        };
        (captured, truth)
    }
}

/// What a pair is called: the first two if it is certain.
pub const PAIRS: [&str; 5] = [
    "matching_identifiers_not_causality",
    "matched_by_order",
    "candidate_unverified_boundary",
    "matched_by_order_unverified_boundary",
    "response_time_before_request",
];

/// How long a client waits.
const SILENCE: u64 = 60;

/// The place of a byte whose damage a reader can notice.
type Spoil = fn(&[u8], &mut Random) -> usize;

pub struct Truth {
    pub asked: usize,
    pub said: Vec<(usize, Range<u32>, What)>,
    /// The answers that refuse what was asked.
    pub refusals: Vec<At>,
    /// The messages that nobody can read, because a byte of them is another one.
    pub damaged: Vec<At>,
}
impl Truth {
    /// Whether the capture has all of an answer that refuses the request, or of one that does not.
    pub fn answers(&self, captured: &Captured, request: usize, refuses: bool) -> bool {
        let said = self.said.iter();
        let mut said = said.filter(|(_, _, what)| *what == What::Answer(request));
        said.any(|(side, range, _)| {
            let bytes = &captured.held[*side][range.start as usize..range.end as usize];
            bytes.iter().all(|h| *h) && self.refusals.contains(&(*side, range.start)) == refuses
        })
    }

    pub fn at(&self, at: &At) -> What {
        let mut said = self.said.iter();
        let found = said.find(|(side, range, _)| (*side, range.start) == *at);
        found.map_or(What::Other, |(_, _, what)| *what)
    }

    /// Whether the capture has all bytes of one of the messages as it was sent, and whether it has
    /// any or shows that it lacks them.
    pub fn held(&self, captured: &Captured, wanted: What) -> (bool, bool) {
        let said = self.said.iter().filter(|(_, _, what)| *what == wanted);
        let held = said.map(|(side, range, _)| {
            let held = &captured.held[*side][range.start as usize..range.end as usize];
            let sent = captured.before[*side]..captured.shown[*side];
            (
                held.iter().all(|h| *h) && !self.damaged.contains(&(*side, range.start)),
                held.contains(&true) || sent.contains(&range.start),
            )
        });
        held.fold((false, false), |a, b| (a.0 || b.0, a.1 || b.1))
    }

    /// How many pairs are certain, and how many are likely.
    pub fn check(&self, captured: &Captured, reported: &[Reported], name: &str) -> [usize; 2] {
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
pub const RUNS: u64 = 3;
pub const SEED: u64 = 0x5bd1_e995_9e37_79b9;

pub fn setting(name: &str, usual: u64) -> u64 {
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
    told: 0,
    foreign: false,
    damaged: 0,
    skipped: 0,
    cut: false,
    exchanges: 60,
    ends: false,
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
pub const KINDS: [(&str, Habits, [usize; 2]); 18] = [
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
        [20, 30],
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
    ("strange", STRANGE, [50, 60]),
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
