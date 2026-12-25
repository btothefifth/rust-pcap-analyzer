//! Random connections with everything that disturbs a decoder, and the truth about them. A
//! pair that is called certain must be a true one, however the connection is divided.
use crate::parts::{answer, is_sure, request, Link, Run};
use pcap_evidence_testkit::json::Value;
use std::collections::VecDeque;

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
    /// A message comes in two segments, or two messages in one.
    split: u64,
    joined: u64,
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
        } else if random.chance(habits.split) {
            let cut = 1 + random.below(bytes.len() as u64 - 1) as usize;
            self.send(side, &bytes[..cut]);
            self.send(side, &bytes[cut..]);
        } else {
            self.send(side, bytes);
        }
    }
}

/// The capture of a connection with so many polls. Poll N reads register N, whose value is N.
fn connection(polls: u16, habits: Habits, random: &mut Random) -> Vec<u8> {
    let mut wire = Wire::default();
    let mut waiting = VecDeque::new();
    for n in 0..polls {
        let id = n % habits.identifiers;
        wire.message(0, &request(id, n), habits, random);
        if !random.chance(habits.silent) {
            waiting.push_back(n);
        }
        let mut most = random.below(habits.depth) as usize;
        most += usize::from(random.chance(habits.late));
        if n + 1 == polls {
            most = 0;
        }
        while waiting.len() > most {
            let n = waiting.pop_front().unwrap();
            wire.message(1, &answer(n % habits.identifiers, n), habits, random);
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
    for packet in packets {
        if !random.chance(habits.lost) {
            link.sequence[packet.side] = start[packet.side] + packet.sequence;
            link.sequence[1 - packet.side] = start[1 - packet.side] + packet.acknowledged;
            link.packet(packet.side, 0x18, &packet.bytes);
        }
    }
    link.source.bytes()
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
        assert_eq!((asked.len(), answered.len()), (1, 2));
        assert_eq!(asked[0], answered[0], "a certain pair is not a true one");
        polls.push(asked[0]);
    }
    polls.sort_unstable();
    polls
}

/// So many connections of each kind. A longer run is worth it after a change to the rules.
const RUNS: usize = 3;

#[test]
fn a_certain_pair_is_a_true_one_however_the_connection_is_divided() {
    let mut random = Random(0x5bd1_e995_9e37_79b9);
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
        split: 200,
        joined: 200,
        ..calm
    };
    let unruly = Habits {
        split: 200,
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
    // Of the polls so many of a hundred have to be certain: in the whole, and in parts. An
    // edge between two halves of a message, or two packets in the wrong order, costs some.
    let cases = [
        ("calm", calm, [100, 100]),
        ("unique", unique, [100, 100]),
        ("crowded", crowded, [100, 95]),
        ("unruly", unruly, [100, 85]),
        ("silent", silent, [0, 0]),
        ("idle", Habits { kept: 100, ..calm }, [100, 100]),
    ];
    let kinds = cases.into_iter().flat_map(|(name, habits, least)| {
        let disturbed = least[1] < 100;
        let lossy = Habits { lost: 5, ..habits };
        let many = Habits {
            identifiers: 7,
            depth: 3,
            late: 100,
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
        for _ in 0..RUNS {
            let run = Run::new(&connection(120, habits, &mut random));
            all += 120;
            whole += certain(&run.bundles(None)).len();
            let size = 20 + random.below(120);
            let docs = run.parts(size, 1 << 20).into_iter();
            let docs: Vec<_> = docs.flat_map(|part| run.bundles(Some(part))).collect();
            let polls = certain(&docs);
            assert!(polls.windows(2).all(|two| two[0] != two[1]), "{name}");
            parts += polls.len();
        }
        println!("{name} {habits:?}: {whole} of {all} certain in the whole, {parts} in parts");
        for (certain, least) in [whole, parts].into_iter().zip(least) {
            assert!(certain * 100 >= all * least, "{name}");
        }
    }
}
