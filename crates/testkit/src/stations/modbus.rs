//! A Modbus client that reads and writes the registers of several units over one connection.
use super::{Captured, Habits, Random, Talk, Truth, What, SILENCE};
use crate::modbus::adu;

/// Every unit takes a write to this one, and none answers.
const EVERY_UNIT: u8 = 0;
const READ: u8 = 3;
const WRITE: u8 = 6;

/// Request `n` is about register `n`.
#[derive(Clone, Copy)]
struct Poll {
    n: usize,
    unit: u8,
    id: u16,
    function: u8,
}

enum Event {
    Ask(u8),
    /// The client has waited long enough.
    Late(Poll),
    Answer(Poll),
}

/// What can be noticed is damage to the protocol number or to the length.
fn framing(_: &[u8], random: &mut Random) -> usize {
    [2, 4, 5][random.below(3) as usize]
}

pub fn talk(habits: Habits, random: &mut Random) -> (Captured, Truth) {
    let mut talk = Talk::new(habits, random);
    // The request that each unit has to answer.
    let mut waits = vec![None; usize::from(habits.stations)];
    let mut last = None;
    for unit in 0..habits.stations {
        talk.soon(0..20, Event::Ask(unit as u8));
    }
    while let Some(event) = talk.next() {
        let ended = talk.asked >= habits.exchanges;
        match event {
            Event::Ask(_) if ended => {}
            Event::Ask(unit) => {
                let mut poll = Poll {
                    n: 0,
                    unit: 1 + unit,
                    // Some clients use few numbers again and again.
                    id: match habits.strange {
                        0 => talk.asked as u16,
                        _ => talk.asked as u16 % 3,
                    },
                    function: READ,
                };
                if talk.random.chance(habits.parts) {
                    poll.function = WRITE;
                }
                if talk.random.chance(habits.everyone) {
                    (poll.unit, poll.function) = (EVERY_UNIT, WRITE);
                    ask(&mut talk, poll);
                    talk.plan(10, Event::Ask(unit));
                    continue;
                }
                last = Some(wait(&mut talk, &mut waits, poll));
            }
            Event::Late(poll) => {
                if waits[usize::from(poll.unit) - 1] == Some(poll.n) {
                    if !ended && talk.random.chance(habits.retries) {
                        last = Some(wait(&mut talk, &mut waits, poll));
                    } else {
                        waits[usize::from(poll.unit) - 1] = None;
                        talk.plan(1, Event::Ask(poll.unit - 1));
                    }
                }
            }
            Event::Answer(poll) => {
                let what = What::Answer(poll.n);
                let heard = if talk.random.chance(habits.confirm / 3) {
                    let pdu = [0x80 | poll.function, 2];
                    talk.refuse(adu(poll.id, poll.unit, &pdu), what, framing)
                } else {
                    talk.say(1, answer(poll), what, framing)
                };
                let waits = &mut waits[usize::from(poll.unit) - 1];
                if heard && *waits == Some(poll.n) {
                    *waits = None;
                    talk.soon(1..21, Event::Ask(poll.unit - 1));
                }
            }
        }
    }
    // The last thing that the capture has is the first half of a second answer.
    let (bytes, what) = last.map_or((Vec::new(), What::Other), |last| {
        (answer(last), What::Answer(last.n))
    });
    talk.end(502, bytes, what)
}

fn pdu(poll: Poll, end: [u8; 2]) -> Vec<u8> {
    let [high, low] = (poll.n as u16).to_be_bytes();
    vec![poll.function, high, low, end[0], end[1]]
}

fn answer(poll: Poll) -> Vec<u8> {
    let [high, low] = (poll.n as u16).to_be_bytes();
    let pdu = match poll.function {
        READ => vec![READ, 2, high, low],
        _ => pdu(poll, [0, 7]),
    };
    adu(poll.id, poll.unit, &pdu)
}

fn ask(talk: &mut Talk<'_, Event>, poll: Poll) -> (Poll, bool) {
    let poll = Poll {
        n: talk.asked,
        ..poll
    };
    talk.asked += 1;
    let end = if poll.function == READ {
        [0, 1]
    } else {
        [0, 7]
    };
    let bytes = adu(poll.id, poll.unit, &pdu(poll, end));
    let heard = talk.say(0, bytes, What::Request(poll.n), framing);
    (poll, heard)
}

fn wait(talk: &mut Talk<'_, Event>, waits: &mut [Option<usize>], poll: Poll) -> Poll {
    let (poll, heard) = ask(talk, poll);
    waits[usize::from(poll.unit) - 1] = Some(poll.n);
    if heard {
        talk.device(|| Event::Answer(poll));
    }
    talk.plan(SILENCE, Event::Late(poll));
    poll
}
