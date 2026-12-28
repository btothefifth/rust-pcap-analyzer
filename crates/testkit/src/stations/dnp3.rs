//! A DNP3 master that polls its stations, one request at a time for each.
use super::{Captured, Habits, Random, Talk, Truth, What, SILENCE};
use crate::dnp3::link_frame;

/// The function codes of READ, DIRECT OPERATE, and DIRECT OPERATE without an answer.
const FUNCTIONS: [u8; 3] = [1, 5, 6];
/// One that the standard does not have. A station answers that it does not know it.
const UNKNOWN: u8 = 0x70;
/// RESPONSE, and the answer of a station that wants to know who asks.
const ANSWERS: [u8; 2] = [0x81, 0x83];
const EVERY_STATION: u16 = 0xffff;

#[derive(Clone, Copy)]
struct Poll {
    n: usize,
    station: u16,
    sequence: u8,
    function: u8,
}

enum Event {
    Ask(u16),
    /// The master has waited long enough.
    Late(Poll),
    /// A part of the answer.
    Answer(Poll, u8),
    /// The master confirms what a station said, which has such a control byte.
    Confirm(u16, u8),
    /// A station reports something, or the master looks whether the link is there.
    Report(u16),
    Check(u16),
}

/// What the master knows of a station.
#[derive(Clone, Copy, Default)]
struct State {
    sequence: u8,
    waits: bool,
    reports: u8,
}

/// The link frames with what one side says to the other.
fn frames(side: usize, station: u16, message: &[u8]) -> Vec<u8> {
    let [to, from] = [[station, 1], [1, station]][side];
    let pieces: Vec<&[u8]> = message.chunks(249).collect();
    let frame = |(at, piece): (usize, &&[u8])| {
        let first = u8::from(at == 0) << 6;
        let last = u8::from(at + 1 == pieces.len()) << 7;
        let user = [&[last | first | at as u8], *piece].concat();
        link_frame([0xc4, 0x44][side], to, from, &user)
    };
    pieces.iter().enumerate().flat_map(frame).collect()
}

fn anywhere(bytes: &[u8], random: &mut Random) -> usize {
    random.below(bytes.len() as u64) as usize
}

fn request(poll: Poll) -> Vec<u8> {
    let objects: &[u8] = match poll.function {
        1 | UNKNOWN => &[60, 2, 6],
        _ => &[12, 1, 0x17, 1, 5, 3, 1, 100, 0, 0, 0, 0, 0, 0, 0, 0],
    };
    [&[0xc0 | poll.sequence, poll.function], objects].concat()
}

/// A part of an answer has a few analog values, or so many that it needs two link frames.
fn answer(poll: Poll, part: u8, more: bool, confirm: bool, long: bool, function: u8) -> Vec<u8> {
    let mut control = (u8::from(part == 0) << 7) | (u8::from(!more) << 6);
    control |= (u8::from(confirm) << 5) | ((poll.sequence + part) % 16);
    let last = if long { 139 } else { 1 };
    if poll.function == UNKNOWN {
        return vec![control, function, 0, 1];
    }
    let mut bytes = vec![control, function, 0, 0, 30, 2, 0, 0, last];
    (0..=last).for_each(|at| bytes.extend([1, at, 0]));
    bytes
}

pub fn talk(habits: Habits, random: &mut Random) -> (Captured, Truth) {
    let mut talk = Talk::new(habits, random);
    let mut states = vec![State::default(); usize::from(habits.stations)];
    for station in 0..habits.stations {
        talk.soon(0..20, Event::Ask(station));
        if habits.unasked > 0 {
            talk.plan(5, Event::Report(station));
            talk.plan(5, Event::Check(station));
        }
    }
    // The last request that a device answers.
    let mut last = None;
    while let Some(event) = talk.next() {
        let ended = talk.asked >= habits.exchanges;
        match event {
            Event::Ask(_) | Event::Report(_) | Event::Check(_) if ended => {}
            Event::Ask(station) => {
                let state = &mut states[usize::from(station)];
                state.sequence = (state.sequence + 1) % 16;
                let of = |chance| if chance { FUNCTIONS[2] } else { FUNCTIONS[0] };
                let mut function = of(talk.random.chance(habits.everyone));
                if habits.parts > 0 && talk.random.chance(300) {
                    function = FUNCTIONS[1];
                }
                if talk.random.chance(habits.strange / 2) {
                    function = UNKNOWN;
                }
                let poll = Poll {
                    n: 0,
                    station,
                    sequence: state.sequence,
                    function,
                };
                let poll = ask(&mut talk, &mut states, poll);
                last = Some(poll).filter(answers).or(last);
            }
            Event::Late(poll) => {
                let state = &mut states[usize::from(poll.station)];
                if state.waits && state.sequence == poll.sequence && last_of(&talk, poll) {
                    state.waits = false;
                    if !ended && talk.random.chance(habits.retries) {
                        last = Some(ask(&mut talk, &mut states, poll));
                    } else {
                        talk.plan(1, Event::Ask(poll.station));
                    }
                }
            }
            Event::Answer(poll, part) => {
                let more = part < 2 && talk.random.chance(habits.parts);
                let confirm = more || talk.random.chance(habits.confirm);
                let long = habits.parts > 0 && talk.random.chance(100);
                let what = if part == 0 {
                    What::Answer(poll.n)
                } else {
                    What::Other
                };
                let strange = part == 0 && !more && talk.random.chance(habits.strange / 2);
                let function = ANSWERS[usize::from(strange)];
                let bytes = answer(poll, part, more, confirm, long, function);
                let bytes = frames(1, 10 + poll.station, &bytes);
                let heard = match poll.function {
                    UNKNOWN => talk.refuse(bytes, what, anywhere),
                    _ => talk.say(1, bytes, what, anywhere),
                };
                let sequence = (poll.sequence + part) % 16;
                if more {
                    talk.plan(6, Event::Answer(poll, part + 1));
                }
                if !heard {
                    continue;
                }
                if confirm {
                    let after = 1 + talk.random.below(4);
                    talk.plan(after, Event::Confirm(poll.station, 0xc0 | sequence));
                }
                // The master cannot know which of two requests with one number is answered.
                let state = &mut states[usize::from(poll.station)];
                if !more && state.waits && state.sequence == poll.sequence {
                    state.waits = false;
                    state.sequence = sequence;
                    talk.soon(5..25, Event::Ask(poll.station));
                }
            }
            Event::Confirm(station, control) => {
                let bytes = frames(0, 10 + station, &[control, 0]);
                talk.say(0, bytes, What::Other, anywhere);
            }
            Event::Report(station) => {
                if talk.random.chance(habits.unasked) {
                    let state = &mut states[usize::from(station)];
                    state.reports = (state.reports + 1) % 16;
                    let control = 0xf0 | state.reports;
                    let bytes = [control, 130, 0, 0, 2, 1, 0x28, 1, 0, 5, 0, 0x81];
                    if talk.say(1, frames(1, 10 + station, &bytes), What::Other, anywhere) {
                        talk.plan(2, Event::Confirm(station, 0xd0 | state.reports));
                    }
                }
                talk.plan(20, Event::Report(station));
            }
            Event::Check(station) => {
                if talk.random.chance(habits.unasked / 4) {
                    let ask = link_frame(0xc9, 10 + station, 1, &[]);
                    talk.say(0, ask, What::Other, anywhere);
                    let answer = link_frame(0x0b, 1, 10 + station, &[]);
                    talk.say(1, answer, What::Other, anywhere);
                }
                talk.plan(20, Event::Check(station));
            }
        }
    }
    // The last thing that the capture has is the first half of a second answer.
    let (bytes, what) = last.map_or((Vec::new(), What::Other), |last| {
        let bytes = answer(last, 0, false, false, false, ANSWERS[0]);
        (frames(1, 10 + last.station, &bytes), What::Answer(last.n))
    });
    talk.end(20000, bytes, what)
}

fn answers(poll: &Poll) -> bool {
    poll.function != FUNCTIONS[2]
}

/// Whether the master sent no other request with that number since.
fn last_of(talk: &Talk<'_, Event>, poll: Poll) -> bool {
    let later = |event: &Event| matches!(event, Event::Late(p) if p.station == poll.station);
    !talk.due.values().any(later)
}

fn ask(talk: &mut Talk<'_, Event>, states: &mut [State], poll: Poll) -> Poll {
    let poll = Poll {
        n: talk.asked,
        ..poll
    };
    talk.asked += 1;
    let everyone = poll.function == FUNCTIONS[2] && talk.random.chance(500);
    let to = if everyone {
        EVERY_STATION
    } else {
        10 + poll.station
    };
    let bytes = frames(0, to, &request(poll));
    let heard = talk.say(0, bytes, What::Request(poll.n), anywhere);
    if poll.function == FUNCTIONS[2] {
        talk.plan(10, Event::Ask(poll.station));
        return poll;
    }
    states[usize::from(poll.station)].waits = true;
    if heard {
        talk.device(|| Event::Answer(poll, 0));
    }
    talk.plan(SILENCE, Event::Late(poll));
    poll
}
