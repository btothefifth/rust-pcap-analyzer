//! Operators that command the points of IEC 104 stations over one connection.
use super::{Captured, Habits, Random, Talk, Truth, What, SILENCE};

const EVERY_STATION: u16 = 0xffff;
/// The types of a single command, of an interrogation, of a read, and of a single point.
const COMMAND: u8 = 45;
const INTERROGATION: u8 = 100;
const READ: u8 = 102;
const POINT: u8 = 1;
/// The causes of what an operator sends: to do something, to stop it, to get a value.
const DO: u8 = 6;
const STOP: u8 = 8;
const GET: u8 = 5;
const SELECT: u8 = 0x80;

#[derive(Clone, Copy)]
struct Order {
    n: usize,
    operator: u16,
    kind: u8,
    cause: u8,
    station: u16,
    object: u8,
    value: u8,
}

enum Event {
    Ask(u16),
    /// The operator has waited long enough.
    Late(Order),
    Execute(Order),
    Confirm(Order),
    /// The station has done it.
    Done(Order),
    /// A station reports something, or one side looks whether the other one is there.
    Report,
    Test,
    /// The answer of a side to such a test.
    Alive(usize, usize),
}

/// The numbers of the messages of both sides.
#[derive(Default)]
struct Numbers([u16; 2]);
impl Numbers {
    fn message(&mut self, side: usize, cause: u8, order: Order) -> Vec<u8> {
        let [sent, got] = [self.0[side], self.0[1 - side]].map(|n| (n << 1).to_le_bytes());
        self.0[side] += 1;
        let [low, high] = order.station.to_le_bytes();
        let mut bytes = vec![0x68, 14, sent[0], sent[1], got[0], got[1]];
        bytes.extend([order.kind, 1, cause, 0, low, high]);
        bytes.extend([order.object, 0, 0, order.value]);
        if order.kind == READ {
            bytes[1] -= 1;
            bytes.pop();
        }
        bytes
    }
}

fn plain(function: u8) -> Vec<u8> {
    vec![0x68, 4, function, 0, 0, 0]
}

/// Nothing tells that a type, an address or a value is damaged. What can be noticed is damage to
/// the start, the length, the bits of the control field that are fixed, and the object count.
fn framing(bytes: &[u8], random: &mut Random) -> usize {
    let places: &[usize] = if bytes.len() > 6 {
        &[0, 1, 7]
    } else {
        &[0, 1, 3]
    };
    places[random.below(places.len() as u64) as usize]
}

pub fn talk(habits: Habits, random: &mut Random) -> (Captured, Truth) {
    let mut talk = Talk::new(habits, random);
    let mut numbers = Numbers::default();
    // The order that each operator waits for.
    let mut waits = vec![None; usize::from(habits.stations)];
    talk.asked = 1;
    talk.say(0, plain(0x07), What::Request(0), framing);
    talk.say(1, plain(0x0b), What::Answer(0), framing);
    for operator in 0..habits.stations {
        talk.soon(1..21, Event::Ask(operator));
    }
    if habits.unasked > 0 {
        talk.plan(5, Event::Report);
        talk.plan(5, Event::Test);
    }
    let mut last = Order {
        n: 0,
        operator: 0,
        kind: COMMAND,
        cause: DO,
        station: 1,
        object: 1,
        value: 1,
    };
    while let Some(event) = talk.next() {
        let ended = talk.asked >= habits.exchanges;
        match event {
            Event::Ask(_) | Event::Report | Event::Test | Event::Execute(_) if ended => {}
            Event::Ask(operator) => {
                let mut order = Order {
                    n: 0,
                    operator,
                    kind: COMMAND,
                    cause: DO,
                    station: 1 + talk.random.below(u64::from(habits.stations.min(2))) as u16,
                    object: 1 + talk.random.below(3) as u8,
                    value: talk.random.below(2) as u8,
                };
                if habits.parts > 0 && talk.random.chance(150) {
                    order.kind = INTERROGATION;
                    order.object = 0;
                    order.value = 20 + talk.random.below(3) as u8;
                    if talk.random.chance(5 * habits.everyone) {
                        order.station = EVERY_STATION;
                    }
                } else if talk.random.chance(habits.parts) {
                    order.value |= SELECT;
                } else if talk.random.chance(habits.strange) {
                    (order.kind, order.cause) = (READ, GET);
                }
                if order.cause == DO && talk.random.chance(habits.strange) {
                    order.cause = STOP;
                }
                last = ask(&mut talk, &mut numbers, &mut waits, order);
            }
            Event::Execute(order) => {
                let value = order.value & !SELECT;
                last = ask(
                    &mut talk,
                    &mut numbers,
                    &mut waits,
                    Order { value, ..order },
                );
            }
            Event::Late(order) => {
                if waits[usize::from(order.operator)] == Some(order.n) {
                    if !ended && talk.random.chance(habits.retries) {
                        last = ask(&mut talk, &mut numbers, &mut waits, order);
                    } else {
                        waits[usize::from(order.operator)] = None;
                        talk.plan(1, Event::Ask(order.operator));
                    }
                }
            }
            Event::Confirm(order) => {
                let mut refused = talk.random.chance(habits.confirm / 3);
                let mut cause = order.cause + 1;
                let mut told = order;
                if talk.random.chance(habits.strange) {
                    refused = true;
                    cause = 44 + talk.random.below(4) as u8;
                } else if order.kind == READ {
                    refused = false;
                    (told.kind, cause) = (POINT, GET);
                }
                let bytes = numbers.message(1, cause | (u8::from(refused) << 6), told);
                let what = What::Answer(order.n);
                let heard = match refused {
                    true => talk.refuse(bytes, what, framing),
                    false => talk.say(1, bytes, what, framing),
                };
                if !refused && talk.random.chance(habits.parts) {
                    talk.soon(1..61, Event::Done(order));
                }
                let waits = &mut waits[usize::from(order.operator)];
                if heard && *waits == Some(order.n) {
                    *waits = None;
                    let select =
                        order.cause == DO && order.kind == COMMAND && order.value & SELECT != 0;
                    let next = if select && !refused {
                        Event::Execute(order)
                    } else {
                        Event::Ask(order.operator)
                    };
                    talk.soon(1..21, next);
                }
            }
            Event::Done(order) => {
                let bytes = numbers.message(1, 10, order);
                talk.say(1, bytes, What::Other, framing);
            }
            Event::Report => {
                if talk.random.chance(habits.unasked) {
                    let point = Order {
                        kind: POINT,
                        object: 1,
                        value: 1,
                        station: 1,
                        ..last
                    };
                    let bytes = numbers.message(1, 3, point);
                    talk.say(1, bytes, What::Other, framing);
                }
                talk.plan(10, Event::Report);
            }
            Event::Test => {
                if talk.random.chance(habits.unasked / 2) {
                    let (side, n) = (talk.random.below(2) as usize, talk.asked);
                    talk.asked += 1;
                    if talk.say(side, plain(0x43), What::Request(n), framing) {
                        if side == 0 {
                            talk.device(|| Event::Alive(1, n));
                        } else {
                            talk.plan(3, Event::Alive(0, n));
                        }
                    }
                }
                talk.plan(10, Event::Test);
            }
            Event::Alive(side, n) => {
                talk.say(side, plain(0x83), What::Answer(n), framing);
            }
        }
    }
    // The last thing that the capture has is the first half of a second confirmation.
    let bytes = numbers.message(1, last.cause + 1, last);
    talk.end(2404, bytes, What::Answer(last.n))
}

fn ask(
    talk: &mut Talk<'_, Event>,
    numbers: &mut Numbers,
    waits: &mut [Option<usize>],
    order: Order,
) -> Order {
    let order = Order {
        n: talk.asked,
        ..order
    };
    talk.asked += 1;
    let bytes = numbers.message(0, order.cause, order);
    waits[usize::from(order.operator)] = Some(order.n);
    if talk.say(0, bytes, What::Request(order.n), framing) {
        let each = order.station == EVERY_STATION && talk.random.chance(700);
        let stations = if each {
            1..=talk.habits.stations.min(2)
        } else {
            order.station..=order.station
        };
        for station in stations {
            let confirm = || Event::Confirm(Order { station, ..order });
            if station != order.station && station > 1 && talk.random.chance(300) {
                // This one has a slow line of its own.
                talk.soon(200..1500, confirm());
            } else {
                talk.device(confirm);
            }
        }
    }
    talk.plan(SILENCE, Event::Late(order));
    order
}
