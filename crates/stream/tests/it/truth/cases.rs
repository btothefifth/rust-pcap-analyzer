//! Short conversations, and what both engines say of each message.
use super::engines::{self, Reading};
use super::{At, Captured, Reported};
use pcap_evidence_testkit::dnp3::link_frame;
use pcap_evidence_testkit::talk::{Network, Random, Wire};

const PAIR: &str = "matched_by_order";
const LIKELY: &str = "matched_by_order_unverified_boundary";
const REUSE: &str = "identifier_reuse";
const COMPETING: &str = "competing_observation";
const ANSWER_LOST: &str = "response_may_lie_in_transport_loss";
const REQUEST_LOST: &str = "request_may_lie_in_transport_loss";
const AFTER_LOSS: &str = "transport_discontinuity";
const ELSEWHERE: &str = "response_may_lie_in_another_flow";
const FROM_ELSEWHERE: &str = "request_may_lie_in_another_flow";
const ONLY: &str = "matching_identifiers_not_causality";
const NO_ANSWER: &str = "response_not_observed";
const NO_REQUEST: &str = "request_not_observed";
const PART: &str = "message_incomplete";
const UNKNOWN: &str = "function_or_role_not_supported";

/// The reason, the requests and the responses, each by its number in the conversation.
type Row = (&'static str, Vec<usize>, Vec<usize>);

struct Talk {
    protocol: &'static str,
    wire: Wire,
    starts: Vec<At>,
    numbers: [u8; 2],
}
impl Talk {
    fn new(protocol: &'static str) -> Self {
        Self {
            protocol,
            wire: Wire::default(),
            starts: Vec::new(),
            numbers: [0; 2],
        }
    }

    fn say(&mut self, side: usize, bytes: &[u8]) {
        self.starts.push((side, self.wire.next[side]));
        let mut bytes = bytes.to_vec();
        // The numbers of the IEC 104 messages with content.
        if self.protocol == "iec104" && bytes.len() > 6 {
            bytes[2] = self.numbers[side] << 1;
            self.numbers[side] += 1;
        }
        self.wire.send(side, &bytes);
    }

    /// Both engines say this, in the order of the first messages.
    fn is(self, expected: &[Row]) {
        self.seen(0).is(expected);
    }

    /// A capture on the usual port. It lacks the first packets, of which three open the
    /// connection.
    fn seen(self, skipped: usize) -> Seen {
        let port = if self.protocol == "dnp3" { 20000 } else { 2404 };
        self.on(port, skipped)
    }

    fn on(self, port: u16, skipped: usize) -> Seen {
        let nothing = Network::default();
        Seen {
            protocol: self.protocol,
            captured: self.wire.capture(port, skipped, nothing, &mut Random(1)),
            starts: self.starts,
        }
    }
}

/// A capture of a [`Talk`].
struct Seen {
    protocol: &'static str,
    captured: Captured,
    starts: Vec<At>,
}
impl Seen {
    /// Both engines say this.
    fn is(&self, expected: &[Row]) {
        let snapshot = engines::snapshot(&self.captured, self.protocol);
        self.are(&snapshot, expected);
        self.reads(Reading::WHOLE, expected);
    }

    /// The stream engine says this if it reads the capture in this way.
    fn reads(&self, reading: Reading, expected: &[Row]) {
        let stream = engines::stream(&self.captured, self.protocol, reading);
        self.are(&stream, expected);
    }

    fn are(&self, reported: &[Reported], expected: &[Row]) {
        let number = |at: &At| self.starts.iter().position(|start| start == at).unwrap();
        let numbers = |all: &[At]| all.iter().map(number).collect::<Vec<_>>();
        let rows = reported.iter().map(|one| {
            let [mut asked, mut told] = [&one.requests, &one.responses].map(|side| numbers(side));
            // Of a message of unknown kind, only who sent it is known.
            for at in &one.others {
                [&mut asked, &mut told][at.0].push(number(at));
            }
            (&one.reason[..], asked, told)
        });
        let mut rows: Vec<_> = rows.collect();
        rows.sort_by_key(|(_, asked, told)| asked.iter().chain(told).min().copied());
        assert_eq!(rows, expected);
    }
}

/// READ of class 1 with a number, or its answer with one analog value.
pub(super) fn dnp3(side: usize, number: u8) -> Vec<u8> {
    let control = 0xc0 | number;
    let answer = [0xc0, control, 129, 0, 0, 30, 2, 0, 0, 0, 1, 7, 0];
    match side {
        0 => link_frame(0xc4, 10, 1, &[0xc0, control, 1, 60, 2, 6]),
        _ => link_frame(0x44, 1, 10, &answer),
    }
}

/// An interrogation of a station, or its confirmation.
fn interrogation(side: usize, station: u16) -> Vec<u8> {
    let [low, high] = station.to_le_bytes();
    let mut bytes = vec![0x68, 14, 0, 0, 0, 0, 100, 1, [6, 7][side], 0, low, high];
    bytes.extend([0, 0, 0, 20]);
    bytes
}

/// The command to switch a point on or off, or its confirmation.
fn command(side: usize, on: bool) -> Vec<u8> {
    let mut bytes = vec![0x68, 14, 0, 0, 0, 0, 45, 1, [6, 7][side], 0, 1, 0];
    bytes.extend([9, 0, 0, on.into()]);
    bytes
}

/// Five exchanges. The third answer is what `change` makes of it, and the capture lacks it if
/// that is nothing.
fn five(protocol: &'static str, change: fn(Vec<u8>) -> Option<Vec<u8>>) -> Talk {
    let mut talk = Talk::new(protocol);
    for n in 0..5 {
        let of = |side| match protocol {
            // Two numbers take turns.
            "dnp3" => dnp3(side, n % 2),
            _ => command(side, true),
        };
        talk.say(0, &of(0));
        let answer = if n == 2 { change(of(1)) } else { Some(of(1)) };
        let lost = answer.is_none();
        talk.say(1, &answer.unwrap_or(of(1)));
        if lost {
            talk.wire.lose();
        }
    }
    talk
}

/// The first two of the [`five`] exchanges are certain, whatever comes after them.
fn after_two(rest: &[Row]) -> Vec<Row> {
    let two = [(PAIR, vec![0], vec![1]), (PAIR, vec![2], vec![3])];
    two.into_iter().chain(rest.iter().cloned()).collect()
}

#[test]
fn each_exchange_is_certain_if_nothing_is_missing() {
    for protocol in ["dnp3", "iec104"] {
        five(protocol, Some).is(&after_two(&[
            (PAIR, vec![4], vec![5]),
            (PAIR, vec![6], vec![7]),
            (PAIR, vec![8], vec![9]),
        ]));
    }
}

/// Of a damaged DNP3 frame only its place is known, as of a lost one. The later exchanges are
/// likely.
#[test]
fn a_damaged_dnp3_answer_counts_like_a_lost_one() {
    let value = |mut answer: Vec<u8>| {
        answer[20] ^= 1;
        Some(answer)
    };
    for change in [value, |_| None] {
        five("dnp3", change).is(&after_two(&[
            (REUSE, vec![4], vec![]),
            (LIKELY, vec![6], vec![7]),
            (LIKELY, vec![8], vec![9]),
        ]));
    }
    // With the length damaged, nothing shows where the next frame begins.
    let length = |mut answer: Vec<u8>| {
        answer[2] ^= 1;
        Some(answer)
    };
    five("dnp3", length).is(&after_two(&[
        (ANSWER_LOST, vec![4], vec![]),
        (ANSWER_LOST, vec![6], vec![]),
        (ANSWER_LOST, vec![8], vec![]),
    ]));
}

/// Nothing shows where an IEC 104 message begins after bytes that nobody could read.
#[test]
fn a_damaged_iec_104_message_leaves_only_what_was_complete_before_it() {
    five("iec104", |_| None).is(&after_two(&[
        (ANSWER_LOST, vec![4], vec![]),
        (AFTER_LOSS, vec![6], vec![]),
        (AFTER_LOSS, vec![], vec![7]),
        (AFTER_LOSS, vec![8], vec![]),
        (AFTER_LOSS, vec![], vec![9]),
    ]));
    let start = |mut answer: Vec<u8>| {
        answer[0] = 0;
        Some(answer)
    };
    five("iec104", start).is(&after_two(&[(COMPETING, vec![4, 6, 8], vec![])]));
}

/// A wrong length takes the next messages into this one. They were said, and nobody sees them.
#[test]
fn an_iec_104_message_with_a_wrong_length_hides_the_next_ones() {
    // The message ends where the next one does.
    let whole = |mut answer: Vec<u8>| {
        answer[1] += 16;
        Some(answer)
    };
    five("iec104", whole).is(&after_two(&[(COMPETING, vec![4, 6, 8], vec![9])]));
    // It ends inside the last one.
    let part = |mut answer: Vec<u8>| {
        answer[1] += 20;
        Some(answer)
    };
    five("iec104", part).is(&after_two(&[
        (COMPETING, vec![4, 6, 8], vec![]),
        (PART, vec![], vec![5]),
    ]));
}

/// A message of a type that nobody can read ends with bytes that look like another one. Only the
/// number tells whether that is one.
#[test]
fn an_unknown_iec_104_message_hides_others_only_with_their_number() {
    let talk = |number: u8| {
        let mut talk = Talk::new("iec104");
        talk.say(0, &command(0, true));
        talk.say(1, &command(1, true));
        let mut long = command(1, true);
        let mut inner = long.clone();
        long[1] += 16;
        long[6] = 200;
        inner[2] = number << 1;
        long.extend(inner);
        talk.say(1, &long);
        talk.say(0, &command(0, true));
        talk.say(1, &command(1, true));
        talk
    };
    let first = (PAIR, vec![0], vec![1]);
    talk(7).is(&[
        first.clone(),
        (
            "invalid_or_unsupported_pdu_shape_or_endpoint_role",
            vec![],
            vec![2],
        ),
        (PAIR, vec![3], vec![4]),
    ]);
    // The unknown one has the number 1.
    talk(2).is(&[first, (COMPETING, vec![3], vec![4])]);
}

/// The station answers a test that lies in a message with a wrong length. Without that message
/// it looks like the answer to the test before.
#[test]
fn what_a_wrong_length_hides_can_be_what_an_answer_belongs_to() {
    let test = |function| [0x68, 4, function, 0, 0, 0];
    let mut talk = Talk::new("iec104");
    talk.say(0, &test(0x43));
    // It takes the next test and four bytes more.
    let mut wrong = command(0, true);
    wrong[1] += 6 + 4;
    talk.say(0, &wrong);
    talk.say(0, &test(0x43));
    talk.say(1, &test(0x83));
    talk.say(0, &command(0, false));
    talk.is(&[(COMPETING, vec![0], vec![3]), (PART, vec![1], vec![])]);
}

/// If the capture has only one side of several equal messages, their order leaves nothing open.
#[test]
fn messages_without_any_partner_say_why_each() {
    let four = |side: usize, lost: bool| {
        let mut talk = Talk::new("dnp3");
        for n in 0..4 {
            // The last one has another number, and acknowledges the lost ones.
            let number = if n == 3 { 2 } else { 1 };
            if lost && n > 0 {
                talk.wire.send(1 - side, &dnp3(1 - side, 1));
                talk.wire.lose();
            }
            talk.say(side, &dnp3(side, number));
        }
        talk
    };
    let each = |reason| [0, 1, 2, 3].map(|n| (reason, n));
    for (lost, reason) in [(false, NO_ANSWER), (true, ANSWER_LOST)] {
        four(0, lost).is(&each(reason).map(|(reason, n)| (reason, vec![n], vec![])));
    }
    for (lost, reason) in [(false, NO_REQUEST), (true, REQUEST_LOST)] {
        four(1, lost).is(&each(reason).map(|(reason, n)| (reason, vec![], vec![n])));
    }
}

/// The station has not confirmed the first command, so each confirmation is that of the command
/// before. Only what they repeat can show it.
#[test]
fn a_confirmation_repeats_what_its_command_says() {
    let one_behind = |on: fn(u8) -> bool| {
        let mut talk = Talk::new("iec104");
        talk.say(0, &command(0, on(0)));
        for n in 1..4 {
            talk.say(0, &command(0, on(n)));
            talk.say(1, &command(1, on(n - 1)));
        }
        talk
    };
    one_behind(|n| n % 2 == 0).is(&[(REUSE, vec![0, 1, 3, 5], vec![2, 4, 6])]);
    // If all are the same, nothing shows it, and no pair is certain.
    one_behind(|_| true).is(&[
        (REUSE, vec![0], vec![]),
        (LIKELY, vec![1], vec![2]),
        (LIKELY, vec![3], vec![4]),
        (LIKELY, vec![5], vec![6]),
    ]);
}

/// An interrogation of every station is confirmed by each with its own address.
#[test]
fn a_request_to_every_station_competes_with_those_to_one() {
    const EVERY: u16 = 0xffff;
    let both = |asked, told| {
        let mut talk = Talk::new("iec104");
        for (asked, told) in [(asked, told), (1, 1)] {
            talk.say(0, &interrogation(0, asked));
            talk.say(1, &interrogation(1, told));
        }
        talk
    };
    both(2, 2).is(&[(ONLY, vec![0], vec![1]), (ONLY, vec![2], vec![3])]);
    both(EVERY, 1).is(&[
        (COMPETING, vec![0], vec![]),
        (COMPETING, vec![2], vec![1, 3]),
    ]);
    // Station 1 may have confirmed the first one late.
    both(EVERY, EVERY).is(&[(PAIR, vec![0], vec![1]), (COMPETING, vec![2], vec![3])]);
}

/// After a loss the first bytes are the end of a message, and look like Modbus. The port and the
/// other messages tell what they are.
#[test]
fn a_piece_of_a_connection_has_the_protocol_of_the_others() {
    let mut talk = Talk::new("iec104");
    talk.say(0, &command(0, true));
    talk.say(1, &command(1, true));
    talk.say(0, &command(0, false));
    // The capture has only the second packet of this answer.
    talk.say(1, &[0x68, 34, 0, 0, 0, 0, 11, 1, 3, 0, 1, 0, 5, 0]);
    talk.wire.lose();
    talk.say(
        1,
        &[0, 7, 0, 0, 0, 6, 1, 3, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0],
    );
    talk.say(0, &command(0, true));
    talk.is(&[
        (PAIR, vec![0], vec![1]),
        (COMPETING, vec![2], vec![]),
        (AFTER_LOSS, vec![5], vec![]),
    ]);
}

/// What a station refuses. The refusal says all of the refused message but its cause.
fn asdu(side: usize, cause: u8) -> Vec<u8> {
    let mut bytes = command(side, true);
    bytes[8] = cause;
    bytes
}

/// The causes: do it, as asked, stop it, stopped as asked, all is done, and that the cause is not
/// known.
const DO: u8 = 6;
const DOES: u8 = 7;
const STOP: u8 = 8;
const STOPS: u8 = 9;
const DONE: u8 = 10;
const REFUSES: u8 = 45;

/// A refusal can belong to a request of any cause.
#[test]
fn a_refusal_is_of_the_request_before_it() {
    let talk = |causes: &[(usize, u8)]| {
        let mut talk = Talk::new("iec104");
        for (side, cause) in causes {
            talk.say(*side, &asdu(*side, *cause));
        }
        talk
    };
    talk(&[(0, DO), (1, REFUSES)]).is(&[(ONLY, vec![0], vec![1])]);
    talk(&[(0, STOP), (1, REFUSES)]).is(&[(ONLY, vec![0], vec![1])]);
    talk(&[(0, DO), (1, DOES), (0, STOP), (1, REFUSES)])
        .is(&[(PAIR, vec![0], vec![1]), (PAIR, vec![2], vec![3])]);
    // It can be late, and about the first one.
    talk(&[(0, DO), (0, STOP), (1, REFUSES)])
        .is(&[(REUSE, vec![0], vec![]), (LIKELY, vec![1], vec![2])]);
    // It stops nothing that it was told to do.
    talk(&[(0, DO), (1, STOPS), (0, STOP), (1, REFUSES)]).is(&[(REUSE, vec![0, 2], vec![1, 3])]);
    // What the station does tells which one it refuses.
    talk(&[(0, DO), (0, STOP), (1, REFUSES), (1, STOPS)]).is(&[(REUSE, vec![0, 1], vec![2, 3])]);
    // The request for a value is of no exchange that has a name, but can be refused too.
    talk(&[(0, 5), (1, REFUSES)]).is(&[(UNKNOWN, vec![0], vec![]), (COMPETING, vec![], vec![1])]);
    // So can an answer that nobody asked for.
    for cause in [DOES, STOPS] {
        talk(&[(0, DO), (0, cause), (1, REFUSES)])
            .is(&[(COMPETING, vec![0], vec![2]), (NO_REQUEST, vec![], vec![1])]);
    }
    talk(&[(0, DO), (0, DONE), (1, REFUSES)])
        .is(&[(COMPETING, vec![0], vec![2]), (UNKNOWN, vec![1], vec![])]);
    // That the station itself says so changes nothing.
    talk(&[(0, DO), (1, DOES), (1, DONE), (0, DO), (1, REFUSES)]).is(&[
        (PAIR, vec![0], vec![1]),
        ("activation_termination_not_correlated", vec![], vec![2]),
        (PAIR, vec![3], vec![4]),
    ]);
    // Both sides want the same of each other, and one refuses.
    talk(&[(0, DO), (1, REFUSES), (1, DO), (0, DOES)])
        .is(&[(PAIR, vec![0], vec![1]), (ONLY, vec![2], vec![3])]);
    talk(&[(0, DO), (1, DOES), (0, REFUSES)])
        .is(&[(ONLY, vec![0], vec![1]), (COMPETING, vec![], vec![2])]);
    talk(&[
        (0, DO),
        (1, DOES),
        (1, DO),
        (0, DOES),
        (0, DO),
        (1, REFUSES),
    ])
    .is(&[
        (PAIR, vec![0], vec![1]),
        (ONLY, vec![2], vec![3]),
        (COMPETING, vec![4], vec![5]),
    ]);
}

/// Function 0x83 answers a request about who asks, and nothing here reads its content.
#[test]
fn an_answer_of_a_kind_that_nobody_knows_is_an_answer() {
    let strange = |number: u8| {
        let answer = [0xc0, 0xc0 | number, 0x83, 0, 0];
        link_frame(0x44, 1, 10, &answer)
    };
    let mut talk = Talk::new("dnp3");
    talk.say(0, &dnp3(0, 1));
    talk.say(1, &strange(1));
    talk.say(0, &dnp3(0, 2));
    talk.say(1, &dnp3(1, 2));
    // This one comes besides the answer.
    talk.say(1, &strange(2));
    talk.say(0, &dnp3(0, 3));
    talk.is(&[
        (COMPETING, vec![0], vec![]),
        (UNKNOWN, vec![], vec![1]),
        (ONLY, vec![2], vec![3]),
        (UNKNOWN, vec![], vec![4]),
        (NO_ANSWER, vec![5], vec![]),
    ]);
}

/// The capture begins after the connection. The first packet of the station that it has comes
/// after a place that the request already acknowledges, so there was one between them.
#[test]
fn a_capture_that_begins_later_shows_that_it_lacks_the_first_answer() {
    for protocol in ["dnp3", "iec104"] {
        let of = |side, n| match protocol {
            "dnp3" => dnp3(side, n),
            _ => interrogation(side, 1 + u16::from(n)),
        };
        let talk = |lost| {
            let mut talk = Talk::new(protocol);
            for n in 0..3 {
                talk.say(0, &of(0, n));
                if n > 0 || lost {
                    talk.say(1, &of(1, n));
                }
                if n == 0 && lost {
                    talk.wire.lose();
                }
            }
            talk
        };
        let later = |n| ("candidate_unverified_boundary", vec![n], vec![n + 1]);
        talk(true)
            .seen(3)
            .is(&[(ANSWER_LOST, vec![0], vec![]), later(2), later(4)]);
        talk(false)
            .seen(3)
            .is(&[(NO_ANSWER, vec![0], vec![]), later(1), later(3)]);
    }
}

/// The capture has nothing that the station said. Only what the client acknowledges later shows
/// that this was something: more than the end of the connection, which counts like one byte.
#[test]
fn what_the_client_acknowledges_shows_an_answer_that_the_capture_lacks() {
    let talk = |sent: &[u8]| {
        let mut talk = Talk::new("dnp3");
        talk.say(0, &dnp3(0, 0));
        talk.wire.send(1, sent);
        talk.wire.lose();
        talk.say(0, &dnp3(0, 1));
        talk
    };
    for (sent, reason) in [(&dnp3(1, 0)[..], ANSWER_LOST), (&[0], NO_ANSWER)] {
        let each = [0, 1].map(|n| (reason, vec![n], vec![]));
        talk(sent).seen(3).is(&each);
    }
}

/// The capture has the start of the connection, and two packets in the wrong order.
#[test]
fn an_acknowledgment_before_its_request_does_not_hide_an_answer() {
    let request = dnp3(0, 1);
    let mut talk = Talk::new("dnp3");
    talk.wire.next[0] = request.len() as u32;
    talk.wire.send(1, &[]);
    talk.wire.next[0] = 0;
    talk.say(0, &request);
    talk.is(&[(NO_ANSWER, vec![0], vec![])]);
}

/// The station has acknowledged the request before its sender sends it once more. So the answer
/// can have come before the capture begins.
#[test]
fn a_request_that_is_sent_again_can_have_its_answer_before_the_capture() {
    let mut talk = Talk::new("dnp3");
    talk.say(0, &dnp3(0, 1));
    talk.say(1, &dnp3(1, 1));
    talk.wire.send(1, &[]);
    talk.wire.next[0] = 0;
    talk.wire.send(0, &dnp3(0, 1));
    talk.wire.send(1, &[]);
    talk.seen(3 + 2).is(&[(ANSWER_LOST, vec![0], vec![])]);
}

/// The stream engine looks at a part of the packets at once. What comes in the next part is
/// not missing.
#[test]
fn the_end_of_a_window_is_not_the_end_of_a_connection() {
    let mut talk = Talk::new("dnp3");
    for n in 0..4 {
        talk.say(0, &dnp3(0, n));
        if n < 3 {
            talk.say(1, &dnp3(1, n));
        }
    }
    let seen = talk.seen(0);
    seen.is(&[
        (ONLY, vec![0], vec![1]),
        (ONLY, vec![2], vec![3]),
        (ONLY, vec![4], vec![5]),
        (NO_ANSWER, vec![6], vec![]),
    ]);
    // Three packets open the connection.
    seen.reads(
        Reading::in_windows(6),
        &[
            (ONLY, vec![0], vec![1]),
            (ELSEWHERE, vec![2], vec![]),
            (FROM_ELSEWHERE, vec![], vec![3]),
            ("candidate_unverified_boundary", vec![4], vec![5]),
            (NO_ANSWER, vec![6], vec![]),
        ],
    );
}

/// Without the port only the content tells the protocol. The first answer is damaged, so that
/// the direction does not begin like a message.
#[test]
fn a_connection_on_another_port_has_one_protocol() {
    for protocol in ["dnp3", "iec104"] {
        let damaged = |mut answer: Vec<u8>| {
            answer[0] = 0;
            answer
        };
        let of = |side, n| match protocol {
            "dnp3" => dnp3(side, n),
            _ => interrogation(side, 1 + u16::from(n)),
        };
        let mut talk = Talk::new(protocol);
        talk.say(0, &of(0, 0));
        talk.say(1, &damaged(of(1, 0)));
        talk.say(0, &of(0, 1));
        talk.say(1, &of(1, 1));
        let expected = match protocol {
            "dnp3" => [
                (ANSWER_LOST, vec![0], vec![]),
                ("candidate_unverified_boundary", vec![2], vec![3]),
            ],
            // Nothing shows where the messages of the station go on.
            _ => [(COMPETING, vec![0], vec![]), (COMPETING, vec![2], vec![])],
        };
        talk.on(40404, 0).reads(Reading::WITHOUT_PORTS, &expected);
    }
}

/// What nobody knows is no partner of a message that comes later.
#[test]
fn an_unknown_message_is_of_no_exchange_that_begins_after_it() {
    let unknown = |side: usize, function: u8| {
        let (from, to, control) = [(1, 10, 0xc4), (10, 1, 0x44)][side];
        link_frame(control, to, from, &[0xc0, 0xc1, function, 0, 0])
    };
    let mut talk = Talk::new("dnp3");
    talk.say(1, &unknown(1, 0x83));
    talk.say(0, &dnp3(0, 1));
    talk.is(&[(UNKNOWN, vec![], vec![0]), (NO_ANSWER, vec![1], vec![])]);
    // The other way round, with the request to prove who asks.
    let mut talk = Talk::new("dnp3");
    talk.say(1, &dnp3(1, 1));
    talk.say(0, &unknown(0, 0x20));
    talk.is(&[(NO_REQUEST, vec![], vec![0]), (UNKNOWN, vec![1], vec![])]);
    // Between a request and its answer the station asks who that is, and the client says it.
    let mut talk = Talk::new("dnp3");
    talk.say(0, &dnp3(0, 1));
    talk.say(1, &unknown(1, 0x83));
    talk.say(0, &unknown(0, 0x20));
    talk.say(1, &dnp3(1, 1));
    talk.is(&[
        (ONLY, vec![0], vec![3]),
        (UNKNOWN, vec![], vec![1]),
        (UNKNOWN, vec![2], vec![]),
    ]);
}
