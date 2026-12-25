//! Which exchanges both engines still pair by order when the capture lacks packets.
//!
//! A client polls a device over one connection. Request number `n` reads address `n`, and
//! its response has the value `n`, so each message and each pair can be recognized
//! whatever the engines make of it.
use super::*;
use pcap_evidence::{correlate::MessageRef, engine::ApplicationData};
use pcap_evidence_testkit::{
    modbus::adu,
    tiny_capture::{capture, tcp},
};

/// A pair with everything before it in the capture, from the start of the connection on.
const SURE: &str = "matched_by_order";
const PAIR: &str = "matched_by_order_unverified_boundary";
const NO_REQUEST: &str = "request_may_lie_in_transport_loss";
const NO_RESPONSE: &str = "response_may_lie_in_transport_loss";
const REUSE: &str = "identifier_reuse";
const UNIQUE: &str = "candidate_unverified_boundary";
const WHOLE: &str = "matching_identifiers_not_causality";
const UNKNOWN: &str = "invalid_or_unsupported_pdu_shape_or_endpoint_role";

/// A connection whose capture can lack messages.
struct Connection {
    frames: Vec<Vec<u8>>,
    sent: [u32; 2],
    messages: u16,
    /// Every so many polls, one reads two registers instead of one.
    longer: u16,
}
impl Connection {
    fn new(handshake: bool) -> Self {
        let mut frames = vec![tcp(false, 100, 0, 2, &[]), tcp(true, 500, 101, 0x12, &[])];
        frames.truncate(if handshake { 2 } else { 0 });
        Self {
            frames,
            sent: [101, 501],
            messages: 0,
            longer: u16::MAX,
        }
    }
    /// A request or response number `value` with one register, or now and then two.
    fn send(&mut self, response: bool, identifier: u16, value: u16, captured: bool) {
        let registers = 1 + u8::from((value + 1) % self.longer == 0);
        let pdu = if response {
            answer(value, registers)
        } else {
            ask(value, registers)
        };
        self.message(response, identifier, &pdu, captured);
    }
    /// The other side gets each message at once.
    fn message(&mut self, response: bool, identifier: u16, pdu: &[u8], captured: bool) {
        let bytes = adu(identifier, 1, pdu);
        let [own, other] = [usize::from(response), usize::from(!response)];
        if captured {
            let frame = tcp(response, self.sent[own], self.sent[other], 0x18, &bytes);
            self.frames.push(frame);
        }
        self.sent[own] += bytes.len() as u32;
        self.messages += 1;
    }
}

fn ask(value: u16, registers: u8) -> Vec<u8> {
    let [high, low] = value.to_be_bytes();
    vec![3, high, low, 0, registers]
}
fn answer(value: u16, registers: u8) -> Vec<u8> {
    let [high, low] = value.to_be_bytes();
    let mut pdu = vec![3, 2 * registers, high, low];
    pdu.resize(2 + 2 * usize::from(registers), 0);
    pdu
}
/// A write of several registers from address `value`, or the response to it.
fn write(value: u16, registers: u8, response: bool) -> Vec<u8> {
    let [high, low] = value.to_be_bytes();
    let mut pdu = vec![16, high, low, 0, registers];
    if !response {
        pdu.push(2 * registers);
        pdu.resize(6 + 2 * usize::from(registers), 0);
    }
    pdu
}

fn config() -> Config {
    Config {
        tunnels: Some(Tunnels::default()),
        modbus_ports: vec![2000],
        ..Config::default()
    }
}

/// The transactions in the order of their messages: the numbers of the requests and of the
/// responses, and the reason. Both engines have to agree on them.
fn transactions(name: &str, bytes: &[u8]) -> Vec<([Vec<u16>; 2], &'static str)> {
    let base = config();
    let analysis = pcap_evidence::engine::analyze(bytes, base.clone()).unwrap();
    let number = |r: &MessageRef| {
        let ApplicationData::Modbus(m) = &analysis.applications()[r.application].data else {
            panic!("{name}: a transaction without a Modbus message");
        };
        let data = m.messages[r.message].raw().data();
        let at = if data[7] == 3 && data.len() != 12 {
            9
        } else {
            8
        };
        u16::from_be_bytes([data[at], data[at + 1]])
    };
    let mut transactions: Vec<_> = analysis
        .transactions
        .iter()
        .map(|t| {
            let sides = [&t.requests, &t.responses];
            let numbers = sides.map(|side| side.iter().map(number).collect::<Vec<_>>());
            (numbers, t.verdict.reason())
        })
        .collect();
    transactions.sort_by_key(|(numbers, _)| numbers.iter().flatten().min().copied());
    let comparison = diff::compare(
        &snapshot::reduce(bytes, &base),
        &stream::reduce(bytes, &stream_config(&base)),
    );
    let rows = allowlist::rows();
    for difference in comparison.differences {
        assert!(
            allowlist::explain(&rows, "lossy", &difference).is_ok(),
            "{name}: {difference:?}"
        );
    }
    transactions
}

/// `R` is a request and `S` a response with one identifier, `r` and `s` with another one.
/// With the first identifier, `L` and `l` are a read of twelve registers and its response,
/// `X` is a refusal, `D` and `d` are a request and a response that the decoder does not know,
/// `W` and `A` a write of two registers and its response, and `M` and `m` one of six.
/// The capture lacks what is in parentheses. Messages are numbered from 1. The response to a
/// write has the number of the write.
fn read(messages: &str, handshake: bool) -> Vec<(String, &'static str)> {
    let mut connection = Connection::new(handshake);
    let mut captured = true;
    for kind in messages.chars() {
        match kind {
            '(' | ')' => captured = kind == ')',
            _ => {
                let n = connection.messages + 1;
                let [high, low] = n.to_be_bytes();
                let (response, pdu) = match kind {
                    'R' | 'r' => (false, ask(n, 1)),
                    'S' | 's' => (true, answer(n, 1)),
                    'L' => (false, ask(n, 12)),
                    'l' => (true, answer(n, 12)),
                    'X' => (true, vec![0x83, 2]),
                    'D' | 'd' => (kind == 'd', vec![8, high, low, 0, 0]),
                    'W' => (false, write(n, 2, false)),
                    'A' => (true, write(n - 1, 2, true)),
                    'M' => (false, write(n, 6, false)),
                    'm' => (true, write(n - 1, 6, true)),
                    _ => panic!("{kind}"),
                };
                let identifier = u16::from("rs".contains(kind));
                connection.message(response, identifier, &pdu, captured);
            }
        }
    }
    transactions(messages, &capture(&connection.frames))
        .into_iter()
        .map(|(sides, reason)| {
            let list = |side: &Vec<u16>| {
                let numbers: Vec<_> = side.iter().map(u16::to_string).collect();
                numbers.join("+")
            };
            let [requests, responses] = sides.each_ref().map(list);
            (format!("{requests}>{responses}"), reason)
        })
        .collect()
}

#[track_caller]
fn check(messages: &str, handshake: bool, expected: &[(&str, &'static str)]) {
    // Without the start of the connection nothing is sure.
    let reason = |reason| {
        if handshake || reason != SURE {
            reason
        } else {
            PAIR
        }
    };
    let expected = expected.iter().map(|(n, r)| (n.to_string(), reason(*r)));
    let expected: Vec<_> = expected.collect();
    assert_eq!(read(messages, handshake), expected, "{messages}");
}

#[test]
fn a_lost_message_leaves_the_other_exchanges_paired() {
    for handshake in [true, false] {
        // A request is lost, a response, both of one exchange, and parts of two.
        check(
            "RS(R)SRS",
            handshake,
            &[("1>2", SURE), (">4", NO_REQUEST), ("5>6", PAIR)],
        );
        check(
            "RSR(S)RS",
            handshake,
            &[("1>2", SURE), ("3>", NO_RESPONSE), ("5>6", PAIR)],
        );
        check("RS(RS)RS", handshake, &[("1>2", SURE), ("5>6", PAIR)]);
        check(
            "RSR(SR)SRS",
            handshake,
            &[
                ("1>2", SURE),
                ("3>", NO_RESPONSE),
                (">6", NO_REQUEST),
                ("7>8", PAIR),
            ],
        );
        // One gap in the stream of the requests, which the responses acknowledge in parts.
        check(
            "RS(R)S(R)SRS",
            handshake,
            &[
                ("1>2", SURE),
                (">4", NO_REQUEST),
                (">6", NO_REQUEST),
                ("7>8", PAIR),
            ],
        );
        check(
            "RSR(S)R(S)RS",
            handshake,
            &[
                ("1>2", SURE),
                ("3>", NO_RESPONSE),
                ("5>", NO_RESPONSE),
                ("7>8", PAIR),
            ],
        );
        // Exchanges with another identifier in between.
        check(
            "RSr(s)RSrs(R)SrsRS",
            handshake,
            &[
                ("1>2", SURE),
                ("3>", NO_RESPONSE),
                ("5>6", PAIR),
                ("7>8", PAIR),
                (">10", NO_REQUEST),
                ("11>12", PAIR),
                ("13>14", PAIR),
            ],
        );
    }
    check("(RS)RSRS", true, &[("3>4", PAIR), ("5>6", PAIR)]);
}

#[test]
fn after_a_loss_a_client_that_does_not_wait_for_each_response_leaves_possible_pairs() {
    // What was complete before the loss stands. The connection shows somewhere that a request
    // did not wait for a response, so a later one can answer the request before.
    check(
        "RSRRSSRS(RS)RS",
        true,
        &[
            ("1>2", SURE),
            ("3+4>5+6", REUSE),
            ("7>8", SURE),
            ("11>12", PAIR),
        ],
    );
    check(
        "RSRS(RS)RSRRSSRS",
        true,
        &[
            ("1>2", SURE),
            ("3>4", SURE),
            ("7>8", PAIR),
            ("9+10>11+12", REUSE),
            ("13>14", PAIR),
        ],
    );
    // Only bytes of requests are missing between a request and a response, or before a
    // request. So two requests were under way.
    check(
        "RSR(R)SSRS",
        true,
        &[("1>2", SURE), ("3>5+6", REUSE), ("7>8", PAIR)],
    );
    check(
        "RS(R)RSSRS",
        true,
        &[("1>2", SURE), ("4>5+6", REUSE), ("7>8", PAIR)],
    );
    // The first request with the other identifier never gets a response.
    check(
        "RSrRS(RS)RS",
        true,
        &[
            ("1>2", SURE),
            ("3>", NO_RESPONSE),
            ("4>5", SURE),
            ("8>9", PAIR),
        ],
    );
    // A response has the identifier of an exchange that is over.
    check(
        "RSrs(RS)RsrS",
        true,
        &[
            ("1>2", SURE),
            ("3>4", SURE),
            ("7>10", REUSE),
            ("9>8", REUSE),
        ],
    );
}

#[test]
fn a_request_without_a_response_leaves_possible_pairs_across_losses() {
    // One response is lost, and later a request gets none.
    check(
        "RSR(S)RSRRSRS",
        true,
        &[
            ("1>2", SURE),
            ("3>", REUSE),
            ("5>6", PAIR),
            ("7>", REUSE),
            ("8>9", PAIR),
            ("10>11", PAIR),
        ],
    );
    // The lost request is the one that the next response follows.
    check(
        "RSRRSR(R)SRSR",
        true,
        &[
            ("1>2", SURE),
            ("3>", REUSE),
            ("4>5", PAIR),
            ("6>8", REUSE),
            ("9>10", PAIR),
            ("11>", NO_RESPONSE),
        ],
    );
}

#[test]
fn a_contradiction_leaves_nothing_paired_by_order_if_the_start_was_not_captured() {
    // A device that was one answer behind before the capture began looks the same up to the
    // loss. The two responses at the end show it.
    check("RSRS(RS)RSS", false, &[("1+3+7>2+4+8+9", REUSE)]);
    check("RSR(S)S", false, &[("1+3>2+5", REUSE)]);
    let start = [("1>2", SURE), ("3>4", SURE), ("7>8+9", REUSE)];
    check("RSRS(RS)RSS", true, &start);
}

#[test]
fn a_repeated_identifier_does_not_pair_messages_of_two_exchanges() {
    // The capture has one request and one response with the second identifier. The bytes
    // between them show that they belong to two exchanges.
    check(
        "RSr(s)RS(r)sRS",
        true,
        &[
            ("1>2", SURE),
            ("3>", NO_RESPONSE),
            ("5>6", PAIR),
            (">8", NO_REQUEST),
            ("9>10", PAIR),
        ],
    );
    // Without a client that waits, they may.
    check(
        "RSr(s)RS(r)sRRSS",
        true,
        &[
            ("1>2", SURE),
            ("3>8", REUSE),
            ("5>6", PAIR),
            ("9+10>11+12", REUSE),
        ],
    );
    // One identifier for all functions, each of which the capture holds only once.
    check(
        "WAR(S)(R)S",
        true,
        &[("1>1", WHOLE), ("3>", NO_RESPONSE), (">6", NO_REQUEST)],
    );
    // No identifier is used twice here.
    check("RSr(RS)s", true, &[("1>2", WHOLE), ("3>6", UNIQUE)]);
}

#[test]
fn a_response_at_the_end_of_a_window_can_answer_a_request_that_the_capture_lacks() {
    // The last response acknowledges the lost request too. The window ends before that
    // proves a loss.
    for (identifiers, reasons) in [
        ([0, 0, 0], ["matched_by_order", "identifier_reuse"]),
        (
            [1, 2, 2],
            [
                "matching_identifiers_not_causality",
                "candidate_unverified_boundary",
            ],
        ),
    ] {
        let mut connection = Connection::new(true);
        let [a, b, c] = identifiers;
        for (response, identifier, value, captured) in [
            (false, a, 0, true),
            (true, a, 0, true),
            (false, b, 1, true),
            (false, c, 2, false),
            (true, c, 2, true),
        ] {
            connection.send(response, identifier, value, captured);
        }
        let mut config = stream_config(&config());
        config.window_packets = connection.frames.len();
        for value in 3..60 {
            connection.send(false, value, value, true);
            connection.send(true, value, value, true);
        }
        let found = stream::reasons(&capture(&connection.frames), &config);
        assert_eq!(found[..2], reasons, "{identifiers:?}");
    }
}

#[test]
fn messages_that_cannot_be_paired_count_as_messages() {
    check(
        "RSRSD(d)RSRS",
        true,
        &[
            ("1>2", SURE),
            ("3>4", SURE),
            ("5>", UNKNOWN),
            ("7>8", PAIR),
            ("9>10", PAIR),
        ],
    );
    // The first request after the unknown one did not wait for a response.
    check(
        "RSRSDR(d)RSRSRS",
        true,
        &[
            ("1>2", SURE),
            ("3>4", SURE),
            ("5>", UNKNOWN),
            ("6>", REUSE),
            ("8>9", PAIR),
            ("10>11", PAIR),
            ("12>13", PAIR),
        ],
    );
}

#[test]
fn the_sizes_of_messages_tell_how_many_are_missing() {
    // The missing bytes are one refusal and two requests, so a response is behind.
    check(
        "RSRSR(XRR)SRSRS",
        true,
        &[
            ("1>2", SURE),
            ("3>4", SURE),
            ("5>9", REUSE),
            ("10>11", PAIR),
            ("12>13", PAIR),
        ],
    );
    // A request tells how long its response is, and a response how long its request was.
    check(
        "RSRSL(l)RS",
        true,
        &[
            ("1>2", SURE),
            ("3>4", SURE),
            ("5>", NO_RESPONSE),
            ("7>8", PAIR),
        ],
    );
    check(
        "RSWA(M)mRSRS",
        true,
        &[
            ("1>2", SURE),
            ("3>3", SURE),
            (">5", NO_REQUEST),
            ("7>8", PAIR),
            ("9>10", PAIR),
        ],
    );
    // Nothing in the capture tells the size of these two.
    check(
        "RSRS(Mm)RS",
        true,
        &[("1>2", SURE), ("3>4", SURE), ("7>8", PAIR)],
    );
}

/// A small deterministic generator (xorshift).
struct Random(u64);
impl Random {
    fn once_in(&mut self, n: u64) -> bool {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n == 0
    }
}

/// What a client does whose requests all have one identifier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Client {
    /// It waits for each response.
    Waits,
    /// It does, but the device leaves a request without a response now and then.
    GivesUp,
    /// Once, a response comes only after the next request. From then on the client takes
    /// each response for the one to its last request.
    FallsBehind,
    /// It always has two requests under way.
    TwoAtOnce,
}

/// Forty polls that use so many identifiers in turn, of which the capture lacks some messages,
/// and the numbers of those that it holds whole.
fn polls(
    client: Client,
    identifiers: u16,
    mut connection: Connection,
    random: &mut Random,
) -> (Connection, BTreeSet<u16>) {
    let mut messages = Vec::new();
    let mut behind = client == Client::TwoAtOnce;
    if behind {
        messages.push((false, 0));
    }
    for n in 0..40 {
        if client == Client::FallsBehind && !behind && random.once_in(40) {
            messages.push((false, n));
            behind = true;
        }
        messages.push((false, n + u16::from(behind)));
        if client != Client::GivesUp || !random.once_in(12) {
            messages.push((true, n));
        }
    }
    let mut captured = [BTreeSet::new(), BTreeSet::new()];
    let mut losing = false;
    for (response, n) in messages {
        // Losses come in bursts.
        losing = random.once_in(if losing { 2 } else { 15 });
        connection.send(response, n % identifiers, n, !losing);
        if !losing {
            captured[usize::from(response)].insert(n);
        }
    }
    let [requests, responses] = captured;
    (connection, &requests & &responses)
}

/// A pair that rests on everything before it is right. Any other one is right too, unless the
/// client takes each response for the one to its last request, which looks like a device that
/// left one request without a response.
#[test]
fn random_losses_never_pair_a_request_with_the_response_to_another_one() {
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    for (client, identifiers, handshake, least) in [
        (Client::Waits, 1, true, 100),
        (Client::Waits, 4, true, 100),
        (Client::Waits, 1, false, 95),
        (Client::GivesUp, 1, true, 10),
        (Client::GivesUp, 4, true, 10),
        (Client::GivesUp, 1, false, 10),
        // A capture that begins later does not show that the client is behind.
        (Client::FallsBehind, 1, true, 10),
        (Client::FallsBehind, 4, true, 10),
        (Client::TwoAtOnce, 1, true, 0),
        (Client::TwoAtOnce, 4, true, 10),
    ] {
        let is_behind = [Client::FallsBehind, Client::TwoAtOnce].contains(&client);
        let (mut paired, mut possible, mut behind) = (0, 0, 0);
        for run in 0..100 {
            let mut connection = Connection::new(handshake);
            // Where all responses have one size, the missing bytes tell how many are missing.
            // Otherwise one that does not fit its request shows a client that does not wait.
            connection.longer = if run % 2 == 0 { u16::MAX } else { 4 };
            let (connection, captured) = polls(client, identifiers, connection, &mut random);
            let name = format!("{client:?}, {identifiers} identifiers, {handshake}, run {run}");
            for (sides, reason) in transactions(&name, &capture(&connection.frames)) {
                if let (false, [request], [response]) =
                    (reason == REUSE, &sides[0][..], &sides[1][..])
                {
                    if is_behind && reason == PAIR && *request == response + 1 {
                        behind += 1;
                        continue;
                    }
                    assert_eq!(request, response, "{name}");
                    paired += 1;
                }
            }
            possible += captured.len();
        }
        println!(
            "{client:?}, {identifiers}, {handshake}: {paired} of {possible} paired, {behind} wrong"
        );
        assert!(paired * 100 >= possible * least, "{client:?}");
    }
}
