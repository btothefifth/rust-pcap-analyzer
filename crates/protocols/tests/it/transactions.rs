//! The DNP3 and Modbus rules of the one transaction correlator, and the Modbus
//! issue names both engines raise.
use pcap_evidence_core::provenance::{EvidenceBytes, PacketId};
use pcap_evidence_core::tcp::{StreamChunk, StreamResult};
use pcap_evidence_core::Limits;
use pcap_evidence_protocols::dnp3::pairing::{Dnp3Pairing, MessageAt};
use pcap_evidence_protocols::dnp3::{self, Dnp3Result};
use pcap_evidence_protocols::iec104::{self, pairing::Iec104Pairing, pairing::Key};
use pcap_evidence_protocols::modbus::pairing::ModbusPairing;
use pcap_evidence_protocols::modbus::{decode as decode_modbus, ModbusMessage, Role};
use pcap_evidence_protocols::transaction::{
    correlate, Ambiguity, Budget, Competitor, Context, Input, Pairing, Side, Single, Transaction,
    Verdict,
};
use pcap_evidence_testkit::{dnp3 as frames, modbus};
use std::collections::{BTreeMap, BTreeSet};

const MASTER: u16 = 1;
const OUTSTATION: u16 = 10;

fn bytes(data: &[u8], frame: u64) -> EvidenceBytes {
    EvidenceBytes::from_packet(
        data,
        PacketId {
            capture: [7; 32],
            frame,
            record_offset: 24 * frame,
        },
        54,
    )
}

fn context(direction: usize) -> Context {
    Context::whole(0, direction)
}

/// One DNP3 application message in one link frame. A request travels from the
/// master (link DIR set), anything else from the outstation.
fn dnp3_decode(function: u8, sequence: u8, unsolicited: bool, frame: u64) -> Dnp3Result {
    let request = function < 0x81 && function != 0;
    let mut user = vec![0xc0 | (sequence & 0x3f)];
    let control = 0xc0 | (u8::from(unsolicited) << 4) | (sequence & 0x0f);
    user.extend_from_slice(&[control, function]);
    if !request && function != 0 {
        user.extend_from_slice(&[0, 0]); // IIN
    }
    if function == 1 {
        user.extend_from_slice(&[0x3c, 0x02, 0x06]); // class 1 data
    }
    let wire = if request || (function == 0 && !unsolicited) {
        frames::link_frame(0xc4, OUTSTATION, MASTER, &user)
    } else {
        frames::link_frame(0x44, MASTER, OUTSTATION, &user)
    };
    let stream = StreamResult {
        base_sequence: None,
        anchored: true,
        chunks: vec![StreamChunk {
            offset: 0,
            bytes: bytes(&wire, frame),
        }],
        gaps: vec![],
        conflicts: vec![],
        duplicate_observed_bytes: 0,
    };
    let result = dnp3::decode(&stream, &Limits::default()).expect("DNP3 decode");
    assert_eq!(result.messages().len(), 1, "one message per decode");
    result
}

fn run_dnp3(
    decodes: &[(&Dnp3Result, Context)],
) -> Vec<Transaction<dnp3::pairing::Key, usize, usize>> {
    let inputs: Vec<Input<'_, Dnp3Pairing, usize>> = decodes
        .iter()
        .enumerate()
        .map(|(reference, (result, context))| Input {
            context: *context,
            message: MessageAt { result, index: 0 },
            reference,
        })
        .collect();
    let limits = Limits::default();
    correlate(
        &Dnp3Pairing,
        &inputs,
        &[],
        |r| *r,
        &mut Budget::new(&limits),
    )
    .unwrap()
}

/// The decode of one outstation link frame whose transport segment starts a
/// fragment (FIR) but never finishes it, carrying `application` bytes.
fn dnp3_unfinished(application: &[u8], frame: u64) -> Dnp3Result {
    let mut user = vec![0x40];
    user.extend_from_slice(application);
    let wire = frames::link_frame(0x44, MASTER, OUTSTATION, &user);
    let stream = StreamResult {
        base_sequence: None,
        anchored: true,
        chunks: vec![StreamChunk {
            offset: 0,
            bytes: bytes(&wire, frame),
        }],
        gaps: vec![],
        conflicts: vec![],
        duplicate_observed_bytes: 0,
    };
    dnp3::decode(&stream, &Limits::default()).expect("DNP3 decode")
}

#[test]
fn an_unfinished_transport_fragment_competes_with_a_group_it_could_complete() {
    // A solicited response (sequence 3) dropped before its final segment: it
    // could be the response the request of key 1:10:3 lacks.
    let partial = dnp3_unfinished(&[0xc3, 0x81, 0, 0], 2);
    assert!(partial.messages().is_empty());
    let [unfinished] = partial.unfinished() else {
        panic!("one unfinished fragment: {:?}", partial.unfinished())
    };
    assert_eq!(unfinished.prefix, "1:10:3|response");
    assert_eq!(unfinished.capture, [7; 32]);
    assert_eq!(
        partial.issues()[unfinished.issue].code,
        "incomplete_dnp3_transport_at_gap_or_eof"
    );

    let request = dnp3_decode(1, 3, false, 1);
    let response = dnp3_decode(0x81, 3, false, 3);
    let limits = Limits::default();
    let run = |decodes: &[(&Dnp3Result, Context)], competitors: &[Competitor<usize>]| {
        let inputs: Vec<Input<'_, Dnp3Pairing, usize>> = decodes
            .iter()
            .enumerate()
            .map(|(reference, (result, context))| Input {
                context: *context,
                message: MessageAt { result, index: 0 },
                reference,
            })
            .collect();
        let transactions = correlate(
            &Dnp3Pairing,
            &inputs,
            competitors,
            |r| *r,
            &mut Budget::new(&limits),
        )
        .unwrap();
        assert_eq!(transactions.len(), 1);
        (transactions[0].verdict, transactions[0].competing.clone())
    };
    let competitor = |prefix: &str| Competitor {
        flow: 0,
        capture: unfinished.capture,
        prefix: prefix.into(),
        at: None,
        witness: Some(99),
    };
    let lone = [(&request, context(0))];
    let ambiguous = (
        Verdict::Ambiguous(Ambiguity::CompetingObservation),
        vec![99],
    );
    assert_eq!(run(&lone, &[]).0, Verdict::Unanswered);
    for prefix in ["1:10:3|response", "1:10:3|unknown", "1:10:*|unknown"] {
        assert_eq!(run(&lone, &[competitor(prefix)]), ambiguous, "{prefix}");
    }
    // A partial request cannot answer a lone request; another sequence,
    // orientation or capture is not this group.
    for prefix in ["1:10:3|request", "1:10:4|response", "10:1:3|response"] {
        assert_eq!(
            run(&lone, &[competitor(prefix)]).0,
            Verdict::Unanswered,
            "{prefix}"
        );
    }
    let other_capture = Competitor {
        capture: [8; 32],
        ..competitor("1:10:3|response")
    };
    assert_eq!(run(&lone, &[other_capture]).0, Verdict::Unanswered);
    // A partial request could be the request of a lone response.
    let orphan = [(&response, context(1))];
    assert_eq!(run(&orphan, &[]).0, Verdict::Orphan);
    assert_eq!(run(&orphan, &[competitor("1:10:3|request")]), ambiguous);
    assert_eq!(
        run(&orphan, &[competitor("1:10:3|response")]).0,
        Verdict::Orphan
    );

    // An unsolicited response has its own sequence space, and a continuation
    // fragment (no application FIR) belongs to a message reported incomplete:
    // neither is recorded.
    assert!(dnp3_unfinished(&[0xd3, 0x82, 0, 0], 3)
        .unfinished()
        .is_empty());
    assert!(dnp3_unfinished(&[0x43, 0x81, 0, 0], 3)
        .unfinished()
        .is_empty());
    // A request that suppresses its response answers nothing.
    let no_response = dnp3_unfinished(&[0xc3, 0x06], 3);
    assert!(no_response.unfinished().is_empty());
    // A control octet with UNS set is an unsolicited response.
    assert!(dnp3_unfinished(&[0xd3], 4).unfinished().is_empty());
    // With only the control octet the role is unknown: both orientations.
    let short = dnp3_unfinished(&[0xc3], 4);
    let prefixes: Vec<_> = short
        .unfinished()
        .iter()
        .map(|u| u.prefix.as_str())
        .collect();
    assert_eq!(prefixes, ["10:1:3|unknown", "1:10:3|unknown"]);
    // With no application octet the sequence is unknown too.
    let empty = dnp3_unfinished(&[], 5);
    let prefixes: Vec<_> = empty
        .unfinished()
        .iter()
        .map(|u| u.prefix.as_str())
        .collect();
    assert_eq!(prefixes, ["10:1:*|unknown", "1:10:*|unknown"]);
}

#[test]
fn an_unfinished_fragment_whose_link_header_is_from_another_capture_is_not_recorded() {
    let wire = frames::link_frame(0x44, MASTER, OUTSTATION, &[0x40, 0xc3, 0x81, 0, 0]);
    let mut split = bytes(&wire[..10], 1);
    let other = EvidenceBytes::from_packet(
        &wire[10..],
        PacketId {
            capture: [8; 32],
            frame: 2,
            record_offset: 48,
        },
        54,
    );
    split.append(&other, 1 << 16).unwrap();
    let stream = StreamResult {
        base_sequence: None,
        anchored: true,
        chunks: vec![StreamChunk {
            offset: 0,
            bytes: split,
        }],
        gaps: vec![],
        conflicts: vec![],
        duplicate_observed_bytes: 0,
    };
    let result = dnp3::decode(&stream, &Limits::default()).expect("DNP3 decode");
    assert!(result
        .issues()
        .iter()
        .any(|i| i.code == "incomplete_dnp3_transport_at_gap_or_eof"));
    assert!(result.unfinished().is_empty(), "{:?}", result.unfinished());
}

#[test]
fn a_link_error_that_interrupts_a_partial_fragment_records_it() {
    // The first segment of a response, then a frame between the same
    // addresses with a link-layer error: the partial is abandoned with the
    // link issue as its witness.
    let mut wire = frames::link_frame(0x44, MASTER, OUTSTATION, &[0x40, 0xc3, 0x81, 0, 0]);
    // Unconfirmed user data with FCV set: the link checks reject the frame.
    wire.extend(frames::link_frame(0x54, MASTER, OUTSTATION, &[0x81]));
    let stream = StreamResult {
        base_sequence: None,
        anchored: true,
        chunks: vec![StreamChunk {
            offset: 0,
            bytes: bytes(&wire, 1),
        }],
        gaps: vec![],
        conflicts: vec![],
        duplicate_observed_bytes: 0,
    };
    let result = dnp3::decode(&stream, &Limits::default()).expect("DNP3 decode");
    let [unfinished] = result.unfinished() else {
        panic!("{:?} {:?}", result.unfinished(), result.issues())
    };
    assert_eq!(unfinished.prefix, "1:10:3|response");
    assert_eq!(
        result.issues()[unfinished.issue].code,
        "dnp3_link_fcv_function_conflict"
    );
}

fn dnp3_verdicts(decodes: &[(&Dnp3Result, Context)]) -> Vec<Verdict> {
    run_dnp3(decodes).iter().map(|t| t.verdict).collect()
}

#[test]
fn dnp3_request_and_response_pair_and_an_unverified_boundary_qualifies_the_pair() {
    let request = dnp3_decode(1, 3, false, 1);
    let response = dnp3_decode(0x81, 3, false, 2);
    let pair = run_dnp3(&[(&request, context(0)), (&response, context(1))]);
    assert_eq!(pair.len(), 1);
    assert_eq!(pair[0].verdict, Verdict::Pair);
    assert_eq!(pair[0].key.to_string(), "1:10:3");
    assert_eq!(
        (pair[0].requests.clone(), pair[0].responses.clone()),
        (vec![0], vec![1])
    );
    let mut midstream = context(1);
    midstream.boundary_verified = false;
    assert_eq!(
        dnp3_verdicts(&[(&request, context(0)), (&response, midstream)]),
        [Verdict::PairUnverifiedBoundary]
    );
}

fn modbus_message(transaction: u16, pdu: &[u8], role: Role, frame: u64) -> ModbusMessage {
    let raw = bytes(&modbus::adu(transaction, 1, pdu), frame);
    ModbusMessage::from_adu(raw, role, 0, true).expect("Modbus ADU")
}

fn run_modbus(messages: &[(&ModbusMessage, Context)]) -> Vec<Verdict> {
    modbus_transactions(messages)
        .iter()
        .map(|t| t.verdict)
        .collect()
}

fn modbus_transactions(
    messages: &[(&ModbusMessage, Context)],
) -> Vec<Transaction<pcap_evidence_protocols::modbus::pairing::Key, usize, usize>> {
    let inputs: Vec<Input<'_, ModbusPairing, usize>> = messages
        .iter()
        .enumerate()
        .map(|(reference, (message, context))| Input {
            context: *context,
            message: *message,
            reference,
        })
        .collect();
    let limits = Limits::default();
    correlate(
        &ModbusPairing,
        &inputs,
        &[],
        |r| *r,
        &mut Budget::new(&limits),
    )
    .unwrap()
}

const READ: [u8; 5] = [3, 0, 8, 0, 1];
const DATA: [u8; 4] = [3, 2, 0, 42];

#[test]
fn modbus_pairs_agree_on_their_summaries() {
    let request = modbus_message(5, &READ, Role::Request, 1);
    let response = modbus_message(5, &DATA, Role::Response, 2);
    assert_eq!(
        run_modbus(&[(&request, context(0)), (&response, context(1))]),
        [Verdict::Pair]
    );
    let wrong = modbus_message(5, &[3, 4, 0, 42, 0, 1], Role::Response, 2);
    assert_eq!(
        run_modbus(&[(&request, context(0)), (&wrong, context(1))]),
        [Verdict::Inconsistent]
    );
    assert!(ModbusPairing.reuse_is_ambiguous());
}

/// Groups come out in numeric key order (unit, transaction, function), not in
/// the order of their rendered `transaction:unit:function` keys.
#[test]
fn modbus_groups_are_ordered_by_numeric_key() {
    let ten = modbus_message(10, &READ, Role::Request, 1);
    let ten_data = modbus_message(10, &DATA, Role::Response, 2);
    let two = modbus_message(2, &READ, Role::Request, 3);
    let two_data = modbus_message(2, &DATA, Role::Response, 4);
    let transactions = modbus_transactions(&[
        (&ten, context(0)),
        (&ten_data, context(1)),
        (&two, context(0)),
        (&two_data, context(1)),
    ]);
    let order: Vec<_> = transactions
        .iter()
        .map(|t| (t.key.to_string(), t.verdict, t.requests.clone()))
        .collect();
    assert_eq!(
        order,
        [
            ("2:1:3".to_owned(), Verdict::Pair, vec![2]),
            ("10:1:3".to_owned(), Verdict::Pair, vec![0]),
        ]
    );
}

fn lossy(direction: usize) -> Context {
    Context {
        transport_loss: true,
        // The drivers' boundary rule: a flow with a gap or a conflict has no
        // verified boundary.
        boundary_verified: false,
        ..context(direction)
    }
}

/// R1: the driver states the role; a message without one never pairs.
#[test]
fn r1_a_modbus_message_without_a_role_is_an_unpairable_single() {
    let request = modbus_message(5, &READ, Role::Unknown, 1);
    let response = modbus_message(5, &DATA, Role::Unknown, 2);
    let transactions = modbus_transactions(&[(&request, context(0)), (&response, context(1))]);
    // Neither message is given a side it was not observed to have.
    let shapes: Vec<_> = transactions
        .iter()
        .map(|t| {
            (
                t.verdict,
                t.requests.len(),
                t.responses.len(),
                t.unclassified.clone(),
            )
        })
        .collect();
    let single = Verdict::Single(Single::UnpairableShapeOrRole);
    assert_eq!(shapes, [(single, 0, 0, vec![0]), (single, 0, 0, vec![1])]);
}

/// R2: every message that cannot enter pairing is a one-message transaction
/// with a typed reason.
#[test]
fn r2_messages_outside_pairing_are_typed_singles() {
    let unsolicited = dnp3_decode(0x82, 4, true, 1);
    let confirm = dnp3_decode(0, 4, false, 2);
    let transactions = run_dnp3(&[(&unsolicited, context(1)), (&confirm, context(0))]);
    let shapes: Vec<_> = transactions
        .iter()
        .map(|t| (t.verdict, t.requests.len() + t.responses.len()))
        .collect();
    assert_eq!(
        shapes,
        [
            (Verdict::Single(Single::Unsolicited), 1),
            (Verdict::Single(Single::Confirmation), 1)
        ]
    );
}

/// R3: Modbus pairs across transport loss with a qualified boundary, as DNP3 does
/// (R4), and an unmatched message is not reported unanswered or orphaned.
#[test]
fn r3_modbus_on_a_lossy_flow_pairs_and_does_not_claim_absence() {
    let request = modbus_message(5, &READ, Role::Request, 1);
    let response = modbus_message(5, &DATA, Role::Response, 2);
    assert_eq!(
        run_modbus(&[(&request, lossy(0)), (&response, lossy(1))]),
        [Verdict::PairUnverifiedBoundary]
    );
    assert_eq!(
        run_modbus(&[(&request, lossy(0))]),
        [Verdict::MissingInTransportLoss(Side::Response)]
    );
    assert_eq!(
        run_modbus(&[(&response, lossy(1))]),
        [Verdict::MissingInTransportLoss(Side::Request)]
    );
    // Loss does not relax what a pair needs.
    let wrong = modbus_message(5, &[3, 4, 0, 42, 0, 1], Role::Response, 2);
    assert_eq!(
        run_modbus(&[(&request, lossy(0)), (&wrong, lossy(1))]),
        [Verdict::Inconsistent]
    );
    let again = modbus_message(5, &READ, Role::Request, 3);
    assert_eq!(
        run_modbus(&[
            (&request, lossy(0)),
            (&again, lossy(0)),
            (&response, lossy(1))
        ]),
        [Verdict::Ambiguous(Ambiguity::IdentifierReuse)]
    );
}

/// R4: DNP3 pairs across transport loss with a qualified boundary, and an
/// unmatched message is not reported unanswered or orphaned: the missing side
/// may lie in the lost bytes.
#[test]
fn r4_dnp3_on_a_lossy_flow_pairs_and_does_not_claim_absence() {
    let request = dnp3_decode(1, 3, false, 1);
    let response = dnp3_decode(0x81, 3, false, 2);
    assert_eq!(
        dnp3_verdicts(&[(&request, lossy(0)), (&response, lossy(1))]),
        [Verdict::PairUnverifiedBoundary]
    );
    // Loss elsewhere in the flow (uncertain payload ownership) qualifies the
    // pair even when both start boundaries were verified.
    let uncertain = |direction| Context {
        transport_loss: true,
        ..context(direction)
    };
    assert_eq!(
        dnp3_verdicts(&[(&request, uncertain(0)), (&response, uncertain(1))]),
        [Verdict::PairUnverifiedBoundary]
    );
    assert_eq!(
        dnp3_verdicts(&[(&request, lossy(0))]),
        [Verdict::MissingInTransportLoss(Side::Response)]
    );
    assert_eq!(
        dnp3_verdicts(&[(&response, lossy(1))]),
        [Verdict::MissingInTransportLoss(Side::Request)]
    );
    // Without loss the same absences are observations.
    assert_eq!(
        dnp3_verdicts(&[(&request, context(0))]),
        [Verdict::Unanswered]
    );
    assert_eq!(dnp3_verdicts(&[(&response, context(1))]), [Verdict::Orphan]);
}

fn modbus_issues(data: &[u8], anchored: bool) -> Vec<&'static str> {
    let stream = StreamResult {
        base_sequence: None,
        anchored,
        chunks: vec![StreamChunk {
            offset: 0,
            bytes: bytes(data, 1),
        }],
        gaps: vec![],
        conflicts: vec![],
        duplicate_observed_bytes: 0,
    };
    decode_modbus(&stream, Role::Request, &Limits::default())
        .expect("Modbus decode")
        .issues
        .iter()
        .map(|issue| issue.code)
        .collect()
}

/// R5: the issue names both engines raise: an unanchored start, a function
/// outside the supported subset, and a truncated header or ADU.
#[test]
fn r5_modbus_issue_names_distinguish_boundary_support_and_truncation() {
    let read = modbus::adu(5, 1, &READ);
    assert!(modbus_issues(&read, true).is_empty());
    assert_eq!(
        modbus_issues(&read, false),
        ["modbus_start_boundary_unverified"]
    );
    let custom = modbus::adu(6, 1, &[0x41, 1, 2]);
    assert_eq!(
        modbus_issues(&custom, true),
        ["unsupported_modbus_function_or_role"]
    );
    let mut header_cut = read.clone();
    header_cut.extend_from_slice(&read[..6]);
    assert_eq!(modbus_issues(&header_cut, true), ["truncated_modbus_mbap"]);
    let mut adu_cut = read.clone();
    adu_cut.extend_from_slice(&read[..read.len() - 1]);
    assert_eq!(modbus_issues(&adu_cut, true), ["truncated_modbus_adu"]);
}

/// Messages of a client which sends every request with one identifier, a frame
/// each, numbered from 1 in the result: `R` is a request, `S` its response, `W` a
/// response of another length, `X` an exception and `B` a response that is cut short. `s` is a response whose packet
/// acknowledges the request captured next.
fn one_identifier(
    messages: &str,
    start_seen: bool,
    context: impl Fn(usize) -> Context,
) -> Vec<(String, Verdict)> {
    let mut sent = [0; 2];
    let mut message = |pdu: &[u8], role, frame| {
        let raw = bytes(&modbus::adu(0, 1, pdu), frame);
        let sent = &mut sent[usize::from(role == Role::Response)];
        let offset = *sent;
        *sent += raw.len() as i64;
        ModbusMessage::from_adu(raw, role, offset, start_seen).expect("Modbus ADU")
    };
    let request = modbus::adu(0, 1, &READ).len() as i64;
    let mut requests = 0;
    let decoded: Vec<_> = messages
        .chars()
        .zip(1..)
        .map(|(kind, frame)| {
            requests += i64::from(kind == 'R');
            match kind {
                'R' => (message(&READ, Role::Request, frame), 0, None),
                'S' => (message(&DATA, Role::Response, frame), 1, None),
                's' => {
                    let to = Some((requests + 1) * request);
                    (message(&DATA, Role::Response, frame), 1, to)
                }
                'W' => (
                    message(&[3, 4, 0, 42, 0, 1], Role::Response, frame),
                    1,
                    None,
                ),
                'X' => (message(&[0x83, 2], Role::Response, frame), 1, None),
                'B' => (message(&[3, 4, 0], Role::Response, frame), 1, None),
                _ => panic!("unknown message {kind}"),
            }
        })
        .collect();
    let mut inputs: Vec<_> = decoded
        .iter()
        .map(|(m, d, acknowledged)| {
            let acknowledged = *acknowledged;
            let context = context(*d);
            (
                m,
                Context {
                    acknowledged,
                    ..context
                },
            )
        })
        .collect();
    // Applications list one direction after the other.
    inputs.sort_by_key(|(_, c)| c.direction);
    let frame = |r: &usize| inputs[*r].0.raw().spans()[0].packet.frame.to_string();
    modbus_transactions(&inputs)
        .iter()
        .map(|t| {
            let side = |refs: &[usize]| refs.iter().map(frame).collect::<Vec<_>>().join("+");
            (
                format!("{}>{}", side(&t.requests), side(&t.responses)),
                t.verdict,
            )
        })
        .collect()
}

const REUSE: Verdict = Verdict::Ambiguous(Ambiguity::IdentifierReuse);

fn named(expected: &[(&str, Verdict)]) -> Vec<(String, Verdict)> {
    expected.iter().map(|(n, v)| (n.to_string(), *v)).collect()
}

#[test]
fn a_repeated_identifier_pairs_by_order_when_each_request_waits_for_its_response() {
    use Verdict::{Orphan, PairByOrder, PairByOrderUnverifiedBoundary, Unanswered};
    let run = |messages| one_identifier(messages, true, context);
    assert_eq!(
        run("RSRSRX"),
        named(&[
            ("1>2", PairByOrder),
            ("3>4", PairByOrder),
            ("5>6", PairByOrder)
        ])
    );
    // The last request has no response yet, and the pairs before it stand.
    assert_eq!(
        run("RSRSR"),
        named(&[
            ("1>2", PairByOrder),
            ("3>4", PairByOrder),
            ("5>", Unanswered)
        ])
    );
    // Overlapping requests stay together. Later exchanges are clear again.
    assert_eq!(
        run("RSRRSSRS"),
        named(&[
            ("1>2", PairByOrder),
            ("3+4>5+6", REUSE),
            ("7>8", PairByOrder)
        ])
    );
    // Requests at the end have none either.
    assert_eq!(
        run("RSRR"),
        named(&[("1>2", PairByOrder), ("3>", Unanswered), ("4>", Unanswered)])
    );
    // A capture that starts within the connection may start with a response, and
    // cannot show that the device was not already one answer behind.
    assert_eq!(
        one_identifier("SRSRS", false, context),
        named(&[
            (">1", Orphan),
            ("2>3", PairByOrderUnverifiedBoundary),
            ("4>5", PairByOrderUnverifiedBoundary),
        ])
    );
}

/// The device repeated its response to the first of two requests. That to the second one can
/// still come, and looks like that to the next request.
#[test]
fn overlapping_requests_need_responses_that_fit_all_of_them() {
    use Verdict::{PairByOrder, PairByOrderUnverifiedBoundary};
    let run = |messages: &str| one_identifier(messages, true, context);
    // `W` fits no request here.
    assert_eq!(
        run("RSRRSWRS"),
        named(&[("1+3+4+7>2+5+6+8", REUSE)]),
        "nothing says since when the device is late"
    );
    assert_eq!(
        run("RSRRSXRS"),
        named(&[
            ("1>2", PairByOrder),
            ("3+4>5+6", REUSE),
            ("7>8", PairByOrder)
        ])
    );
    // Nobody compares any number of them. An exchange after so many is only possible.
    let many = |n| format!("RS{}{}RS", "R".repeat(n), "S".repeat(n));
    for (n, after) in [(32, PairByOrder), (33, PairByOrderUnverifiedBoundary)] {
        let found = run(&many(n));
        assert_eq!(found[0], ("1>2".into(), PairByOrder));
        let last = format!("{}>{}", 2 * n + 3, 2 * n + 4);
        assert_eq!(found.last(), Some(&(last, after)));
        assert!(found[1..found.len() - 1].iter().all(|(_, v)| *v == REUSE));
    }
}

/// Every packet of a connection but the first one says what its sender had. A response that does
/// not can have been sent before the request arrived.
#[test]
fn a_response_that_does_not_say_what_its_sender_had_is_no_sure_one() {
    use Verdict::{Orphan, Pair, PairByOrder, PairByOrderUnverifiedBoundary};
    use Verdict::{PairUnverifiedBoundary, Unanswered};
    let from = |side: usize| {
        move |direction| Context {
            silent: direction == side,
            ..context(direction)
        }
    };
    assert_eq!(
        one_identifier("RS", true, from(1)),
        named(&[("1>2", PairUnverifiedBoundary)])
    );
    // It can also be a response that the capture has before its request.
    assert_eq!(
        one_identifier("SR", true, from(1)),
        named(&[("2>1", PairUnverifiedBoundary)])
    );
    assert_eq!(
        one_identifier("SR", false, from(1)),
        named(&[(">1", Orphan), ("2>", Unanswered)])
    );
    let twice = |verdict| named(&[("1>2", verdict), ("3>4", verdict)]);
    let found = one_identifier("RSRS", true, from(1));
    assert_eq!(found, twice(PairByOrderUnverifiedBoundary));
    // Nor is one that comes after it.
    let count = std::cell::Cell::new(0);
    let found = one_identifier("RSRSRS", true, |direction| {
        count.set(count.get() + 1);
        from(if count.get() == 4 { 1 } else { 2 })(direction)
    });
    let after = PairByOrderUnverifiedBoundary;
    let pairs = [("1>2", PairByOrder), ("3>4", after), ("5>6", after)];
    assert_eq!(found, named(&pairs));
    // A request can come with the first packet.
    assert_eq!(one_identifier("RS", true, from(0)), named(&[("1>2", Pair)]));
    assert_eq!(one_identifier("RSRS", true, from(0)), twice(PairByOrder));
}

/// The capture lacks something after the first three messages. The second request does not say what
/// its client had, or it says it only of a copy that was sent after the loss. It still came before
/// the response that acknowledges it, so that the first one is not the only one for the response.
#[test]
fn a_request_before_a_response_is_not_after_a_loss_that_comes_later() {
    use Verdict::PairByOrderUnverifiedBoundary;
    let size = modbus::adu(0, 1, &READ).len() as i64;
    let answer = modbus::adu(0, 1, &DATA).len() as i64;
    let order = (vec![1], PairByOrderUnverifiedBoundary);
    for (acknowledged, missing, expected) in [
        (Some(0), Some([0, 0]), order),
        (None, None, (vec![0, 1, 2], REUSE)),
        (Some(500), Some([0, 100]), (vec![0, 1, 2], REUSE)),
    ] {
        let requests = (0..3).map(|n| {
            let start = n * size + if n == 2 { 100 } else { 0 };
            let raw = bytes(&modbus::adu(0, 1, &READ), n as u64 + 1);
            let message = ModbusMessage::from_adu(raw, Role::Request, start, true).unwrap();
            let told = match n {
                1 => (acknowledged, missing),
                2 => (Some(answer), Some([100, 0])),
                _ => (Some(0), Some([0, 0])),
            };
            (message, 0, told)
        });
        let raw = bytes(&modbus::adu(0, 1, &DATA), 4);
        let response = ModbusMessage::from_adu(raw, Role::Response, 0, true).unwrap();
        let told = (Some(2 * size), Some([0, 0]));
        let messages: Vec<_> = requests.chain([(response, 1, told)]).collect();
        let inputs: Vec<_> = messages
            .iter()
            .map(|(message, direction, (acknowledged, missing))| {
                let context = Context {
                    acknowledged: *acknowledged,
                    missing: *missing,
                    ..lossy(*direction)
                };
                (message, context)
            })
            .collect();
        let found = modbus_transactions(&inputs);
        let mut found = found.into_iter().filter(|t| t.responses == [3]);
        let found = found.next().map(|t| (t.requests, t.verdict));
        assert_eq!(found, Some(expected), "{acknowledged:?}");
    }
}

#[test]
fn a_response_captured_first_answers_a_request_from_before_the_capture() {
    use Verdict::{MissingInTransportLoss, Orphan, Pair, PairUnverifiedBoundary, Unanswered};
    let run = |seen, open: fn(usize) -> Context| one_identifier("SR", seen, open);
    assert_eq!(
        run(false, context),
        named(&[(">1", Orphan), ("2>", Unanswered)])
    );
    assert_eq!(
        run(false, lossy),
        named(&[
            (">1", MissingInTransportLoss(Side::Request)),
            ("2>", MissingInTransportLoss(Side::Response))
        ])
    );
    // The start was seen, but the lost bytes can hold the request just as well.
    assert_eq!(
        run(true, lossy),
        named(&[
            (">1", MissingInTransportLoss(Side::Request)),
            ("2>", MissingInTransportLoss(Side::Response))
        ])
    );
    // Where the capture holds every message, the identifier is enough.
    assert_eq!(run(true, context), named(&[("2>1", Pair)]));
    // The response acknowledges the request, so the capture swapped the two.
    let run = |seen, open: fn(usize) -> Context| one_identifier("sR", seen, open);
    let uncertain_pair = named(&[("2>1", PairUnverifiedBoundary)]);
    assert_eq!(run(false, context), uncertain_pair);
    assert_eq!(run(true, lossy), uncertain_pair);
    assert_eq!(run(true, context), named(&[("2>1", Pair)]));
}

#[test]
fn an_acknowledgement_restores_the_order_of_a_swapped_exchange() {
    use Verdict::{Orphan, PairByOrder, PairByOrderUnverifiedBoundary};
    assert_eq!(
        one_identifier("sRRSsR", true, context),
        named(&[
            ("2>1", PairByOrder),
            ("3>4", PairByOrder),
            ("6>5", PairByOrder)
        ])
    );
    // The first response acknowledges no request that was captured.
    assert_eq!(
        one_identifier("SsRRS", false, context),
        named(&[
            (">1", Orphan),
            ("3>2", PairByOrderUnverifiedBoundary),
            ("4>5", PairByOrderUnverifiedBoundary)
        ])
    );
}

#[test]
fn a_message_without_a_partner_leaves_possible_pairs() {
    use Verdict::{Orphan, PairByOrder, Unanswered};
    const POSSIBLE: Verdict = Verdict::PairByOrderUnverifiedBoundary;
    let run = |messages, start_seen, expected: &[(&str, Verdict)]| {
        let found = one_identifier(messages, start_seen, context);
        assert_eq!(found, named(expected), "{messages}");
    };
    // The third message never gets a response, or the device is one answer behind from
    // then on and the last request gets none.
    run(
        "RSRRSRS",
        true,
        &[
            ("1>2", PairByOrder),
            ("3>", REUSE),
            ("4>5", POSSIBLE),
            ("6>7", POSSIBLE),
        ],
    );
    // Nothing answers what comes after the last response. Which request was not answered
    // before that is not known.
    run(
        "RRRSRSRR",
        true,
        &[
            ("1+2>", REUSE),
            ("3>4", POSSIBLE),
            ("5>6", POSSIBLE),
            ("7>", Unanswered),
            ("8>", Unanswered),
        ],
    );
    // Requests that overlap once more are not told apart.
    run(
        "RRSRRSSRS",
        true,
        &[
            ("1>", REUSE),
            ("2>3", POSSIBLE),
            ("4+5>6+7", REUSE),
            ("8>9", POSSIBLE),
        ],
    );
    // One response too many: each may be a second one to the request before.
    run("RSRSS", true, &[("1>2", POSSIBLE), ("3>4+5", REUSE)]);
    run("RSSRS", false, &[("1>2+3", REUSE), ("4>5", POSSIBLE)]);
    run(
        "SRSRS",
        true,
        &[(">1", REUSE), ("2>3", POSSIBLE), ("4>5", POSSIBLE)],
    );
    run(
        "SSRSSRSR",
        false,
        &[
            (">1", Orphan),
            (">2", Orphan),
            ("3>4+5", REUSE),
            ("6>7", POSSIBLE),
            ("8>", Unanswered),
        ],
    );
}

#[test]
fn a_repeated_identifier_stays_ambiguous_when_order_proves_nothing() {
    for messages in [
        // A response that does not fit shows that the order is off.
        "RSRWRS", "RRSRWRS", "RSRSSRW", "RRSS",
    ] {
        let found = one_identifier(messages, true, context);
        assert_eq!(found.len(), 1, "{messages}: {found:?}");
        assert_eq!(found[0].1, REUSE, "{messages}");
    }
    for (messages, all) in [("RSRS", "1+3>2+4"), ("RRSR", "1+2+4>3"), ("RSS", "1>2+3")] {
        assert_eq!(
            one_identifier(messages, true, lossy),
            named(&[(all, REUSE)])
        );
    }
}

/// A client can send all its requests with one identifier for days.
#[test]
fn messages_that_cannot_be_paired_are_listed_in_pieces() {
    let sizes = |messages: &str, open: fn(usize) -> Context| {
        let found = one_identifier(messages, true, open);
        let sizes = found.iter().map(|(names, verdict)| {
            assert_eq!(*verdict, REUSE, "{names}");
            let [requests, responses] = [0, 1].map(|i| {
                let names = names.split('>').nth(i).unwrap();
                names.split('+').filter(|n| !n.is_empty()).count()
            });
            (requests, responses)
        });
        sizes.collect::<Vec<_>>()
    };
    let alternating = "RS".repeat(20);
    assert_eq!(sizes(&alternating, lossy), [(4, 4); 5]);
    // Three requests are always under way.
    let overlapping = format!("RR{alternating}SS");
    let pieces = [(5, 3), (4, 4), (4, 4), (4, 4), (4, 4), (1, 3)];
    assert_eq!(sizes(&overlapping, context), pieces);
    // A message that cannot be read competes with every piece.
    let found = one_identifier(&format!("{alternating}B"), true, context);
    let competing = Verdict::Ambiguous(Ambiguity::CompetingObservation);
    let pieces = found.iter().filter(|(_, verdict)| *verdict == competing);
    assert_eq!((pieces.count(), found.len()), (5, 6));
    // A long run without a request is divided too.
    let responses = format!("RR{}", "S".repeat(40));
    assert_eq!(
        sizes(&responses, context),
        [(2, 10), (0, 12), (0, 12), (0, 6)]
    );
}

/// These bytes from offset 100 on.
fn stream(wire: &[u8]) -> StreamResult {
    StreamResult {
        base_sequence: None,
        anchored: true,
        chunks: vec![StreamChunk {
            offset: 100,
            bytes: bytes(wire, 1),
        }],
        gaps: vec![],
        conflicts: vec![],
        duplicate_observed_bytes: 0,
    }
}

/// What a caller cut in two is not lost, but damage beside it is.
#[test]
fn a_dnp3_message_that_the_caller_cut_is_not_damaged() {
    let request = |number: u8| frames::link_frame(0xc4, OUTSTATION, MASTER, &[0xc0, number, 1]);
    let mut damaged = request(0xc2);
    damaged[11] ^= 1;
    let whole = request(0xc1);
    let wire = [&whole[4..], &damaged, &whole, &[1, 2, 3], &whole[..12]].concat();
    let [rest, bad, good] = [whole.len() - 4, damaged.len(), whole.len()].map(|n| n as i64);
    let (begin, last) = (100 + rest, 100 + rest + bad + good);
    let stream = stream(&wire);
    for (resumes, continues) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut result = dnp3::decode(&stream, &Limits::default()).unwrap();
        result.cut_by_caller(&stream, resumes, continues);
        let mut found = result.unread().to_vec();
        found.sort_unstable();
        let from = if resumes { begin } else { 100 };
        let to = last + if continues { 3 } else { 15 };
        assert_eq!(found, [(from, begin + bad), (last, to)]);
    }
    // The first fragment of two, once with another message after it and once at the end.
    let first = frames::link_frame(0xc4, OUTSTATION, MASTER, &[0x41, 0xc3, 1]);
    let stream = self::stream(&[&first[..], &whole, &first].concat());
    for (continues, expected) in [(false, 2), (true, 1)] {
        let mut result = dnp3::decode(&stream, &Limits::default()).unwrap();
        result.cut_by_caller(&stream, false, continues);
        assert_eq!(result.unfinished().len(), expected);
        assert_eq!(result.unfinished()[0].start, 100);
    }
}

/// A message that goes on after the bytes of the caller is not a lost one. But a side that
/// sent something after it had got its first bytes shows that its length can be wrong.
#[test]
fn a_length_that_reaches_into_what_the_caller_left_out_can_be_wrong() {
    // Nobody knows how long the messages of this function are.
    let modbus = modbus::adu(7, 1, &[90, 0, 1, 0, 1]);
    let iec = vec![0x68, 14, 0, 0, 0, 0, 100, 1, 6, 0, 1, 0, 0, 0, 0, 20];
    for (whole, length) in [(modbus, 5), (iec, 1)] {
        let mut wrong = whole.clone();
        wrong[length] = 0xf0;
        let stream = stream(&[&whole[..], &wrong, &whole, &whole].concat());
        let begins = 100 + whole.len() as i64;
        let kept = |continues: bool, answered: Option<i64>| {
            if length == 5 {
                let mut result = decode_modbus(&stream, Role::Request, &Limits::default()).unwrap();
                result.cut_by_caller(&stream, false, continues, answered);
                result.unfinished.len()
            } else {
                let mut result = iec104::decode(&stream, &Limits::default()).unwrap();
                result.cut_by_caller(&stream, continues, answered);
                result.unfinished.len()
            }
        };
        assert_eq!(kept(false, None), 1);
        for (answered, expected) in [
            (None, 0),
            (Some(begins), 0),
            (Some(begins + 1), 1),
            (Some(begins + 40), 1),
        ] {
            assert_eq!(kept(true, answered), expected, "{length} {answered:?}");
        }
    }
    // Damage at the end does not come from the caller.
    let damaged = stream(&[0x42; 8]);
    let mut result = iec104::decode(&damaged, &Limits::default()).unwrap();
    result.cut_by_caller(&damaged, true, None);
    assert_eq!(result.unfinished.len(), 1);
}

/// Bytes that can belong to a message which the decode does not name. The start of a fragment
/// is another matter: it names its number.
#[test]
fn a_dnp3_decode_says_which_bytes_nobody_could_read() {
    let request = |number: u8| frames::link_frame(0xc4, OUTSTATION, MASTER, &[0xc0, number, 1]);
    let mut damaged = request(0xc2);
    damaged[11] ^= 1;
    let pieces = [
        (request(0xc1), false),
        // Noise, and a frame whose data is damaged.
        (vec![1, 2, 3], true),
        (damaged, true),
        // Whether the link is there: no data at all.
        (frames::link_frame(0xc9, OUTSTATION, MASTER, &[]), false),
        // The end of a fragment without its start, and a start without its end.
        (
            frames::link_frame(0xc4, OUTSTATION, MASTER, &[0x83, 7]),
            true,
        ),
        (
            frames::link_frame(0xc4, OUTSTATION, MASTER, &[0x41, 0xc3, 1]),
            false,
        ),
        (request(0xc4), false),
        // The second fragment of a response whose first one nobody has, and half a frame.
        (
            frames::link_frame(0x44, MASTER, OUTSTATION, &[0xc0, 0x45, 129, 0, 0]),
            true,
        ),
        (request(0xc5), false),
        (request(0xc6)[..12].to_vec(), true),
    ];
    let mut at = 100;
    let mut unread: Vec<(i64, i64)> = Vec::new();
    for (piece, unknown) in &pieces {
        let end = at + piece.len() as i64;
        match unread.last_mut() {
            Some(last) if *unknown && last.1 == at => last.1 = end,
            _ if *unknown => unread.push((at, end)),
            _ => {}
        }
        at = end;
    }
    let wire: Vec<u8> = pieces.iter().flat_map(|(piece, _)| piece.clone()).collect();
    let stream = stream(&wire);
    let result = dnp3::decode(&stream, &Limits::default()).unwrap();
    let mut found = result.unread().to_vec();
    found.sort_unstable();
    assert_eq!(found, unread);
    let before = pieces[..5].iter().map(|(piece, _)| piece.len() as i64);
    assert_eq!(result.unfinished()[0].start, 100 + before.sum::<i64>());
}

/// So many commands to one point, each confirmed, with something that nobody could read before
/// those with these numbers. It is numbered from 1,000 on.
fn commands(
    count: usize,
    unreadable: &[usize],
    placed: bool,
) -> Vec<Transaction<Key, usize, usize>> {
    let message = |index: usize| {
        let cause = [6, 7][index % 2];
        let apdu = [0x68, 14, 0, 0, 0, 0, 45, 1, cause, 0, 1, 0, 9, 0, 0, 1];
        let start = (index / 2) as i64 * 16;
        iec104::decode_apdu(bytes(&apdu, index as u64), start, true).unwrap()
    };
    let messages: Vec<_> = (0..2 * count).map(message).collect();
    let inputs = messages
        .iter()
        .enumerate()
        .map(|(reference, message)| Input {
            // Each side has got all that was sent before.
            context: Context {
                acknowledged: Some((reference as i64 + 1) / 2 * 16),
                ..context(reference % 2)
            },
            message,
            reference,
        });
    let inputs: Vec<Input<'_, Iec104Pairing, usize>> = inputs.collect();
    let competitors = unreadable
        .iter()
        .enumerate()
        .map(|(index, before)| Competitor {
            flow: 0,
            capture: [7; 32],
            prefix: String::new(),
            at: placed.then_some((0, *before as i64 * 16)),
            witness: Some(1000 + index),
        });
    let competitors: Vec<_> = competitors.collect();
    let limits = Limits::default();
    let mut budget = Budget::new(&limits);
    correlate(
        &Iec104Pairing::over(&inputs),
        &inputs,
        &competitors,
        |r| *r,
        &mut budget,
    )
    .unwrap()
}

/// What cannot be read says nothing about what was complete before it.
#[test]
fn an_unreadable_range_competes_from_its_place_on() {
    let competing = Verdict::Ambiguous(Ambiguity::CompetingObservation);
    let found = commands(20, &[7], true);
    let (before, after) = found.split_at(7);
    assert!(before
        .iter()
        .all(|t| t.verdict == Verdict::PairByOrder && t.competing.is_empty()));
    assert!(after
        .iter()
        .all(|t| t.verdict == competing && t.competing == [1000]));
    let listed: usize = after
        .iter()
        .map(|t| t.requests.len() + t.responses.len())
        .sum();
    assert_eq!(listed, 2 * (20 - 7));
    // Without a place it can belong to all of them.
    let found = commands(20, &[7], false);
    assert!(found
        .iter()
        .all(|t| t.verdict == competing && t.competing == [1000]));
}

/// A long group is listed in pieces. Each names the unreadable ranges near it, and not all.
#[test]
fn a_piece_names_the_unreadable_ranges_near_it() {
    let unreadable: Vec<usize> = (0..400).step_by(4).collect();
    let found = commands(400, &unreadable, true);
    assert!(found.len() > 60);
    for one in &found {
        let near = |witness: &usize| {
            let place = unreadable[*witness - 1000];
            let [first, last] = [one.requests[0] / 2, one.requests.last().unwrap() / 2];
            (first.saturating_sub(5)..=last + 5).contains(&place)
        };
        assert!((1..=12).contains(&one.competing.len()), "{one:?}");
        assert!(one.competing.iter().all(near), "{one:?}");
    }
    let named: BTreeSet<_> = found.iter().flat_map(|t| t.competing.clone()).collect();
    assert_eq!(named.len(), unreadable.len());
    // If there are many in one place, a piece names only the last ones.
    let found = commands(40, &[3; 30], true);
    let last: Vec<usize> = (1018..1030).collect();
    assert_eq!(found[3].competing, last);
    // Those without a place have to be named with every piece. If that is too much, the group is
    // listed as one.
    assert!(commands(400, &unreadable[..20], false).len() > 60);
    let everywhere: Vec<usize> = (0..400).collect();
    let [whole] = &commands(400, &everywhere, false)[..] else {
        panic!("in pieces")
    };
    assert_eq!((whole.requests.len(), whole.competing.len()), (400, 400));
}

/// The search and the pages have tables of their own, which their tests compare with this file.
#[test]
fn the_reasons_of_a_pair_are_those_that_the_search_and_the_pages_know() {
    let paired: BTreeMap<_, _> = Verdict::PAIRS
        .iter()
        .map(|(verdict, sure)| (verdict.reason(), sure.as_str()))
        .collect();
    let several: BTreeSet<_> = Verdict::AMBIGUOUS
        .iter()
        .map(|why| Verdict::Ambiguous(*why).reason())
        .collect();
    let paired: Vec<_> = paired
        .iter()
        .map(|(reason, sure)| format!("    \"{reason}\": \"{sure}\""))
        .collect();
    let several: Vec<_> = several.iter().map(|r| format!("    \"{r}\"")).collect();
    let text = format!(
        "{{\n  \"paired\": {{\n{}\n  }},\n  \"ambiguous\": [\n{}\n  ]\n}}\n",
        paired.join(",\n"),
        several.join(",\n")
    );
    let known = include_str!("../../../../tools/tests/fixtures/pair_reasons.json");
    assert_eq!(text, known);
}
