//! Random DNP3 and IEC 104 connections, whole and in parts. Each message has its rows once, and
//! what they say of the other side of its exchange is true.
use crate::parts::Run;
use pcap_evidence_export::selection::Part;
use pcap_evidence_testkit::json::Value;
use pcap_evidence_testkit::stations::{
    dnp3, iec104, modbus, setting, At, Habits, Reported, Truth, What, KINDS, PAIRS, SEED,
};
use pcap_evidence_testkit::talk::{Captured, Network, Random, START};
use std::collections::{BTreeMap, BTreeSet};

/// So many connections of each kind. A longer run with another seed is worth it after a change:
/// `TRUTH_RUNS=60 TRUTH_SEED=7 cargo test -p pcap-evidence-bundle what_the_parts_say`
const RUNS: u64 = 1;

/// One result, and what is known of its messages.
struct Decoded {
    analysis: Value,
    rows: Value,
}
impl Decoded {
    fn new(run: &Run, part: Option<Part>) -> Self {
        let [analysis, rows] = run.rows(part);
        Self { analysis, rows }
    }

    /// Where the message begins to which `event` refers.
    fn place(&self, event: &Value) -> At {
        let app = self.analysis.at("analysis").array_at("applications");
        let app = &app[event.dec_at("application") as usize];
        let data = app.at("data");
        let message = &data.array_at("messages")[event.dec_at("message") as usize];
        let nth = |list: &str, n: &Value| &data.array_at(list)[n.as_dec().unwrap() as usize];
        let offset: i64 = match message.get("stream_offset") {
            Some(offset) => offset.as_str().unwrap().parse().unwrap(),
            None => {
                let fragments = message.array_at("fragments").iter();
                let frames = fragments
                    .flat_map(|n| nth("application_fragments", n).array_at("link_frames"))
                    .map(|n| nth("link_frames", n).str_at("stream_offset"));
                frames.map(|text| text.parse().unwrap()).min().unwrap()
            }
        };
        let flow = &self.analysis.at("analysis").array_at("flows")[app.dec_at("flow") as usize];
        let direction = app.u64_at("direction") as usize;
        let stream = &flow.array_at("streams")[direction];
        let end = ["endpoint_a", "endpoint_b"][direction];
        let side = usize::from(flow.at(end).u64_at("port") != 41000);
        let sequence = stream.u64_at("base_sequence") as i64 + offset;
        (side, (sequence - i64::from(START[side])) as u32)
    }

    fn reported(&self) -> Vec<Reported> {
        let all = self.analysis.at("analysis");
        let all = all.array_at("transaction_candidates").iter();
        all.map(|one| {
            let list = |side| {
                let all = one.get(side).and_then(Value::as_array).unwrap_or_default();
                all.iter().map(|event| self.place(event)).collect()
            };
            Reported {
                reason: one.str_at("reason").to_owned(),
                requests: list("requests"),
                responses: list("responses"),
                others: list("unclassified_messages"),
            }
        })
        .collect()
    }
}

type Generator = fn(Habits, &mut Random) -> (Captured, Truth);

/// By the place of a message and the number of one of its items, what a row says the item is, and
/// whether it is of a request with a certain answer.
type Items = BTreeMap<(At, u64), (String, bool)>;
/// How often a row says each outcome.
type Outcomes = BTreeMap<String, usize>;

/// What a row says became of a request is true. Whatever is not certain has another word.
fn asked(truth: &Truth, captured: &Captured, n: usize, row: &Value) -> bool {
    let (all, some) = truth.held(captured, What::Answer(n));
    let association = row.str_at("association");
    let reply = row.at("reply").as_str();
    match row.str_at("outcome") {
        // Nothing of an answer is in the capture, and nothing shows that it lacks one.
        "unanswered" => !some && captured.ended && association == "none" && reply.is_none(),
        "open" => !some && !captured.ended && association == "none" && reply.is_none(),
        "answered" => {
            let accepted = association == "verified" && reply == Some("accepted");
            accepted && all && truth.answers(captured, n, false)
        }
        "exception" | "rejected" => {
            let rejected = association == "verified" && reply != Some("accepted");
            rejected && all && truth.answers(captured, n, true)
        }
        "candidate" => association == "candidate" && reply.is_some(),
        "answered_later" => some && association == "none",
        "unresolved" | "ambiguous" => reply != Some("accepted") || association != "verified",
        "no_response_expected" => !some,
        _ => false,
    }
}

/// Checks the rows of `one`, and adds them to `items`.
fn check(
    truth: &Truth,
    captured: &Captured,
    one: &Decoded,
    (items, outcomes): (&mut Items, &mut Outcomes),
    name: &str,
) {
    let projection = one.rows.at("projection");
    let points = projection.array_at("points").iter();
    for row in points.chain(projection.array_at("exchanges")) {
        let at = one.place(row.at("message"));
        let (outcome, what) = (row.str_at("outcome"), truth.at(&at));
        let named = || {
            let known = match what {
                What::Request(n) => truth.held(captured, What::Answer(n)),
                _ => (false, false),
            };
            format!(
                "{name}: {at:?} {what:?} answer {known:?} ended {} {row}",
                captured.ended
            )
        };
        let holds = match what {
            What::Request(n) if row.str_at("role") == "request" => {
                *outcomes.entry(outcome.to_owned()).or_default() += 1;
                asked(truth, captured, n, row)
            }
            // What the capture has of the answer, whether or not it has the request.
            What::Answer(n) => {
                let refuses = truth.refusals.contains(&at);
                let unknown = outcome == "no_request" && truth.held(captured, What::Request(n)).0;
                let says = match row.at("reply").as_str() {
                    None | Some("unclear") => ["unresolved", "ambiguous"].contains(&outcome),
                    Some(says) => (says != "accepted") == refuses,
                };
                says && !unknown
            }
            _ => true,
        };
        assert!(holds, "{}", named());
        let item = ["type", "point", "value", "read", "write"];
        let item = item.map(|key| format!("{:?}", row.get(key)));
        let sure = row.str_at("association") == "verified" && row.str_at("role") == "request";
        let ordinal = row.get("ordinal").map_or(0, |n| n.as_u64().unwrap());
        let old = items.insert((at, ordinal), (item.join(" "), sure));
        assert!(old.is_none(), "{} twice", named());
    }
}

/// Of a hundred rows of the whole, the parts may lack `missing`.
fn compare(protocol: &str, talk: Generator, missing: usize) {
    let mut random = Random(setting("TRUTH_SEED", SEED));
    let mut total = [0, 0];
    let (mut all, mut missed) = (0, 0);
    for (kind, habits, _) in KINDS {
        let mut sure = [0, 0];
        for run in 0..setting("TRUTH_RUNS", RUNS) {
            let (captured, truth) = talk(habits, &mut random);
            let name = format!("{protocol} {kind} {run}");
            let source = Run::new(&captured.bytes);
            let mut outcomes = Outcomes::new();
            // The answers that stand beside their request, and so have no row of their own.
            let mut beside = BTreeSet::new();
            let mut read = |part: Option<Part>, items: &mut Items, name: &str| {
                let one = Decoded::new(&source, part);
                let mut pairs = one.reported();
                pairs.retain(|one| PAIRS.contains(&&*one.reason));
                truth.check(&captured, &pairs, name);
                beside.extend(pairs.iter().flat_map(|one| &one.responses).copied());
                check(&truth, &captured, &one, (items, &mut outcomes), name);
                let projection = one.rows.at("projection");
                let unread = ["unread", "undecoded"].map(|list| projection.array_at(list));
                unread.iter().any(|list| !list.is_empty())
            };
            let mut whole = Items::new();
            read(None, &mut whole, &name);
            let size = 20 + random.below(100);
            let mut parts = Items::new();
            let mut unread = false;
            for part in source.parts(size, 1 << 20) {
                let name = format!("{name} in parts of {size}: {part:?}");
                unread |= read(Some(part), &mut parts, &name);
            }
            // A part can begin after bytes that nobody can read. So it finds more than the whole.
            // One without a known start can begin inside a message, and says so.
            let harmed = habits.damaged > 0 || habits.network.lost > 0 || habits.skipped > 0;
            for (item, (says, _)) in &whole {
                match parts.get(item) {
                    Some((found, _)) => assert_eq!(found, says, "{name}: {item:?}"),
                    None if beside.contains(&item.0) => {}
                    None if harmed && unread => missed += 1,
                    None => panic!("{name} in parts of {size}: {item:?} is missing"),
                }
            }
            if !harmed {
                assert_eq!(parts.len(), whole.len(), "{name} in parts of {size}");
            }
            all += whole.len();
            for (sure, items) in sure.iter_mut().zip([&whole, &parts]) {
                let first = |((_, n), (_, sure)): &(&(At, u64), &(_, bool))| *n == 0 && *sure;
                *sure += items.iter().filter(first).count();
            }
        }
        println!("{protocol} {kind}: {sure:?} requests with a certain answer");
        total = [total[0] + sure[0], total[1] + sure[1]];
    }
    println!("{protocol}: {total:?}, {missed} of {all} rows only in the whole");
    assert!(missed * 100 <= all * missing, "{missed} of {all}");
    assert!(total[1] * 100 >= total[0] * 85, "{total:?}");
}

#[test]
fn what_the_parts_say_of_dnp3_is_true() {
    compare("dnp3", dnp3::talk, 1);
}

#[test]
fn what_the_parts_say_of_iec_104_is_true() {
    compare("iec104", iec104::talk, 1);
}

/// Connections that are closed or broken off, and recorders that stop before that or after it.
/// Nothing that a row says of a request may be false, in the whole and in parts. No device here
/// answers twice, because nothing shows that the next request with the same number did not get
/// the second answer.
fn stopped(protocol: &str, talk: Generator) {
    let split = Network {
        split: [200, 200],
        ..Network::default()
    };
    let calm = Habits {
        network: split,
        ends: true,
        confirm: 400,
        parts: 200,
        silent: 200,
        late: 100,
        told: 300,
        ..KINDS[0].1
    };
    let unruly = Network {
        joined: 100,
        again: 60,
        swapped: 40,
        ..split
    };
    // While one station is silent the others go on, so its answer comes much later.
    let crowd = Habits {
        stations: 6,
        ..calm
    };
    let with = |lost, network| Network { lost, ..network };
    let kinds = [
        ("calm", calm),
        ("crowd", crowd),
        (
            "unruly",
            Habits {
                network: unruly,
                retries: 500,
                ..crowd
            },
        ),
        (
            "strange",
            Habits {
                strange: 200,
                everyone: 100,
                ..crowd
            },
        ),
        (
            "lost",
            Habits {
                network: with(20, split),
                ..crowd
            },
        ),
        (
            "much lost",
            Habits {
                network: with(150, split),
                ..calm
            },
        ),
        (
            "lost and unruly",
            Habits {
                network: with(20, unruly),
                retries: 500,
                ..calm
            },
        ),
        (
            "no start",
            Habits {
                skipped: 9,
                ..crowd
            },
        ),
        (
            "damaged",
            Habits {
                damaged: 40,
                ..crowd
            },
        ),
    ];
    let mut random = Random(setting("TRUTH_SEED", SEED));
    let mut all = [Outcomes::new(), Outcomes::new()];
    for (kind, habits) in kinds {
        let mut outcomes = [Outcomes::new(), Outcomes::new()];
        let mut look = |captured: &Captured, truth: &Truth, size: Option<u64>, name: &str| {
            let source = Run::new(&captured.bytes);
            let one = Decoded::new(&source, None);
            let [whole, parts] = &mut outcomes;
            check(truth, captured, &one, (&mut Items::new(), whole), name);
            let mut items = Items::new();
            for part in size.map_or(Vec::new(), |size| source.parts(size, 1 << 20)) {
                let name = format!("{name} in parts of {size:?}: {part:?}");
                let one = Decoded::new(&source, Some(part));
                check(truth, captured, &one, (&mut items, parts), &name);
            }
        };
        for run in 0..setting("TRUTH_RUNS", RUNS) {
            // After each packet of a short one, and somewhere in a long one.
            let short = Habits {
                exchanges: 6,
                ..habits
            };
            let (whole, truth) = talk(short, &mut random);
            for packets in 1..=whole.packets.len() {
                let name = format!("{protocol} {kind} {run}, the first {packets} packets");
                look(&whole.first(packets), &truth, None, &name);
            }
            // The end alone can show that something before it is missing.
            for n in 0..20 {
                let tiny = Habits {
                    exchanges: 3,
                    ..habits
                };
                let (whole, truth) = talk(tiny, &mut random);
                let name = format!("{protocol} {kind} {run}, tiny {n}");
                if !whole.packets.is_empty() {
                    look(&whole, &truth, None, &name);
                }
            }
            let (whole, truth) = talk(habits, &mut random);
            let packets = whole.packets.len();
            let some = packets / 2 + random.below(packets as u64 / 2) as usize;
            for packets in [some, packets] {
                let size = 10 + random.below(50);
                let name = format!("{protocol} {kind} {run}, the first {packets} packets");
                look(&whole.first(packets), &truth, Some(size), &name);
            }
        }
        println!("{protocol} {kind}: {outcomes:?}");
        for (all, some) in all.iter_mut().zip(outcomes) {
            for (outcome, n) in some {
                *all.entry(outcome).or_default() += n;
            }
        }
    }
    // Each word has been put to the test.
    for all in &all {
        for word in ["answered", "candidate", "open", "unanswered", "unresolved"] {
            let count = all.get(word).copied().unwrap_or(0);
            assert!(count > 3, "{protocol} {word}: {all:?}");
        }
    }
}

#[test]
fn what_became_of_a_modbus_request_is_true_wherever_the_recording_stops() {
    stopped("modbus", modbus::talk);
}

#[test]
fn what_became_of_a_dnp3_request_is_true_wherever_the_recording_stops() {
    stopped("dnp3", dnp3::talk);
}

#[test]
fn what_became_of_an_iec_104_request_is_true_wherever_the_recording_stops() {
    stopped("iec104", iec104::talk);
}

#[test]
fn what_the_parts_say_of_modbus_is_true() {
    // After a wrong length nothing shows where the next message begins.
    compare("modbus", modbus::talk, 5);
}
