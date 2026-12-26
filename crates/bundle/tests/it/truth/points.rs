//! Random DNP3 and IEC 104 connections, whole and in parts. Each message has its rows once, and
//! what they say of the other side of its exchange is true.
use crate::parts::Run;
use pcap_evidence_export::selection::Part;
use pcap_evidence_testkit::json::Value;
use pcap_evidence_testkit::stations::{
    dnp3, iec104, setting, At, Habits, Reported, Truth, What, KINDS, PAIRS, SEED,
};
use pcap_evidence_testkit::talk::{Captured, Random, START};
use std::collections::BTreeMap;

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

/// By the place of a message and the number of one of its items, what a row says the item is, and
/// whether it is of a request with a certain answer.
type Items = BTreeMap<(At, u64), (String, bool)>;

/// Checks the rows of `one`, and adds them to `items`.
fn check(truth: &Truth, captured: &Captured, one: &Decoded, items: &mut Items, name: &str) {
    for row in one.rows.at("projection").array_at("points") {
        let at = one.place(row.at("message"));
        let outcome = row.str_at("outcome");
        let what = truth.at(&at);
        let named = || format!("{name}: {outcome} {at:?} {what:?}");
        match (outcome, what) {
            // No part of the answer is in the capture, and nothing shows that it lacks one.
            ("unanswered", What::Request(n)) => {
                assert!(!truth.held(captured, What::Answer(n)).1, "{}", named());
            }
            ("answered_later", What::Request(n)) => {
                assert!(truth.held(captured, What::Answer(n)).1, "{}", named());
            }
            ("no_request", What::Answer(n)) => {
                assert!(!truth.held(captured, What::Request(n)).0, "{}", named());
            }
            _ => {}
        }
        let item = ["type", "point", "value"].map(|key| format!("{:?}", row.at(key)));
        let sure = row.str_at("association") == "verified" && row.str_at("role") == "request";
        let old = items.insert((at, row.u64_at("ordinal")), (item.join(" "), sure));
        assert!(old.is_none(), "{} twice", named());
    }
}

fn compare(protocol: &str, talk: fn(Habits, &mut Random) -> (Captured, Truth)) {
    let mut random = Random(setting("TRUTH_SEED", SEED));
    let mut total = [0, 0];
    let (mut all, mut missed) = (0, 0);
    for (kind, habits, _) in KINDS {
        let mut sure = [0, 0];
        for run in 0..setting("TRUTH_RUNS", RUNS) {
            let (captured, truth) = talk(habits, &mut random);
            let name = format!("{protocol} {kind} {run}");
            let source = Run::new(&captured.bytes);
            let read = |part: Option<Part>, items: &mut Items, name: &str| {
                let one = Decoded::new(&source, part);
                let mut pairs = one.reported();
                pairs.retain(|one| PAIRS.contains(&&*one.reason));
                truth.check(&captured, &pairs, name);
                check(&truth, &captured, &one, items, name);
                !one.rows.at("projection").array_at("unread").is_empty()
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
    assert!(missed * 100 <= all, "{missed} of {all}");
    assert!(total[1] * 100 >= total[0] * 85, "{total:?}");
}

#[test]
fn what_the_parts_say_of_dnp3_is_true() {
    compare("dnp3", dnp3::talk);
}

#[test]
fn what_the_parts_say_of_iec_104_is_true() {
    compare("iec104", iec104::talk);
}
