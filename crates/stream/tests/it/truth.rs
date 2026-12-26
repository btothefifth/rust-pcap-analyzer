//! Random DNP3 and IEC 104 connections with everything that disturbs a decoder, and the truth
//! about them. Both engines read each of them.
//!
//! What a message is about is known by its place in the stream of its side, because the bytes of
//! many messages are the same ([`pcap_evidence_testkit::stations`]). No engine may
//! - call a pair certain that is not a true one,
//! - say that a request has no answer if the capture has a part of the answer or shows that it
//!   lacks it, or that an answer has no request if the capture has the request,
//! - or say something else than the other engine, if both read the connection as a whole and
//!   may go by its port.
mod cases;
mod engines;
mod windows;

use engines::Reading;
use pcap_evidence_testkit::stations::{
    dnp3, iec104, setting, At, Habits, Reported, Truth, KINDS, RUNS, SEED,
};
use pcap_evidence_testkit::talk::{Captured, Random};

fn compare(protocol: &str, talk: fn(Habits, &mut Random) -> (Captured, Truth), which: usize) {
    let runs = setting("TRUTH_RUNS", RUNS);
    let mut random = Random(setting("TRUTH_SEED", SEED));
    for (name, habits, least) in KINDS {
        let (mut all, mut found) = (0, [0, 0]);
        for run in 0..runs {
            // Every second time only what the messages look like tells the protocol.
            let habits = Habits {
                foreign: run % 2 == 1,
                ..habits
            };
            let (captured, truth) = talk(habits, &mut random);
            let name = format!("{protocol} {name} {run}");
            let snapshot = engines::snapshot(&captured, protocol);
            let stream = engines::stream(&captured, protocol, Reading::WHOLE);
            all += truth.asked;
            for (reading, engine) in [
                (Reading::WITHOUT_PORTS, "stream without ports"),
                (Reading::in_windows(50), "stream in windows"),
            ] {
                let reported = engines::stream(&captured, protocol, reading);
                truth.check(&captured, &reported, &format!("{name} {engine}"));
            }
            for (reported, engine) in [(&snapshot, "snapshot"), (&stream, "stream")] {
                let pairs = truth.check(&captured, reported, &format!("{name} {engine}"));
                if engine == "snapshot" {
                    found = [found[0] + pairs[0], found[1] + pairs[1]];
                }
            }
            if habits.foreign {
                continue;
            }
            for (one, two) in snapshot.iter().zip(&stream) {
                assert_eq!(one, two, "{name}");
            }
            assert_eq!(snapshot.len(), stream.len(), "{name}");
        }
        let [certain, likely] = found;
        println!("{protocol} {name}: {certain} of {all} certain, {likely} likely");
        let pairs = if habits.skipped > 0 {
            assert_eq!(certain, 0, "{protocol} {name}");
            likely
        } else {
            certain
        };
        let usual = std::env::var("TRUTH_SEED").is_err();
        assert!(
            !usual || pairs * 100 >= all * least[which],
            "{protocol} {name}"
        );
    }
}

#[test]
fn what_both_engines_say_of_dnp3_is_true() {
    compare("dnp3", dnp3::talk, 0);
}

#[test]
fn what_both_engines_say_of_iec_104_is_true() {
    compare("iec104", iec104::talk, 1);
}
