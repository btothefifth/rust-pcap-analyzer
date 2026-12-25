//! What the packets after a part say about the requests in it. A response can come long after
//! its request. Without this, the part with the request would call it unanswered.
use pcap_evidence_protocols::modbus::{continuity::Event, pairing::Key};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// The most requests that one part names.
const MOST: usize = 256;
/// How many requests with the same identifiers can wait at a time. After so many newer ones
/// nobody expects a response to the first any more.
const SAME: usize = 8;

/// Requests by the sequence number of their first byte, and whether each one was answered
/// after the part (`true`) or nobody can tell (`false`).
pub(crate) type Answered = BTreeMap<u32, bool>;

pub(crate) enum Later {
    Known(Answered),
    Unknown(&'static str),
}

impl Later {
    /// `SEQUENCE,...`, with `?` before those of which nobody can tell, or `none` if no request
    /// of the part got a response after it.
    pub(crate) fn text(all: &Answered) -> String {
        if all.is_empty() {
            return "none".into();
        }
        let name = |(n, sure): (&u32, &bool)| format!("{}{n}", if *sure { "" } else { "?" });
        all.iter().map(name).collect::<Vec<_>>().join(",")
    }

    /// Whether this is such a text. It has one spelling, because it is part of what identifies
    /// a result.
    pub(crate) fn is_text(text: &str) -> bool {
        let mut all = Answered::new();
        for item in text.split(',').filter(|_| text != "none") {
            let number = item.strip_prefix('?');
            let Ok(sequence) = number.unwrap_or(item).parse() else {
                return false;
            };
            all.insert(sequence, number.is_none());
        }
        all.len() <= MOST && Self::text(&all) == text
    }
}

struct Closed {
    last: u64,
    shown_to: u64,
    later: Later,
}

impl Closed {
    fn add(&mut self, sequence: u32, sure: bool) {
        if let Later::Known(all) = &mut self.later {
            all.entry(sequence)
                .and_modify(|known| *known &= sure)
                .or_insert(sure);
            if all.len() > MOST {
                self.later = Later::Unknown("too_many_open_requests");
            }
        }
    }
}

/// Something about a request that came with `packet`.
struct Found {
    packet: u64,
    /// The packet since which it is so. Without a sequence number the packet was not read.
    since: u64,
    sequence: Option<u32>,
    sure: bool,
}

/// Requests with the same identifiers that wait for a response.
#[derive(Default)]
struct Waiting {
    asked: VecDeque<(u32, u64)>,
    responses_due: usize,
}

/// Follows the requests of a connection across its parts. Packets are counted from 1.
#[derive(Default)]
pub(crate) struct Requests {
    packets: u64,
    waiting: BTreeMap<Key, Waiting>,
    /// Identifiers with a response too many. Any other one can be that of another request.
    doubted: BTreeSet<Key>,
    parts: Vec<Closed>,
    /// What concerns the part that is not closed yet.
    found: Vec<Found>,
}

impl Requests {
    /// What the next packet says.
    pub(crate) fn push(&mut self, events: &[Event]) {
        self.packets += 1;
        self.hear(self.packets, events);
    }

    fn hear(&mut self, now: u64, events: &[Event]) {
        for event in events {
            match *event {
                Event::Asked {
                    key,
                    sequence,
                    packet,
                } => {
                    let waiting = self.waiting.entry(key).or_default();
                    waiting.asked.push_back((sequence, packet));
                    waiting.responses_due += 1;
                    if waiting.asked.len() > SAME {
                        waiting.asked.pop_front();
                        waiting.responses_due -= 1;
                    }
                }
                Event::Answered(key) => {
                    let Some(waiting) = self.waiting.get_mut(&key) else {
                        continue;
                    };
                    let sure = waiting.asked.len() == 1 && !self.doubted.contains(&key);
                    let asked = waiting.asked.clone();
                    waiting.responses_due -= 1;
                    if waiting.responses_due == 0 {
                        self.waiting.remove(&key);
                    }
                    self.tell(asked, now, sure);
                }
                Event::Unasked(key) => {
                    self.doubted.insert(key);
                }
                Event::Unread { packet } => self.add(Found {
                    packet,
                    since: u64::MAX,
                    sequence: None,
                    sure: false,
                }),
                Event::Interrupted => {
                    for waiting in std::mem::take(&mut self.waiting).into_values() {
                        self.tell(waiting.asked, u64::MAX, false);
                    }
                }
            }
        }
    }

    fn tell(&mut self, asked: VecDeque<(u32, u64)>, since: u64, sure: bool) {
        for (sequence, packet) in asked {
            self.add(Found {
                packet,
                since,
                sequence: Some(sequence),
                sure,
            });
        }
    }

    fn add(&mut self, found: Found) {
        let at = self.parts.partition_point(|part| part.last < found.packet);
        let Some(part) = self.parts.get_mut(at) else {
            self.found.push(found);
            return;
        };
        match found.sequence {
            // The part shows the response itself, or everything that makes it uncertain.
            Some(_) if found.since <= part.shown_to => {}
            Some(sequence) => part.add(sequence, found.sure),
            None => part.later = Later::Unknown("request_not_readable"),
        }
    }

    /// The next part ends with the packet `last`, and shows those up to `shown_to`.
    pub(crate) fn close(&mut self, last: u64, shown_to: u64) {
        self.parts.push(Closed {
            last,
            shown_to,
            later: Later::Known(Answered::new()),
        });
        for found in std::mem::take(&mut self.found) {
            self.add(found);
        }
    }

    /// One item for each part. `events` are the last ones, after all packets.
    pub(crate) fn finish(mut self, events: &[Event]) -> impl Iterator<Item = Later> {
        self.hear(u64::MAX, events);
        let packets = self.packets;
        self.parts.into_iter().map(move |part| {
            if part.shown_to < packets {
                part.later
            } else {
                // Nothing comes after what this part shows.
                Later::Known(Answered::new())
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(id: u16) -> Key {
        format!("{id}:1:3").parse().unwrap()
    }

    /// What the parts say if `told` packets have these events and the others none. The parts are
    /// ten packets long and show five more.
    fn later(
        packets: u64,
        told: &[(u64, Event)],
        last: &[Event],
    ) -> Vec<Result<String, &'static str>> {
        let mut requests = Requests::default();
        for packet in 1..=packets {
            let events = told.iter().filter(|(at, _)| *at == packet);
            requests.push(&events.map(|(_, event)| *event).collect::<Vec<_>>());
            // The planner closes a part when it has what the part shows.
            if packet % 10 == 5 && packet > 10 {
                requests.close(packet - 5, packet);
            }
        }
        requests.close(packets, packets);
        let parts = requests.finish(last).map(|later| match later {
            Later::Known(all) => Ok(Later::text(&all)),
            Later::Unknown(reason) => Err(reason),
        });
        parts.collect()
    }

    fn asked(packet: u64, id: u16) -> (u64, Event) {
        let sequence = packet as u32 * 100;
        (
            packet,
            Event::Asked {
                key: key(id),
                sequence,
                packet,
            },
        )
    }

    fn unasked(packet: u64, id: u16) -> (u64, Event) {
        (packet, Event::Unasked(key(id)))
    }

    fn answered(packet: u64, id: u16) -> (u64, Event) {
        (packet, Event::Answered(key(id)))
    }

    #[test]
    fn a_text_has_one_spelling() {
        for text in ["none", "0", "?0", "4294967295", "7,?8,9"] {
            assert!(Later::is_text(text), "{text}");
        }
        for text in [
            "",
            "None",
            "none,1",
            "1,none",
            "07",
            "+7",
            "7,",
            "8,7",
            "7,7",
            "7,?7",
            "??7",
            "-1",
            "4294967296",
        ] {
            assert!(!Later::is_text(text), "{text}");
        }
        let many = |n: u32| (0..n).map(|n| n.to_string()).collect::<Vec<_>>().join(",");
        assert!(Later::is_text(&many(256)));
        assert!(!Later::is_text(&many(257)));
    }

    #[test]
    fn a_part_names_the_requests_that_are_answered_after_all_it_shows() {
        let none = || Ok("none".to_owned());
        let told = [
            asked(7, 1),
            answered(8, 1),
            asked(8, 2),
            answered(15, 2),
            asked(9, 3),
            answered(16, 3),
            asked(10, 4),
            // The part does not show this one, but its request is not in it either.
            asked(11, 5),
            answered(35, 5),
        ];
        assert_eq!(
            later(40, &told, &[]),
            [Ok("900".into()), Ok("1100".into()), none(), none()]
        );
        // The last events can come after all packets.
        let end = [Event::Answered(key(4))];
        assert_eq!(later(40, &told, &end)[0], Ok("900,1000".into()));
        // What shows the end of the connection needs nobody to tell it.
        let told = [asked(38, 1)];
        assert_eq!(
            later(40, &told, &[Event::Answered(key(1))]),
            [none(), none(), none(), none()]
        );
    }

    #[test]
    fn a_response_that_fits_several_requests_leaves_them_open() {
        let told = [
            asked(3, 1),
            asked(4, 1),
            asked(5, 2),
            answered(20, 1),
            answered(21, 1),
            answered(22, 1),
        ];
        assert_eq!(later(30, &told, &[])[0], Ok("?300,?400".into()));
        // One that was sure is not any more after a loss.
        let told = [
            asked(3, 1),
            answered(20, 1),
            asked(4, 2),
            (25, Event::Interrupted),
            answered(26, 2),
        ];
        assert_eq!(later(30, &told, &[])[0], Ok("300,?400".into()));
        // Nor is one with the identifiers of a response too many.
        let told = [
            unasked(2, 1),
            asked(3, 1),
            asked(4, 2),
            answered(20, 1),
            answered(21, 2),
        ];
        assert_eq!(later(30, &told, &[])[0], Ok("?300,400".into()));
        // After eight newer ones nobody waits for a response.
        let mut told = vec![asked(3, 1)];
        told.extend((20..28).map(|packet| asked(packet, 1)));
        told.push(answered(29, 1));
        assert_eq!(later(40, &told, &[])[0], Ok("none".into()));
        told.pop();
        told.pop();
        told.push(answered(29, 1));
        assert_eq!(later(40, &told, &[])[0], Ok("?300".into()));
    }

    #[test]
    fn a_part_says_why_nothing_is_known_about_its_requests() {
        let unread = |at, packet| (at, Event::Unread { packet });
        let told = [unread(4, 4), asked(5, 1), answered(30, 1), unread(33, 12)];
        let found = later(50, &told, &[]);
        assert_eq!(
            found[..2],
            [Err("request_not_readable"), Err("request_not_readable")]
        );
        assert_eq!(found[2], Ok("none".into()));
        let mut told: Vec<_> = (0..257).map(|id| asked(3, id)).collect();
        for (n, event) in told.iter_mut().enumerate() {
            if let Event::Asked { sequence, .. } = &mut event.1 {
                *sequence += n as u32;
            }
        }
        told.extend((0..256).map(|id| answered(20, id)));
        assert!(later(30, &told, &[])[0].is_ok());
        told.push(answered(20, 256));
        assert_eq!(later(30, &told, &[])[0], Err("too_many_open_requests"));
    }
}
