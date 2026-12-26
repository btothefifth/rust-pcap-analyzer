//! What the packets after a part say about the requests in it. A response can come long after
//! its request. Without this, the part with the request would call it unanswered.
use pcap_evidence_core::Result;
use pcap_evidence_protocols::continuity::{
    after,
    state::{self, load_keys, load_total, save_count, save_key, Decoder, Encoder},
    Event, Key,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// The most requests that one part names.
const MOST: usize = 256;
/// How many requests with the same identifiers can wait at a time.
const SAME: usize = 1 << 16;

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

/// A request, by the sequence numbers of its first byte and after its last one.
#[derive(Clone, Copy)]
struct Asked {
    sequence: u32,
    end: u32,
    packet: u64,
}

/// Requests with the same identifiers. A part never calls one of them unanswered if it shows a
/// response that can be the one to it. So it is enough to know the first such response.
#[derive(Default)]
struct Waiting {
    /// Each one that no response can belong to so far, in the order in which they were sent.
    asked: VecDeque<Asked>,
    /// How many responses to the others have not come. The next one can be such a response.
    due: usize,
}

/// Follows the requests of a connection across its parts. Packets are counted from 1.
#[derive(Default)]
pub(crate) struct Requests {
    packets: u64,
    waiting: BTreeMap<Key, Waiting>,
    /// Identifiers of which nobody can tell any more which response is to which request.
    doubted: BTreeSet<Key>,
    /// After a loss a response can belong to a request that the capture does not have.
    lossy: bool,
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

    /// What a [cut](pcap_evidence_protocols::continuity::Continuity::cut) after the last packet says.
    pub(crate) fn cut(&mut self, events: &[Event]) {
        self.hear(self.packets, events);
    }

    fn hear(&mut self, now: u64, events: &[Event]) {
        for event in events {
            match *event {
                Event::Asked {
                    key,
                    sequence,
                    end,
                    packet,
                } => {
                    let waiting = self.waiting.entry(key).or_default();
                    waiting.asked.push_back(Asked {
                        sequence,
                        end,
                        packet,
                    });
                    if waiting.asked.len() > SAME {
                        waiting.due += 1;
                        let first = waiting.asked.pop_front();
                        self.tell(first, u64::MAX, false);
                    }
                }
                Event::Answered { key, acknowledged } | Event::Perhaps { key, acknowledged } => {
                    // Otherwise the response can still come.
                    let came = matches!(event, Event::Answered { .. });
                    let Some(waiting) = self.waiting.get_mut(&key) else {
                        continue;
                    };
                    // Its sender had got these. It cannot answer those that came later.
                    let sent = |request: &Asked| !after(request.end, acknowledged);
                    let count = waiting.asked.partition_point(sent);
                    let before: Vec<_> = waiting.asked.drain(..count).collect();
                    let sure = came && count == 1 && waiting.due == 0;
                    waiting.due = (waiting.due + count).saturating_sub(usize::from(came));
                    if waiting.asked.is_empty() && waiting.due == 0 {
                        self.waiting.remove(&key);
                    }
                    let sure = sure && !self.lossy && !self.doubted.contains(&key);
                    self.tell(before, now, sure);
                }
                Event::Doubted(key) => {
                    self.doubted.insert(key);
                }
                Event::Unread { packet } => self.add(Found {
                    packet,
                    since: u64::MAX,
                    sequence: None,
                    sure: false,
                }),
                Event::Interrupted => {
                    self.lossy = true;
                    for waiting in std::mem::take(&mut self.waiting).into_values() {
                        self.tell(waiting.asked, u64::MAX, false);
                    }
                }
            }
        }
    }

    fn tell(&mut self, asked: impl IntoIterator<Item = Asked>, since: u64, sure: bool) {
        for asked in asked {
            self.add(Found {
                packet: asked.packet,
                since,
                sequence: Some(asked.sequence),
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

    /// How many packets came.
    pub(crate) fn packets(&self) -> u64 {
        self.packets
    }

    /// Everything that matters for the packets to come, and for the parts so far.
    pub(crate) fn save(&self, out: &mut Encoder) -> Result<()> {
        let Self {
            packets,
            waiting,
            doubted,
            lossy,
            parts,
            found,
        } = self;
        out.u64(*packets);
        out.u8(u8::from(*lossy));
        save_count(out, waiting.len())?;
        for (key, Waiting { asked, due }) in waiting {
            save_key(out, key);
            out.u64(*due as u64);
            save_count(out, asked.len())?;
            for asked in asked {
                out.u32(asked.sequence);
                out.u32(asked.end);
                out.u64(asked.packet);
            }
        }
        save_count(out, doubted.len())?;
        doubted.iter().for_each(|key| save_key(out, key));
        save_count(out, parts.len())?;
        for part in parts {
            out.u64(part.last);
            out.u64(part.shown_to);
            match &part.later {
                Later::Known(all) => {
                    state::save_reason(out, None)?;
                    save_count(out, all.len())?;
                    for (sequence, sure) in all {
                        out.u32(*sequence);
                        out.u8(u8::from(*sure));
                    }
                }
                Later::Unknown(reason) => state::save_reason(out, Some(reason))?,
            }
        }
        save_count(out, found.len())?;
        for found in found {
            out.u64(found.packet);
            out.u64(found.since);
            out.option_u32(found.sequence);
            out.u8(u8::from(found.sure));
        }
        Ok(())
    }

    pub(crate) fn load(from: &mut Decoder<'_>) -> Result<Self> {
        let mut requests = Self {
            packets: load_total(from)?,
            lossy: from.boolean()?,
            waiting: load_keys(from, |from| {
                let due = load_total(from)? as usize;
                let mut asked = VecDeque::new();
                for _ in 0..from.u32()? {
                    asked.push_back(Asked {
                        sequence: from.u32()?,
                        end: from.u32()?,
                        packet: from.u64()?,
                    });
                }
                Ok(Waiting { asked, due })
            })?,
            doubted: load_keys(from, |_| Ok(()))?.into_keys().collect(),
            ..Self::default()
        };
        for _ in 0..from.u32()? {
            let (last, shown_to) = (from.u64()?, from.u64()?);
            let later = match state::load_reason(from)? {
                Some(reason) => Later::Unknown(reason),
                None => {
                    let mut all = Answered::new();
                    for _ in 0..from.u32()? {
                        all.insert(from.u32()?, from.boolean()?);
                    }
                    Later::Known(all)
                }
            };
            requests.parts.push(Closed {
                last,
                shown_to,
                later,
            });
        }
        for _ in 0..from.u32()? {
            requests.found.push(Found {
                packet: from.u64()?,
                since: from.u64()?,
                sequence: from.option_u32()?,
                sure: from.boolean()?,
            });
        }
        Ok(requests)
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
    ) -> Vec<std::result::Result<String, &'static str>> {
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
                end: sequence + 12,
                packet,
            },
        )
    }

    fn doubted(packet: u64, id: u16) -> (u64, Event) {
        (packet, Event::Doubted(key(id)))
    }

    /// A response to a request of a packet before `packet`.
    fn answered(packet: u64, id: u16) -> (u64, Event) {
        answered_before(packet, id, packet)
    }

    /// A response whose sender had got the packets before `got`.
    fn answered_before(packet: u64, id: u16, got: u64) -> (u64, Event) {
        let (key, acknowledged) = (key(id), got as u32 * 100);
        (packet, Event::Answered { key, acknowledged })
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
        let end = [answered(40, 4).1];
        assert_eq!(later(40, &told, &end)[0], Ok("900,1000".into()));
        // What shows the end of the connection needs nobody to tell it.
        let told = [asked(38, 1)];
        assert_eq!(
            later(40, &told, &[answered(40, 1).1]),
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
        // After it any response can be that to a request which the capture does not have.
        let told = [(2, Event::Interrupted), asked(3, 1), answered(20, 1)];
        assert_eq!(later(30, &told, &[])[0], Ok("?300".into()));
        // Nor is one with the identifiers of a response too many.
        let told = [
            doubted(2, 1),
            asked(3, 1),
            asked(4, 2),
            answered(20, 1),
            answered(21, 2),
        ];
        assert_eq!(later(30, &told, &[])[0], Ok("?300,400".into()));
        // However many newer ones wait, the response can be that to the first.
        for newer in [1, 7, 8, 9] {
            let mut told = vec![asked(3, 1), asked(4, 1)];
            told.extend((20..20 + newer).map(|packet| asked(packet, 1)));
            assert_eq!(later(40, &told, &[])[0], Ok("none".into()));
            told.push(answered(30, 1));
            assert_eq!(later(40, &told, &[])[0], Ok("?300,?400".into()));
            // A loss leaves that open.
            told.pop();
            told.push((30, Event::Interrupted));
            assert_eq!(later(40, &told, &[])[0], Ok("?300,?400".into()));
        }
        // One of the first two gets no response. So the next one can be a late one to them.
        let told = [
            asked(3, 1),
            asked(4, 1),
            answered(5, 1),
            asked(6, 1),
            answered(20, 1),
            answered(21, 1),
            asked(28, 1),
            answered(36, 1),
        ];
        assert_eq!(later(50, &told[..5], &[])[0], Ok("?600".into()));
        // After as many responses as requests the next one is sure again.
        assert_eq!(
            later(50, &told, &[])[..3],
            [Ok("?600".into()), Ok("none".into()), Ok("2800".into())]
        );
    }

    #[test]
    fn a_response_belongs_to_a_request_that_its_sender_had_got() {
        // The first response was sent before the second request, and the last one before any.
        let told = [
            asked(3, 1),
            asked(6, 1),
            answered_before(20, 1, 5),
            asked(7, 2),
            answered_before(21, 2, 7),
        ];
        assert_eq!(later(30, &told, &[])[0], Ok("300".into()));
        // So the requests still wait for theirs.
        let more = [answered(22, 1), answered(23, 2)];
        let told = [&told[..], &more].concat();
        assert_eq!(later(30, &told, &[])[0], Ok("300,600,700".into()));
        // Both responses can belong to the first two requests, but none to the third.
        let told = [
            asked(3, 1),
            asked(4, 1),
            asked(6, 1),
            answered_before(20, 1, 5),
            answered_before(21, 1, 5),
        ];
        assert_eq!(later(30, &told, &[])[0], Ok("?300,?400".into()));
        let told = [&told[..], &[answered(22, 1)]].concat();
        assert_eq!(later(30, &told, &[])[0], Ok("?300,?400,600".into()));
    }

    #[test]
    fn a_response_that_can_be_to_a_request_leaves_it_open_and_waiting() {
        let perhaps = |packet: u64, id: u16, got: u32| {
            let (key, acknowledged) = (key(id), got * 100);
            (packet, Event::Perhaps { key, acknowledged })
        };
        // Its sender had got the first two requests, and the third has another identifier.
        let told = [
            asked(3, 1),
            asked(4, 1),
            asked(5, 2),
            asked(7, 1),
            perhaps(20, 1, 6),
        ];
        assert_eq!(later(30, &told, &[])[0], Ok("?300,?400".into()));
        // What the part shows itself needs nobody to tell it.
        let told = [asked(3, 1), perhaps(12, 1, 6), perhaps(12, 9, 6)];
        assert_eq!(later(30, &told, &[])[0], Ok("none".into()));
        // The request still waits, so a later response is not to the one after it alone.
        let told = [
            asked(3, 1),
            perhaps(20, 1, 6),
            asked(22, 1),
            answered(40, 1),
        ];
        let found = later(50, &told, &[]);
        assert_eq!(found[0], Ok("?300".into()));
        assert_eq!(found[2], Ok("?2200".into()));
    }

    /// A device whose responses nobody can read must not cost more with each of them.
    #[test]
    fn each_request_is_told_once() {
        let mut requests = Requests::default();
        let asked: Vec<_> = (0..100).map(|n| asked(n, 1).1).collect();
        requests.push(&asked);
        let (key, acknowledged) = (key(1), 20_000);
        for _ in 0..100 {
            requests.push(&[Event::Doubted(key), Event::Perhaps { key, acknowledged }]);
        }
        assert_eq!(requests.found.len(), 100);
        assert!(requests.found.iter().all(|found| !found.sure));
        let waiting = &requests.waiting[&key];
        assert_eq!((waiting.asked.len(), waiting.due), (0, 100));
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
            if let Event::Asked { sequence, end, .. } = &mut event.1 {
                *sequence += n as u32;
                *end = *sequence;
            }
        }
        told.extend((0..256).map(|id| answered(20, id)));
        assert!(later(30, &told, &[])[0].is_ok());
        told.push(answered(20, 256));
        assert_eq!(later(30, &told, &[])[0], Err("too_many_open_requests"));
    }
}
