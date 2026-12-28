//! What the packets after a part say about the requests in it. A response can come long after
//! its request. Without this, the part with the request would call it unanswered.
use crate::edges::MARGIN;
use pcap_evidence_core::{tcp::ending::End, Result};
use pcap_evidence_protocols::continuity::{
    after,
    state::{self, load_key, load_keys, load_total, save_count, save_key, Decoder, Encoder},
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

/// How a connection ended after a part. Any other end leaves its requests open.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Ended {
    Closed,
    Reset,
}

impl Ended {
    const ALL: [Self; 2] = [Self::Closed, Self::Reset];

    /// The same word as in a replay of the whole connection.
    fn text(self) -> &'static str {
        match self {
            Self::Closed => End::Closed.as_str(),
            Self::Reset => End::Reset.as_str(),
        }
    }
}

pub(crate) enum Later {
    /// The end is there only if a request of the part still waited when it came. The others do
    /// not need it, and a part must not change with everything that comes after it.
    Known(Option<Ended>, Answered),
    Unknown(&'static str),
}

impl Later {
    /// `[closed|reset,]SEQUENCE,...`, with `?` before those of which nobody can tell, or `none`
    /// without any of this. So a request without either of them waits, as far as was recorded.
    pub(crate) fn text(ended: Option<Ended>, all: &Answered) -> String {
        let ended = ended.map(|ended| ended.text().to_owned());
        let name = |(n, sure): (&u32, &bool)| format!("{}{n}", if *sure { "" } else { "?" });
        let words: Vec<_> = ended.into_iter().chain(all.iter().map(name)).collect();
        if words.is_empty() {
            return "none".into();
        }
        words.join(",")
    }

    /// Whether this is such a text. It has one spelling, because it is part of what identifies
    /// a result.
    pub(crate) fn is_text(text: &str) -> bool {
        let (first, rest) = text.split_once(',').unwrap_or((text, ""));
        let ended = Ended::ALL.into_iter().find(|ended| ended.text() == first);
        let items = if ended.is_some() { rest } else { text };
        let mut all = Answered::new();
        for item in items
            .split(',')
            .filter(|_| !(items.is_empty() || text == "none"))
        {
            let number = item.strip_prefix('?');
            let Ok(sequence) = number.unwrap_or(item).parse() else {
                return false;
            };
            all.insert(sequence, number.is_none());
        }
        all.len() <= MOST && Self::text(ended, &all) == text
    }
}

struct Closed {
    last: u64,
    shown_to: u64,
    later: Later,
}

impl Closed {
    fn add(&mut self, sequence: u32, sure: bool) {
        if let Later::Known(_, all) = &mut self.later {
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
    read: Option<[u16; 2]>,
}

/// The response in the packet `answered` belongs to a request of the packet `asked` that reads
/// this, and to no other one.
struct Read {
    key: Key,
    asked: u64,
    answered: u64,
    items: [u16; 2],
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
    /// After a loss a response can belong to a request that the capture does not have, until the
    /// packets show that no such request waits.
    lossy: bool,
    parts: Vec<Closed>,
    /// What concerns the part that is not closed yet.
    found: Vec<Found>,
    /// Those whose response is so much later that a part can show it without the request.
    reads: Vec<Read>,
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
                    read,
                } => {
                    let waiting = self.waiting.entry(key).or_default();
                    waiting.asked.push_back(Asked {
                        sequence,
                        end,
                        packet,
                        read,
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
                    if let (true, [Asked { packet, read, .. }]) = (sure, &before[..]) {
                        let far = now.saturating_sub(*packet) > MARGIN as u64;
                        self.reads.extend(read.filter(|_| far).map(|items| Read {
                            key,
                            asked: *packet,
                            answered: now,
                            items,
                        }));
                    }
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
                Event::Interrupted | Event::Regained => {
                    self.lossy = *event == Event::Interrupted;
                    for waiting in std::mem::take(&mut self.waiting).into_values() {
                        self.tell(waiting.asked, u64::MAX, false);
                    }
                }
                Event::Expected { key, count } => {
                    let waiting = self.waiting.entry(key).or_default();
                    waiting.due = count.saturating_sub(waiting.asked.len());
                    if waiting.asked.is_empty() && waiting.due == 0 {
                        self.waiting.remove(&key);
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

    /// What the requests before the packet `first` read that have their response in a packet up to
    /// `last`. Not if there are two of them with the same identifiers, or another response.
    pub(crate) fn reads(&self, first: u64, last: u64) -> BTreeMap<Key, [u16; 2]> {
        let mut all = BTreeMap::new();
        let within = |read: &&Read| read.asked < first && (first..=last).contains(&read.answered);
        for read in self.reads.iter().filter(within) {
            let one = all.entry(read.key).or_insert(Some(read.items));
            if self.doubted.contains(&read.key) || *one != Some(read.items) {
                *one = None;
            }
        }
        let one = |(key, items): (Key, Option<_>)| Some((key, items?));
        all.into_iter().filter_map(one).collect()
    }

    /// No part shows the packets before `first` any more.
    pub(crate) fn forget(&mut self, first: u64) {
        self.reads.retain(|read| read.answered >= first);
    }

    /// The next part ends with the packet `last`, and shows those up to `shown_to`.
    pub(crate) fn close(&mut self, last: u64, shown_to: u64) {
        self.parts.push(Closed {
            last,
            shown_to,
            later: Later::Known(None, Answered::new()),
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
            reads,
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
                out.u8(u8::from(asked.read.is_some()));
                asked.read.iter().flatten().for_each(|n| out.u16(*n));
            }
        }
        save_count(out, doubted.len())?;
        doubted.iter().for_each(|key| save_key(out, key));
        save_count(out, parts.len())?;
        for part in parts {
            out.u64(part.last);
            out.u64(part.shown_to);
            match &part.later {
                // The end comes only with [`Self::finish`].
                Later::Known(_, all) => {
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
        save_count(out, reads.len())?;
        for read in reads {
            save_key(out, &read.key);
            out.u64(read.asked);
            out.u64(read.answered);
            read.items.iter().for_each(|n| out.u16(*n));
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
                        read: match from.boolean()? {
                            true => Some([from.u16()?, from.u16()?]),
                            false => None,
                        },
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
                    Later::Known(None, all)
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
        for _ in 0..from.u32()? {
            requests.reads.push(Read {
                key: load_key(from)?,
                asked: from.u64()?,
                answered: from.u64()?,
                items: [from.u16()?, from.u16()?],
            });
        }
        Ok(requests)
    }

    /// One item for each part. `events` are the last ones, after all packets, and `end` is how the
    /// connection ended, if it did.
    pub(crate) fn finish(
        mut self,
        events: &[Event],
        end: Option<End>,
    ) -> impl Iterator<Item = Later> {
        self.hear(u64::MAX, events);
        let ended = match end {
            None | Some(End::AfterLoss) => None,
            Some(End::Closed) => Some(Ended::Closed),
            Some(End::Reset) => Some(Ended::Reset),
        };
        for part in &mut self.parts {
            // Nothing comes after what such a part shows. Only the end can hide something from it.
            if part.shown_to >= self.packets && end != Some(End::AfterLoss) {
                let open = !matches!(&part.later, Later::Known(_, all) if all.is_empty());
                part.later = Later::Known(ended.filter(|_| open), Answered::new());
            }
        }
        // What still waits.
        for asked in std::mem::take(&mut self.waiting)
            .into_values()
            .flat_map(|waiting| waiting.asked)
        {
            let at = self.parts.partition_point(|part| part.last < asked.packet);
            let Some(part) = self.parts.get_mut(at) else {
                continue;
            };
            if end == Some(End::AfterLoss) {
                part.add(asked.sequence, false);
            } else if let Later::Known(own, _) = &mut part.later {
                *own = ended;
            }
        }
        self.parts.into_iter().map(|part| part.later)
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
        ended(packets, told, last, None)
    }

    fn ended(
        packets: u64,
        told: &[(u64, Event)],
        last: &[Event],
        end: Option<End>,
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
        let parts = requests.finish(last, end).map(|later| match later {
            Later::Known(ended, all) => Ok(Later::text(ended, &all)),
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
                read: None,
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
        for text in [
            "none",
            "0",
            "?0",
            "4294967295",
            "7,?8,9",
            "closed",
            "reset",
            "closed,7,?8",
        ] {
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
            "closed,",
            "closed,none",
            "none,closed",
            "7,closed",
            "closed,reset",
            "reset_after_loss",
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
    fn the_end_of_a_connection_is_told_to_the_parts_whose_requests_waited_for_it() {
        let told = [
            asked(3, 1),
            asked(4, 2),
            answered(20, 2),
            asked(13, 3),
            answered(14, 3),
            asked(35, 4),
        ];
        let of = |end| ended(40, &told, &[], end);
        let ok = |all: [&str; 4]| all.map(|text| Ok(text.to_owned()));
        assert_eq!(of(None), ok(["400", "none", "none", "none"]));
        // The second part has nothing that waits, so it stays as it was.
        assert_eq!(
            of(Some(End::Closed)),
            ok(["closed,400", "none", "none", "closed"])
        );
        assert_eq!(
            of(Some(End::Reset)),
            ok(["reset,400", "none", "none", "reset"])
        );
        // The bytes that are missing can be the response to any of them.
        assert_eq!(
            of(Some(End::AfterLoss)),
            ok(["?300,400", "none", "none", "?3500"])
        );
        // The same if bytes are missing long before the end, and nobody tells any more what waits.
        let lost = [asked(3, 1), (12, Event::Interrupted), asked(35, 4)];
        for last in [&[][..], &[Event::Interrupted]] {
            let of = |end| ended(40, &lost, last, end).swap_remove(3).unwrap();
            assert_eq!(of(None), "none");
            assert_eq!(of(Some(End::Closed)), "closed");
            assert_eq!(of(Some(End::AfterLoss)), "?3500");
        }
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
    fn a_response_is_sure_again_once_nothing_that_is_missing_can_wait() {
        let told = [
            asked(2, 1),
            (3, Event::Interrupted),
            (3, Event::Regained),
            // One with these identifiers waits, and nobody knows which one.
            (
                3,
                Event::Expected {
                    key: key(1),
                    count: 1,
                },
            ),
            asked(4, 1),
            asked(5, 2),
            answered(20, 1),
            answered(21, 2),
        ];
        assert_eq!(later(30, &told, &[])[0], Ok("?200,?400,500".into()));
    }

    #[test]
    fn a_part_knows_what_a_late_response_reads_only_if_that_is_certain() {
        let asks = |packet, id, item| {
            let mut told = asked(packet, id);
            if let Event::Asked { read, .. } = &mut told.1 {
                *read = Some([item, 1]);
            }
            told
        };
        let told = [
            asks(1, 1, 10),
            asks(2, 2, 20),
            asks(3, 3, 30),
            asks(4, 4, 40),
            asks(5, 5, 50),
            asked(6, 6),
            // It comes so early that each part with it has its request as well.
            answered(37, 5),
            // The first response was sent before the second request with this number came.
            asks(39, 1, 11),
            answered_before(41, 1, 3),
            answered(42, 2),
            // Two requests can have this one.
            asks(43, 3, 30),
            answered(44, 3),
            answered(45, 6),
            doubted(47, 2),
            answered(95, 1),
            answered(96, 4),
        ];
        let mut requests = Requests::default();
        for packet in 1..=100 {
            let events = told.iter().filter(|(at, _)| *at == packet);
            requests.push(&events.map(|(_, event)| *event).collect::<Vec<_>>());
        }
        let reads = |first, last| -> Vec<_> { requests.reads(first, last).into_iter().collect() };
        assert_eq!(reads(40, 90), [(key(1), [10, 1])]);
        assert_eq!(reads(90, 95), [(key(1), [11, 1])]);
        // The part shows the responses to both.
        assert_eq!(reads(40, 100), [(key(4), [40, 1])]);
        // The part has the request itself.
        assert_eq!(reads(1, 90), []);
        requests.forget(50);
        assert_eq!(requests.reads.len(), 2);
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
