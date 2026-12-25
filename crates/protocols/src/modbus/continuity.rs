//! Follows one Modbus/TCP connection from its first byte on, so that a later run of its
//! packets can be decoded alone and still be as certain as in the whole connection.
//!
//! A pair of a request and a response is certain only if nothing that was sent before them is
//! missing: another request with the same identifiers could be waiting for that response. A
//! decoder that gets only the later packets cannot know. [`Continuity`] reads all of them, in
//! capture order, and keeps no more than what matters for the messages to come:
//!
//! - where the next message begins in each direction, by length from the first byte on;
//! - which requests have no response yet;
//! - the last bytes of each direction, to notice a copy that differs.
//!
//! [`Continuity::sequences`] and [`Continuity::open`] give this as a [`Start`]. After a loss, a
//! contradiction or anything that cannot be read, there is no start any more, only a reason.
//!
//! [`Continuity::events`] tells which requests came and which got a response. That goes on after a
//! loss, from the next packet that begins with a message. It is not certain then, and says so.
use super::{mbap, pairing::Key, transaction_prefix};
use crate::wire::TcpHeader;
use crate::Framing;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::str::FromStr;

pub mod state;

/// What the packets before some place of a connection say about those after it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Start {
    /// The sequence number of the first message in each direction. All of it lies after the place.
    pub sequences: [u32; 2],
    /// Requests from before that have no response yet, as far as the caller needs them. A
    /// response with these identifiers can belong to one of them.
    pub open: BTreeSet<Key>,
}
/// `SEQUENCE,SEQUENCE[,TRANSACTION:UNIT:FUNCTION...]`
impl fmt::Display for Start {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{},{}", self.sequences[0], self.sequences[1])?;
        self.open.iter().try_for_each(|key| write!(f, ",{key}"))
    }
}
impl FromStr for Start {
    type Err = ();
    fn from_str(text: &str) -> Result<Self, ()> {
        let mut fields = text.split(',');
        let mut sequence = || fields.next().and_then(|n| n.parse().ok()).ok_or(());
        let sequences = [sequence()?, sequence()?];
        let open = fields.map(Key::from_str).collect::<Result<_, _>>()?;
        let start = Self { sequences, open };
        // One start has one spelling, because it is part of what identifies a result.
        (start.to_string() == text).then_some(start).ok_or(())
    }
}

const LOST: &str = "missing_capture_bytes";
const CUT: &str = "packet_not_complete";
const RESTART: &str = "another_handshake";
/// Whether a reason is a loss, which any decoder of these packets notices and can place.
pub fn is_loss(reason: &str) -> bool {
    matches!(reason, LOST | CUT)
}

/// Bytes of each direction that are kept to compare a later copy with.
const RECENT: usize = 1 << 16;
/// Segments that may wait for an earlier one, and responses for their request.
const WAITING: usize = 64;
/// Requests without a response. A client can have no more transaction identifiers.
const OPEN: usize = 1 << 16;

/// One message of the server that came before all that it answers.
struct Early {
    key: Key,
    acknowledged: u32,
}

/// What a packet says about the requests that wait for a response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    /// This request is complete. Its first byte has this sequence number and came with this
    /// packet, counted from 1.
    Asked {
        key: Key,
        sequence: u32,
        packet: u64,
    },
    /// One of the requests with these identifiers got its response. Its sender had got
    /// everything before the sequence number `acknowledged`, so it answers one of those.
    Answered { key: Key, acknowledged: u32 },
    /// A response with these identifiers came although none of the requests waited.
    Unasked(Key),
    /// This packet can have a request that is not among these events.
    Unread { packet: u64 },
    /// Nobody can tell what became of the requests so far that no response belongs to.
    Interrupted,
}

/// What one packet carries.
struct Segment {
    sequence: u32,
    acknowledged: Option<u32>,
    packet: u64,
    bytes: Vec<u8>,
    /// Whether a response that nobody can read came while this waited. It can be the one to a
    /// request in here.
    doubted: bool,
}

#[derive(Default)]
struct Side {
    /// The sequence number of the first byte, by the SYN.
    first: Option<u32>,
    /// The sequence number after the last byte that has all others before it.
    next: Option<u32>,
    /// The start of a message that is not complete.
    message: Vec<u8>,
    /// What the sender had got when it sent the first byte of that message.
    acknowledged: Option<u32>,
    /// The packet with that byte.
    packet: u64,
    /// [`Segment::doubted`] for any packet of that message.
    doubted: bool,
    /// The bytes before `next`.
    recent: VecDeque<u8>,
    /// Segments after a hole, which a later packet can fill.
    ahead: Vec<Segment>,
    /// Up to where the other side has got this direction.
    got: Option<u32>,
    fin: bool,
}

/// Whether `a` comes after `b`. Half of all sequence numbers do.
pub fn after(a: u32, b: u32) -> bool {
    a.wrapping_sub(b) as i32 > 0
}

pub struct Continuity {
    sides: [Side; 2],
    /// The direction of the responses.
    server: usize,
    /// The sequence numbers of the requests of each kind that have no response yet.
    open: BTreeMap<Key, VecDeque<u32>>,
    /// Those that got a response too many. One request of the kind counts as open from then on.
    doubted: BTreeSet<Key>,
    early: VecDeque<Early>,
    /// What became of [`Self::open`] with the last packet: a request came, or its response.
    moved: Vec<(Key, bool)>,
    events: Vec<Event>,
    /// How many packets came.
    packets: u64,
    broken: Option<&'static str>,
}

impl Continuity {
    /// `server` is the direction of the responses. Without one nothing can be said.
    pub fn new(server: Option<usize>) -> Self {
        Self {
            sides: Default::default(),
            server: server.unwrap_or(0).min(1),
            open: BTreeMap::new(),
            doubted: BTreeSet::new(),
            early: VecDeque::new(),
            moved: Vec::new(),
            events: Vec::new(),
            packets: 0,
            broken: server.is_none().then_some("role_unknown"),
        }
    }

    /// Whether it is known which direction asks. Without that there are no events.
    pub fn has_roles(&self) -> bool {
        self.broken != Some("role_unknown")
    }

    /// Why nothing is certain any more.
    pub fn broken(&self) -> Option<&'static str> {
        self.broken
    }

    fn next(&mut self) {
        self.moved.clear();
        self.events.clear();
        self.packets += 1;
    }

    /// The next packet of the connection cannot be read, for this reason.
    pub fn skip(&mut self, reason: &'static str) {
        self.next();
        if self.has_roles() {
            self.stop(reason);
            // It can be from either side.
            [0, 1].map(|at| self.unread(at, self.packets));
        }
    }

    /// The next packet of the connection in the capture. `payload` is what it carries, and
    /// shorter than the header says if the capture has only a part.
    pub fn push(&mut self, direction: usize, header: &TcpHeader, payload: &[u8]) {
        self.next();
        if !self.has_roles() {
            return;
        }
        let at = direction.min(1);
        if let Err(reason) = self.read(at, header, payload) {
            self.stop(reason);
            // The connection can go on with this packet.
            if reason == RESTART {
                // What waited belongs to the connection before.
                self.sides = Default::default();
                self.early.clear();
                self.events.push(Event::Interrupted);
            }
            if self.read(at, header, payload).is_err() {
                self.stop(reason);
                self.unread(at, self.packets);
            }
        }
    }

    /// No more packets come. What still waits for a missing one can be read now, and gives the
    /// last events.
    pub fn finish(&mut self) {
        self.moved.clear();
        self.events.clear();
        // Each turn reads at least one segment that waited.
        while self.has_roles() && self.sides.iter().any(|side| !side.ahead.is_empty()) {
            self.stop(LOST);
        }
        let half = self.sides.iter().any(|side| !side.message.is_empty());
        self.answer();
        if self.has_roles() && (half || !self.early.is_empty()) {
            // A response shows that its sender had got more requests, or something was cut off.
            self.stop(LOST);
        }
    }

    /// Nothing is certain any more. What waited for a missing packet can still be read.
    fn stop(&mut self, reason: &'static str) {
        self.broken.get_or_insert(reason);
        self.events.push(Event::Interrupted);
        let (mut waiting, mut cut) = (Vec::new(), Vec::new());
        for (at, side) in std::mem::take(&mut self.sides).into_iter().enumerate() {
            if !side.message.is_empty() {
                cut.push((at, side.packet));
            }
            waiting.extend(side.ahead.into_iter().map(|segment| (at, segment)));
        }
        waiting.sort_by_key(|(_, segment)| segment.packet);
        for (at, segment) in waiting {
            let packet = segment.packet;
            if self.take(at, segment).is_err() {
                self.sides[at] = Side::default();
                self.unread(at, packet);
            }
        }
        for (at, packet) in cut {
            self.unread(at, packet);
        }
    }

    /// Nobody can tell which messages the bytes of this packet belong to.
    fn unread(&mut self, at: usize, packet: u64) {
        if at != self.server {
            self.events.push(Event::Unread { packet });
            return;
        }
        // They can answer any request so far, also one that is not read yet.
        self.events.push(Event::Interrupted);
        let requests = &mut self.sides[1 - at];
        requests.doubted = !requests.message.is_empty();
        for segment in &mut requests.ahead {
            segment.doubted = true;
        }
    }

    fn read(&mut self, at: usize, header: &TcpHeader, bytes: &[u8]) -> Result<(), &'static str> {
        let (syn, fin) = (header.flags & 2 != 0, header.flags & 1 != 0);
        let acknowledged = (header.flags & 0x10 != 0).then_some(header.acknowledgement);
        let sequence = header.sequence.wrapping_add(u32::from(syn));
        let reset = header.flags & 4 != 0;
        if header.payload_len != Some(bytes.len()) {
            return Err(CUT);
        }
        if reset && !bytes.is_empty() {
            return Err("reset_with_data");
        }
        let side = &mut self.sides[at];
        if syn && *side.first.get_or_insert(sequence) != sequence {
            return Err(RESTART);
        }
        side.next = side.next.or(side.first);
        // It asks whether the other side is still there, with anything in place of a byte that
        // the other side has. `TcpTracker` leaves it out as well.
        let end = Some(sequence.wrapping_add(1));
        let last = side.ahead.is_empty() && end == side.next;
        let keep_alive = bytes.len() == 1 && !fin && end == side.got && last;
        if !bytes.is_empty() && !keep_alive {
            let segment = Segment {
                sequence,
                acknowledged,
                packet: self.packets,
                bytes: bytes.to_vec(),
                doubted: false,
            };
            self.take(at, segment)?;
        }
        self.sides[at].fin |= fin;
        // A reset can acknowledge anything.
        if let Some(to) = acknowledged.filter(|_| !reset) {
            let got = &mut self.sides[1 - at].got;
            if got.is_none_or(|n| after(to, n)) {
                *got = Some(to);
            }
        }
        self.answer();
        Ok(())
    }

    fn take(&mut self, at: usize, segment: Segment) -> Result<(), &'static str> {
        let side = &mut self.sides[at];
        if self.broken.is_some() && matches!(mbap::frame(&segment.bytes), Framing::Unit { .. }) {
            side.next.get_or_insert(segment.sequence);
        }
        match side.next {
            None if self.broken.is_some() => self.unread(at, segment.packet),
            None => return Err("start_not_captured"),
            Some(next) if !after(segment.sequence, next) => {
                self.append(at, segment)?;
                self.fill(at)?;
            }
            Some(_) if side.ahead.len() == WAITING => return Err(LOST),
            Some(_) => side.ahead.push(segment),
        }
        Ok(())
    }

    /// Use the segments that waited for the bytes before them.
    fn fill(&mut self, at: usize) -> Result<(), &'static str> {
        loop {
            let side = &mut self.sides[at];
            let next = side.next.ok_or("start_not_captured")?;
            let Some(i) = side.ahead.iter().position(|s| !after(s.sequence, next)) else {
                return Ok(());
            };
            let segment = side.ahead.remove(i);
            let packet = segment.packet;
            if let Err(reason) = self.append(at, segment) {
                self.unread(at, packet);
                return Err(reason);
            }
        }
    }

    /// Compare what is known already, and read the rest.
    fn append(&mut self, at: usize, segment: Segment) -> Result<(), &'static str> {
        let Segment {
            sequence,
            acknowledged,
            packet,
            bytes,
            doubted,
        } = segment;
        let side = &mut self.sides[at];
        let next = side.next.ok_or("start_not_captured")?;
        let back = next.wrapping_sub(sequence) as usize;
        let known = back.min(bytes.len());
        if back > side.recent.len() {
            if self.broken.is_none() {
                return Err("copy_of_older_bytes");
            }
            // It is from before the place where the connection went on.
            self.unread(at, packet);
            return Ok(());
        }
        let from = side.recent.len() - back;
        if !side.recent.range(from..from + known).eq(&bytes[..known]) {
            return Err("conflicting_capture_bytes");
        }
        let new = &bytes[known..];
        if new.is_empty() {
            return Ok(());
        }
        if side.fin {
            return Err("bytes_after_the_end");
        }
        side.next = Some(next.wrapping_add(new.len() as u32));
        side.recent.extend(new);
        let excess = side.recent.len().saturating_sub(RECENT);
        side.recent.drain(..excess);
        if side.message.is_empty() {
            side.acknowledged = acknowledged;
            side.packet = packet;
        }
        side.doubted |= doubted;
        // The sequence number of the first byte of `message`.
        let first = next.wrapping_sub(side.message.len() as u32);
        side.message.extend_from_slice(new);
        let mut start = 0;
        loop {
            let side = &mut self.sides[at];
            match mbap::frame(&side.message[start..]) {
                Framing::Unit { length } => {
                    let unit = &side.message[start..start + length];
                    let key = transaction_prefix(unit)
                        .parse()
                        .map_err(|()| "not_modbus")?;
                    let to = std::mem::replace(&mut side.acknowledged, acknowledged);
                    let sequence = first.wrapping_add(start as u32);
                    let packet = std::mem::replace(&mut side.packet, packet);
                    start += length;
                    if at == self.server {
                        self.response(key, to)?;
                    } else {
                        self.events.push(Event::Asked {
                            key,
                            sequence,
                            packet,
                        });
                        self.request(key, sequence)?;
                    }
                }
                Framing::NeedMore { .. } => break,
                Framing::Invalid(_) => return Err("not_modbus"),
            }
        }
        let side = &mut self.sides[at];
        side.message.drain(..start);
        if side.doubted {
            side.doubted = !side.message.is_empty();
            self.events.push(Event::Interrupted);
        }
        Ok(())
    }

    fn response(&mut self, key: Key, acknowledged: Option<u32>) -> Result<(), &'static str> {
        let acknowledged = acknowledged.ok_or("response_without_acknowledgement")?;
        self.early.push_back(Early { key, acknowledged });
        if self.early.len() > WAITING {
            return Err("response_without_request");
        }
        Ok(())
    }

    fn request(&mut self, key: Key, sequence: u32) -> Result<(), &'static str> {
        if self.broken.is_none() {
            self.open.entry(key).or_default().push_back(sequence);
            self.moved.push((key, true));
        }
        if self.open.len() + self.doubted.len() > OPEN {
            return Err("too_many_open_requests");
        }
        Ok(())
    }

    /// Give each response its request, once everything that its sender had got is here.
    fn answer(&mut self) {
        while let Some(early) = self.early.front() {
            let requests = &self.sides[1 - self.server];
            let known = requests
                .next
                .map_or(self.broken.is_some(), |n| !after(early.acknowledged, n));
            if !known {
                break;
            }
            let Early { key, acknowledged } = *early;
            self.early.pop_front();
            let answered = Event::Answered { key, acknowledged };
            if self.broken.is_some() {
                self.events.push(answered);
                continue;
            }
            let sent = |all: &&mut VecDeque<_>| after(acknowledged, all[0]);
            let Some(waiting) = self.open.get_mut(&key).filter(sent) else {
                // All requests before it are here. So it is one answer too many, and each other
                // one with these identifiers could be that of an earlier request.
                self.events.push(Event::Unasked(key));
                if self.doubted.insert(key) {
                    self.moved.push((key, true));
                }
                continue;
            };
            self.events.push(answered);
            waiting.pop_front();
            if waiting.is_empty() {
                self.open.remove(&key);
            }
            self.moved.push((key, false));
        }
    }

    /// [`Start::sequences`] after the packets so far, or why there is no certain start here.
    pub fn sequences(&self) -> Result<[u32; 2], &'static str> {
        if let Some(reason) = self.broken {
            return Err(reason);
        }
        if !self.early.is_empty() {
            return Err("response_before_its_request");
        }
        let of = |side: &Side| {
            let next = side.next.ok_or("start_not_captured")?;
            let end = next.wrapping_add(u32::from(side.fin));
            // The capture can hold the missing bytes further on.
            if !side.ahead.is_empty() || side.got.is_some_and(|n| after(n, end)) {
                return Err("bytes_out_of_order");
            }
            // Whoever has only the later packets could not read this message and would not know that
            // it is there, nor whether the capture has the rest of it.
            if !side.message.is_empty() {
                return Err("inside_a_message");
            }
            Ok(next)
        };
        Ok([of(&self.sides[0])?, of(&self.sides[1])?])
    }

    /// The requests that have no response yet.
    pub fn waiting(&self) -> impl Iterator<Item = Key> + '_ {
        self.open.keys().chain(&self.doubted).copied()
    }

    /// How many requests with these identifiers have no response yet.
    pub fn open(&self, key: &Key) -> usize {
        let open = self.open.get(key).map_or(0, VecDeque::len);
        open + usize::from(self.doubted.contains(key))
    }

    /// The requests that the last packet completed (`true`) and those that it answered.
    pub fn moved(&self) -> &[(Key, bool)] {
        &self.moved
    }

    /// What the last packet says about requests, in the order in which they were sent.
    pub fn events(&self) -> &[Event] {
        &self.events
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Endpoint;

    const SYN: u8 = 2;
    const ACK: u8 = 0x10;

    /// A connection whose client has direction 0. Both streams begin at sequence number 1.
    struct Link {
        reader: Continuity,
        next: [u32; 2],
    }

    impl Link {
        fn new() -> Self {
            let mut link = Self {
                reader: Continuity::new(Some(1)),
                next: [0; 2],
            };
            link.packet(0, SYN, 0, &[]);
            link.next[0] = 1;
            link.packet(1, SYN | ACK, 0, &[]);
            link.next[1] = 1;
            link
        }

        /// A packet `ahead` of what its sender sent so far.
        fn packet(&mut self, side: usize, flags: u8, ahead: i32, payload: &[u8]) {
            let end = |port| Endpoint {
                address: [192, 0, 2, port as u8].into(),
                port,
            };
            let header = TcpHeader {
                source: end(1 + side as u16),
                destination: end(2 - side as u16),
                sequence: self.next[side].wrapping_add_signed(ahead),
                acknowledgement: self.next[1 - side],
                flags,
                payload_len: Some(payload.len()),
            };
            self.reader.push(side, &header, payload);
        }

        fn send(&mut self, side: usize, payload: &[u8]) {
            self.packet(side, ACK, 0, payload);
            self.next[side] += payload.len() as u32;
        }

        fn poll(&mut self, id: u8) {
            self.send(0, &message(id));
            self.send(1, &message(id));
        }

        fn state(&self) -> Result<[u32; 2], &'static str> {
            self.reader.sequences()
        }
    }

    fn message(id: u8) -> [u8; 12] {
        [0, id, 0, 0, 0, 6, 1, 3, 0, 9, 0, 1]
    }

    fn key(id: u16) -> Key {
        format!("{id}:1:3").parse().unwrap()
    }

    #[test]
    fn a_start_has_one_spelling() {
        let start = Start {
            sequences: [u32::MAX, 0],
            open: [key(3), key(65535)].into(),
        };
        let text = "4294967295,0,3:1:3,65535:1:3";
        assert_eq!(start.to_string(), text);
        assert_eq!(text.parse(), Ok(start));
        assert_eq!("7,8".parse::<Start>().unwrap().open, BTreeSet::new());
        for text in [
            "",
            "7",
            "7,",
            "7,8,",
            "07,8",
            "+7,8",
            " 7,8",
            "7,4294967296",
            "7,8,3",
            "7,8,3:1",
            "7,8,3:256:3",
            "7,8,3:1:3:4",
            "7,8,3:1:03",
            "7,8,4:1:3,3:1:3",
            "7,8,3:1:3,3:1:3",
        ] {
            assert_eq!(text.parse::<Start>(), Err(()), "{text}");
        }
    }

    #[test]
    fn it_knows_where_the_next_messages_begin_and_which_requests_wait() {
        let mut link = Link::new();
        assert_eq!(link.state(), Ok([1, 1]));
        link.poll(1);
        assert_eq!(link.state(), Ok([13, 13]));
        assert_eq!(link.reader.moved(), [(key(1), false)]);
        for id in [2, 3, 2] {
            link.send(0, &message(id));
        }
        assert_eq!(link.reader.moved(), [(key(2), true)]);
        assert_eq!([1, 2, 3].map(|id| link.reader.open(&key(id))), [0, 2, 1]);
        assert_eq!(link.reader.waiting().collect::<Vec<_>>(), [key(2), key(3)]);
        link.send(1, &message(2));
        assert_eq!(link.reader.open(&key(2)), 1);
        // No place inside a message will do, also if its header says where it ends.
        for part in [&message(3)[..5], &message(3)[5..8]] {
            link.send(1, part);
            assert_eq!(link.state(), Err("inside_a_message"));
        }
        link.send(1, &message(3)[8..]);
        assert_eq!(link.state(), Ok([49, 37]));
        assert_eq!(link.reader.open(&key(3)), 0);
        // After a second answer to a request, one with these identifiers waits for good.
        for moved in [&[(key(3), true)][..], &[]] {
            link.send(1, &message(3));
            assert_eq!(link.reader.moved(), moved);
        }
        link.poll(3);
        assert_eq!(link.state(), Ok([61, 73]));
        assert_eq!([2, 3].map(|id| link.reader.open(&key(id))), [1, 1]);
        assert_eq!(link.reader.waiting().collect::<Vec<_>>(), [key(2), key(3)]);
        // One that was sent before all requests that wait is such an answer too.
        link.send(0, &message(4));
        link.send(1, &message(4));
        link.send(0, &message(4));
        link.next[0] -= 12;
        link.send(1, &message(4));
        link.next[0] += 12;
        assert_eq!(link.reader.events(), [Event::Unasked(key(4))]);
        assert_eq!(link.reader.open(&key(4)), 2);
        link.send(1, &message(4));
        assert_eq!(link.reader.open(&key(4)), 1);
        assert_eq!(link.state(), Ok([85, 109]));
        // The end of a direction, and a reset, change nothing.
        link.packet(0, ACK | 1, 0, &[]);
        link.packet(1, ACK | 4, 0, &[]);
        assert_eq!(link.state(), Ok([85, 109]));
    }

    #[test]
    fn it_waits_for_what_the_capture_has_in_another_order() {
        let mut link = Link::new();
        // A response before its request.
        link.next[0] += 12;
        link.send(1, &message(1));
        assert_eq!(link.state(), Err("response_before_its_request"));
        link.packet(0, ACK, -12, &message(1));
        assert_eq!(link.state(), Ok([13, 13]));
        // The second half of a request first, and then all of it once more.
        link.packet(0, ACK, 5, &message(2)[5..]);
        assert_eq!(link.state(), Err("bytes_out_of_order"));
        link.packet(0, ACK, 0, &message(2)[..5]);
        link.packet(0, ACK, 0, &message(2));
        link.next[0] += 12;
        assert_eq!(link.state(), Ok([25, 13]));
        // A question whether the other side is still there.
        link.packet(1, ACK, 0, &[]);
        link.packet(0, ACK, -1, &[77]);
        assert_eq!(link.state(), Ok([25, 13]));
        // The other side has got more than the capture.
        link.next[0] += 12;
        link.packet(1, ACK, 0, &[]);
        assert_eq!(link.state(), Err("bytes_out_of_order"));
        link.packet(0, ACK, -12, &message(3));
        assert_eq!(link.state(), Ok([37, 13]));
        assert!(!link.reader.broken().is_some_and(is_loss));
    }

    #[test]
    fn it_tells_which_requests_came_and_which_got_a_response() {
        let asked = |id, sequence, packet| Event::Asked {
            key: key(id),
            sequence,
            packet,
        };
        let answered = |id, acknowledged| Event::Answered {
            key: key(id),
            acknowledged,
        };
        let mut link = Link::new();
        link.send(0, &message(1));
        assert_eq!(link.reader.events(), [asked(1, 1, 3)]);
        link.send(1, &message(1));
        assert_eq!(link.reader.events(), [answered(1, 13)]);
        // A request in two halves came with the first one.
        link.send(0, &message(2)[..5]);
        assert_eq!(link.reader.events(), []);
        link.send(0, &message(2)[5..]);
        assert_eq!(link.reader.events(), [asked(2, 13, 5)]);
        // Two requests are missing. The next ones wait for them until the capture ends.
        link.next[0] += 24;
        for id in [5, 6] {
            link.send(0, &message(id));
            assert_eq!(link.reader.events(), []);
        }
        link.reader.finish();
        assert_eq!(
            link.reader.events(),
            [Event::Interrupted, asked(5, 49, 7), asked(6, 61, 8)]
        );
        assert_eq!(link.reader.broken(), Some(LOST));

        // After something that cannot be read the next message counts again.
        let mut link = Link::new();
        link.send(0, &message(1));
        link.reader.skip("packet_not_readable");
        let either = [
            Event::Interrupted,
            Event::Unread { packet: 4 },
            Event::Interrupted,
        ];
        assert_eq!(link.reader.events(), either);
        link.send(0, &message(2));
        assert_eq!(link.reader.events(), [asked(2, 13, 5)]);
        link.send(1, &message(2));
        assert_eq!(link.reader.events(), [answered(2, 25)]);
        // Bytes in the middle of a message are no request that anybody knows.
        link.reader.skip("packet_not_readable");
        link.send(0, &message(3)[5..]);
        assert_eq!(link.reader.events(), [Event::Unread { packet: 8 }]);
        // They can answer any request, though.
        link.send(1, &message(3)[5..]);
        assert_eq!(link.reader.events(), [Event::Interrupted]);
        link.reader.finish();
        assert_eq!(link.reader.events(), []);
        // Half a message at the end could have been a request.
        let mut link = Link::new();
        link.poll(1);
        link.send(0, &message(4)[..9]);
        assert_eq!(link.reader.events(), []);
        link.reader.finish();
        assert_eq!(
            link.reader.events(),
            [Event::Interrupted, Event::Unread { packet: 5 }]
        );

        // The capture lacks a request. What came after it is read when nobody can expect it any
        // more. That the device had not got the last one shows whose response this is.
        let mut link = Link::new();
        link.next[0] += 12;
        link.send(0, &message(1));
        link.send(1, &message(1));
        link.send(0, &message(1));
        link.reader.finish();
        assert_eq!(
            link.reader.events(),
            [
                Event::Interrupted,
                asked(1, 13, 3),
                asked(1, 25, 5),
                answered(1, 25)
            ]
        );
        // Half a response can be the one to a request that waits for another one before it. That
        // is not so for a request which came later.
        let mut link = Link::new();
        link.reader.skip("packet_not_readable");
        link.send(0, &message(1));
        link.next[0] += 12;
        link.send(0, &message(2));
        link.send(1, &message(2)[5..]);
        assert_eq!(link.reader.events(), [Event::Interrupted]);
        link.send(0, &message(3));
        assert_eq!(link.reader.events(), []);
        link.reader.finish();
        let doubt = Event::Interrupted;
        assert_eq!(
            link.reader.events(),
            [doubt, asked(2, 25, 5), doubt, asked(3, 37, 7)]
        );
        // After a new handshake nothing answers the requests before it.
        let mut link = Link::new();
        link.next[0] += 12;
        link.send(1, &message(1));
        link.next = [7000, 9000];
        link.packet(0, SYN, 0, &[]);
        assert_eq!(link.reader.events(), [Event::Interrupted; 2]);
        link.next[0] += 1;
        link.send(0, &message(1));
        assert_eq!(link.reader.events(), [asked(1, 7001, 5)]);

        // Without a server there is nothing to tell.
        let mut none = Link::new();
        none.reader = Continuity::new(None);
        none.poll(1);
        none.reader.skip("packet_not_readable");
        none.reader.finish();
        assert_eq!(none.reader.events(), []);
        assert!(!none.reader.has_roles());
    }

    #[test]
    fn nothing_is_certain_any_more_after_what_it_cannot_explain() {
        type Trouble = fn(&mut Link);
        let troubles: [(&str, Trouble); 13] = [
            (LOST, |link| {
                link.next[0] += 12;
                (0..=WAITING).for_each(|_| link.send(0, &message(9)));
            }),
            (CUT, |link| {
                let mut header = TcpHeader {
                    source: Endpoint {
                        address: [192, 0, 2, 1].into(),
                        port: 1,
                    },
                    destination: Endpoint {
                        address: [192, 0, 2, 2].into(),
                        port: 2,
                    },
                    sequence: link.next[0],
                    acknowledgement: link.next[1],
                    flags: ACK,
                    payload_len: Some(12),
                };
                link.reader.push(0, &header, &message(9)[..11]);
                header.payload_len = None;
                link.reader.push(0, &header, &[]);
            }),
            ("packet_not_readable", |link| {
                link.reader.skip("packet_not_readable")
            }),
            ("reset_with_data", |link| {
                link.packet(0, ACK | 4, 0, &message(9))
            }),
            ("another_handshake", |link| link.packet(0, SYN, 7, &[])),
            ("conflicting_capture_bytes", |link| {
                link.packet(0, ACK, -12, &message(8))
            }),
            ("copy_of_older_bytes", |link| {
                link.packet(0, ACK, -13, &[1; 13])
            }),
            ("bytes_after_the_end", |link| {
                link.packet(0, ACK | 1, 0, &[]);
                link.send(0, &message(9));
            }),
            ("not_modbus", |link| link.send(0, &[7; 12])),
            ("not_modbus", |link| link.send(1, &[7; 12])),
            ("response_without_acknowledgement", |link| {
                link.send(0, &message(9));
                link.packet(1, 0, 0, &message(9));
            }),
            ("response_without_request", |link| {
                link.next[0] += 5000;
                (0..=WAITING).for_each(|_| link.send(1, &message(9)));
            }),
            ("too_many_open_requests", |link| {
                for n in 0..=OPEN {
                    let mut one = message(0);
                    one[..2].copy_from_slice(&(n as u16).to_be_bytes());
                    one[6] = (n >> 16) as u8;
                    link.send(0, &one);
                }
            }),
        ];
        for (reason, trouble) in troubles {
            let mut link = Link::new();
            link.poll(9);
            trouble(&mut link);
            assert_eq!(link.state(), Err(reason));
            assert_eq!(link.reader.broken(), Some(reason));
            assert_eq!(is_loss(reason), [LOST, CUT].contains(&reason));
            // It stays so, whatever comes.
            link.poll(1);
            assert_eq!(link.state(), Err(reason));
            assert_eq!(link.reader.moved(), []);
        }
        assert_eq!(Continuity::new(None).sequences(), Err("role_unknown"));
        assert_eq!(
            Continuity::new(Some(0)).sequences(),
            Err("start_not_captured")
        );
    }
}
