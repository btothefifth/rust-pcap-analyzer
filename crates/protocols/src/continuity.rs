//! Follows one TCP connection of Modbus, DNP3 or IEC 104 from its first byte on, so that a later
//! run of its packets can be decoded alone and still be as certain as in the whole connection.
//!
//! A pair of a request and a response is certain only if nothing that was sent before them is
//! missing: another request with the same identifiers could be waiting for that response. A
//! decoder that gets only the later packets cannot know. [`Continuity`] reads all of them, in
//! capture order, and keeps no more than what matters for the messages to come:
//!
//! - where the next message begins in each direction, by length from the first byte on;
//! - which requests have no response yet, and whether the responses to the others fit;
//! - the last bytes of each direction, to notice a copy that differs.
//!
//! [`Continuity::sequences`] and [`Continuity::open`] give this as a [`Start`]. After a loss, a
//! contradiction or anything that cannot be read, there is only a reason. After a loss there can be
//! a start again, but only from a place on where no other history fits the packets: see [`proof`].
//!
//! [`Continuity::events`] tells which requests came and which got a response. That goes on after a
//! loss, from the next packet that begins with a message. It is not certain then, and says so.
use crate::transaction::{matched, OVERLAP};
use crate::wire::TcpHeader;
use crate::{modbus, Framing, ProtocolId};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::ops::Range;
use std::str::FromStr;

mod proof;
pub mod state;
pub mod wire;
use proof::{Gone, Hidden, Hole};
use wire::Progress;
pub use wire::{goes_on, Act, Key, Purpose, Said, Unit, Wire};

/// What the packets before some place of a connection say about those after it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Start {
    pub protocol: ProtocolId,
    /// The sequence number of the first message in each direction. All of it lies after the place.
    pub sequences: [u32; 2],
    /// Requests from before that have no response yet, as far as the caller needs them. A
    /// response with these identifiers can belong to one of them.
    pub open: BTreeSet<Key>,
    /// What some of them read: the first item and how many. Every response after the place that is
    /// to a request from before with these identifiers has those items.
    pub reads: BTreeMap<Key, [u16; 2]>,
}
/// `[PROTOCOL,]SEQUENCE,SEQUENCE[,KEY[:ITEM:COUNT]...]`, where Modbus has no name.
impl fmt::Display for Start {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.protocol != ProtocolId::Modbus {
            write!(f, "{},", self.protocol.as_str())?;
        }
        write!(f, "{},{}", self.sequences[0], self.sequences[1])?;
        for key in &self.open {
            write!(f, ",{key}")?;
            if let Some([item, count]) = self.reads.get(key) {
                write!(f, ":{item}:{count}")?;
            }
        }
        Ok(())
    }
}
impl FromStr for Start {
    type Err = ();
    fn from_str(text: &str) -> Result<Self, ()> {
        let named = [ProtocolId::Dnp3, ProtocolId::Iec104]
            .into_iter()
            .find_map(|protocol| {
                let rest = text.strip_prefix(protocol.as_str())?.strip_prefix(',')?;
                Some((protocol, rest))
            });
        let (protocol, fields) = named.unwrap_or((ProtocolId::Modbus, text));
        let mut fields = fields.split(',');
        let mut sequence = || fields.next().and_then(|n| n.parse().ok()).ok_or(());
        let sequences = [sequence()?, sequence()?];
        let (mut open, mut reads) = (BTreeSet::new(), BTreeMap::new());
        for field in fields {
            let mut numbers = field.rsplitn(3, ':');
            let mut number = || numbers.next().and_then(|n| n.parse().ok());
            let read = number().zip(number());
            let read = read.zip(numbers.next().and_then(|key| key.parse().ok()));
            open.insert(match read {
                Some(((count, item), key @ Key::Modbus(_))) => {
                    reads.insert(key, [item, count]);
                    key
                }
                _ => field.parse()?,
            });
        }
        if !wire::all_of(&open, protocol) {
            return Err(());
        }
        let start = Self {
            protocol,
            sequences,
            open,
            reads,
        };
        // One start has one spelling, because it is part of what identifies a result.
        (start.to_string() == text).then_some(start).ok_or(())
    }
}

const LOST: &str = "missing_capture_bytes";
const CUT: &str = "packet_not_complete";
const RESTART: &str = "another_handshake";
const SEVERED: &str = "connection_cut";
const NO_ROLES: &str = "role_unknown";
/// Why there is no certain start inside a message.
pub const INSIDE: &str = "inside_a_message";
/// Whether a reason is a loss, which any decoder of these packets notices and can place, or a
/// [cut](Continuity::cut), of which it is told.
pub fn is_loss(reason: &str) -> bool {
    matches!(reason, LOST | CUT | SEVERED)
}

/// Bytes of each direction that are kept to compare a later copy with.
const RECENT: usize = 1 << 16;
/// Bytes that one message, or several which overlap, can have.
const MESSAGE: usize = 1 << 20;
/// Segments that may wait for an earlier one, and responses for their request.
const WAITING: usize = 64;
/// Requests with the same identifiers, while responses wait for a missing packet.
const OPEN_AT_ONCE: usize = OVERLAP + WAITING;
/// Requests without a response. A client can have no more transaction identifiers.
const OPEN: usize = 1 << 16;

/// One answer, from this direction, that came before all that it can belong to.
#[derive(Clone)]
struct Early {
    from: usize,
    /// The sequence numbers of its first byte and after its last one.
    place: [u32; 2],
    keys: Vec<Key>,
    /// Whether it says itself that it is an answer. Otherwise it only can be one.
    sure: bool,
    /// [`Said::hides`]
    hides: bool,
    message: Message,
}

/// What matters of a request or a response for the other one.
#[derive(Clone)]
struct Message {
    /// The sequence number after the last byte of a request, or up to where the sender of a
    /// response had got the requests.
    at: u32,
    /// Up to where the sender of a request had got the responses. None of those is to it.
    had: Option<u32>,
    /// [`Said::form`]
    form: Vec<u8>,
    /// [`Said::partner`]
    partner: [u32; 2],
}

/// The requests with some identifiers since one that has no response, and the responses since
/// then. They go together only when there are as many of both: each request can have one of the
/// responses then, or some of them belong to others.
#[derive(Clone, Default)]
struct Open {
    requests: VecDeque<Message>,
    /// In the order in which they came, and always fewer.
    responses: Vec<Message>,
}

impl Open {
    fn waiting(&self) -> usize {
        self.requests.len() - self.responses.len()
    }

    /// How many of the requests somebody had got who had got everything up to `to`.
    fn sent(&self, to: u32) -> usize {
        self.requests.partition_point(|m| !after(m.at, to))
    }

    /// Up to where the senders of all these responses had got the requests.
    fn acknowledged(&self) -> Option<u32> {
        let all = self.responses.iter().map(|m| m.at);
        all.reduce(|a, b| if after(a, b) { a } else { b })
    }
}

/// What a packet says about the requests that wait for a response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    /// This request is complete. Its first byte has this sequence number, and `end` is the one
    /// after its last byte. `packet` is the first one in the capture with some of it, counted from 1.
    Asked {
        key: Key,
        sequence: u32,
        end: u32,
        packet: u64,
        /// The first item that it reads, and how many.
        read: Option<[u16; 2]>,
    },
    /// One of the requests with these identifiers got its response. Its sender had got
    /// everything before the sequence number `acknowledged`, so it answers one of those.
    Answered { key: Key, acknowledged: u32 },
    /// From here on nobody can tell which messages with these identifiers belong together. A
    /// response came although no request waited, or it does not fit, or nobody can read a message.
    Doubted(Key),
    /// Something came that can be the response to one of the requests with these identifiers.
    /// It says no more than that.
    Perhaps { key: Key, acknowledged: u32 },
    /// This packet can have a request that is not among these events.
    Unread { packet: u64 },
    /// Nobody can tell what became of the requests so far that no response belongs to.
    Interrupted,
    /// From the next packet on everything is certain again, but nobody can tell what became of the
    /// requests so far.
    Regained,
    /// Up to now so many requests with these identifiers can still get a response.
    Expected { key: Key, count: usize },
}

/// What one packet carries.
#[derive(Clone)]
struct Segment {
    sequence: u32,
    acknowledged: Option<u32>,
    packet: u64,
    bytes: Vec<u8>,
    /// Whether a response that nobody can read came while this waited. It can be the one to a
    /// request in here.
    doubted: bool,
}

impl Segment {
    /// The sequence number after its last byte.
    fn end(&self) -> u32 {
        self.sequence.wrapping_add(self.bytes.len() as u32)
    }
}

/// A packet with some of the bytes in [`Side::message`].
#[derive(Clone, Copy)]
struct Carrier {
    /// The place of the first one in there.
    from: usize,
    /// What the sender had got when it sent them.
    acknowledged: Option<u32>,
    packet: u64,
}

/// A message, by the packets that carried it.
struct Sent {
    /// The sequence number of its first byte, and the one after the last.
    sequence: u32,
    end: u32,
    /// The first packet in the capture with some of it.
    packet: u64,
    /// The least that its sender had got when it sent any of it, as
    /// [`acknowledged`](crate::transaction::acknowledged) has it.
    acknowledged: Option<u32>,
}

impl Sent {
    /// `places` are those of its bytes among the ones of the `carriers`, which begin with the
    /// sequence number `first`.
    fn of(
        carriers: &[Carrier],
        first: u32,
        places: impl Iterator<Item = Range<usize>>,
    ) -> Option<Self> {
        let mut sent: Option<Self> = None;
        for place in places {
            let begin = carriers.partition_point(|carrier| carrier.from <= place.start);
            let end = carriers.partition_point(|carrier| carrier.from < place.end);
            for carrier in carriers.get(begin.checked_sub(1)?..end)? {
                let sent = sent.get_or_insert(Self {
                    sequence: first.wrapping_add(place.start as u32),
                    end: 0,
                    packet: carrier.packet,
                    acknowledged: None,
                });
                sent.packet = sent.packet.min(carrier.packet);
                if let Some(to) = carrier.acknowledged {
                    let less = sent.acknowledged.is_none_or(|least| after(least, to));
                    sent.acknowledged = if less { Some(to) } else { sent.acknowledged };
                }
            }
            sent.as_mut()?.end = first.wrapping_add(place.end as u32);
        }
        sent
    }
}

#[derive(Clone, Default)]
struct Side {
    /// The sequence number of the first byte, by the SYN.
    first: Option<u32>,
    /// The sequence number after the last byte that has all others before it.
    next: Option<u32>,
    /// Bytes with a message that is not complete. Others can lie between its fragments.
    message: Vec<u8>,
    /// The packets that these bytes came with, in the order of the bytes.
    carriers: Vec<Carrier>,
    /// [`Segment::doubted`] for any of these packets.
    doubted: bool,
    /// The bytes before `next`.
    recent: VecDeque<u8>,
    /// Segments after a hole, which a later packet can fill.
    ahead: Vec<Segment>,
    /// Up to where the other side has got this direction, or its sender says that it has sent it.
    got: Option<u32>,
    /// The sequence number after the last byte, once its sender said that nothing follows.
    fin: Option<u32>,
    /// See [`Wire::read`].
    unknown: Option<u16>,
    /// How far [`Wire::frame`] has read `message`.
    progress: Progress,
    /// The next number of an IEC 104 message that carries data, and the last number that this
    /// direction acknowledged.
    numbers: [u16; 2],
    /// Whether it sent a request, of which it can have more than the capture. Those that control the
    /// link of IEC 104 do not count.
    asks: bool,
    /// Whether the capture may lack any request of it, and nobody will ever know. Then none of
    /// those that come has identifiers which no other one has.
    hides: bool,
    /// The requests of it that the capture may lack.
    hidden: Hidden,
    /// Bytes before the ones known now that the capture lacks, as long as nobody can tell where they
    /// end.
    hole: Option<Hole>,
    /// Whether `recent` begins after such bytes.
    resumed: bool,
    /// Whether packets may be missing after the last byte, and nothing has shown yet that none is.
    unseen: bool,
}

impl Side {
    /// [`Self::next`], or the number after it if nothing follows. That has a number of its own.
    fn end(&self) -> Option<u32> {
        let last = self.next == self.fin;
        Some(self.next?.wrapping_add(last.into()))
    }

    /// The sequence number after the last byte that the capture has.
    fn last(&self) -> Option<u32> {
        let ends = self.ahead.iter().map(Segment::end);
        ends.chain(self.next)
            .reduce(|a, b| if after(a, b) { a } else { b })
    }

    /// Whether its sender or the other side says that it has more bytes than the capture.
    fn lacks(&self) -> bool {
        let further = |to: Option<u32>, from: Option<u32>| match (to, from) {
            (Some(to), Some(from)) => after(to, from),
            _ => false,
        };
        further(self.fin, self.next) || further(self.got, self.end())
    }
}

/// Whether `a` comes after `b`. Half of all sequence numbers do.
pub fn after(a: u32, b: u32) -> bool {
    a.wrapping_sub(b) as i32 > 0
}

#[derive(Clone)]
pub struct Continuity {
    sides: [Side; 2],
    /// Without one the first bytes have to say it.
    wire: Option<Wire>,
    /// The requests of each kind of which one has no response yet.
    open: BTreeMap<Key, Open>,
    /// See [`Event::Doubted`]. One request of the kind counts as open from then on, whatever comes,
    /// and none of them is in [`Self::open`].
    doubted: BTreeSet<Key>,
    /// Every [`Said::refusable`]. A refusal with these identifiers can be of such a message.
    refusable: BTreeSet<Key>,
    early: Vec<Early>,
    /// What became of [`Self::open`] with the last packet: a request came, or its response.
    moved: Vec<(Key, bool)>,
    events: Vec<Event>,
    /// How many packets came.
    packets: u64,
    /// [`Unit::weight`] of what the last packet completed.
    weight: u64,
    broken: Option<&'static str>,
    /// Responses that the capture lacks, of which nobody can tell yet to which requests they are.
    gone: Vec<Gone>,
    /// After a loss: this without the loss, but with everything that the missing bytes can hold.
    proof: Option<Box<Continuity>>,
}

impl Continuity {
    pub fn new(wire: Option<Wire>) -> Self {
        Self {
            sides: Default::default(),
            wire,
            open: BTreeMap::new(),
            doubted: BTreeSet::new(),
            refusable: BTreeSet::new(),
            early: Vec::new(),
            moved: Vec::new(),
            events: Vec::new(),
            packets: 0,
            weight: 0,
            broken: None,
            gone: Vec::new(),
            proof: None,
        }
    }

    /// Whether it is known who asks. Without that there are no events.
    pub fn has_roles(&self) -> bool {
        self.wire.is_some()
    }

    /// The protocol that this reads.
    pub fn protocol(&self) -> Option<ProtocolId> {
        self.wire.map(Wire::protocol)
    }

    /// How much there is to decode in what the last packet completed, beyond its bytes.
    pub fn weight(&self) -> u64 {
        self.weight
    }

    /// Why nothing is certain, or not yet again.
    pub fn broken(&self) -> Option<&'static str> {
        self.broken
    }

    /// Why the last packet was not certain. It can be the one that shows a loss and that everything
    /// is certain again after it.
    pub fn lost(&self) -> Option<&'static str> {
        let regained = self.events.contains(&Event::Regained);
        self.broken.or(regained.then_some(LOST))
    }

    fn next(&mut self) {
        self.moved.clear();
        self.events.clear();
        self.weight = 0;
        self.packets += 1;
    }

    /// The next packet of the connection cannot be read, for this reason.
    pub fn skip(&mut self, reason: &'static str) {
        self.next();
        if self.broken != Some(NO_ROLES) {
            self.suppose();
            self.stop(reason);
            // It can be from either side.
            [0, 1].map(|at| self.unread(at, self.packets));
            self.unsee();
        }
    }

    /// Packets can be missing here, and nobody can tell how many. Or the capture has some of which
    /// nobody can tell whether they belong to this connection.
    pub fn cut(&mut self) {
        self.moved.clear();
        self.events.clear();
        self.weight = 0;
        if self.broken == Some(NO_ROLES) {
            return;
        }
        let begun = |side: &Side| !(side.ahead.is_empty() && side.message.is_empty());
        let held = self.sides.iter().any(begun);
        self.suppose();
        self.unsee();
        self.stop(SEVERED);
        // What is only half here never becomes whole.
        while self.sides.iter().any(begun) {
            self.stop(SEVERED);
        }
        if held {
            // Requests that waited for a missing packet are read by now, and they were before this
            // place as well.
            self.events.push(Event::Interrupted);
        }
    }

    /// The next packet of the connection in the capture. `payload` is what it carries, and
    /// shorter than the header says if the capture has only a part.
    pub fn push(&mut self, direction: usize, header: &TcpHeader, payload: &[u8]) {
        self.next();
        if self.broken == Some(NO_ROLES) {
            return;
        }
        let at = direction.min(1);
        if let Err(reason) = self.read(at, header, payload) {
            if is_loss(reason) {
                self.suppose();
            }
            self.go_on(at, header, payload, reason);
        }
        self.prove(at, header, payload);
    }

    /// Read what can be read of a packet that is not what had to come.
    fn go_on(&mut self, at: usize, header: &TcpHeader, payload: &[u8], reason: &'static str) {
        if reason != NO_ROLES {
            self.stop(reason);
            // The connection can go on with this packet.
            if reason == RESTART {
                // What waited belongs to the connection before.
                self.sides = Default::default();
                self.early.clear();
                self.events.push(Event::Interrupted);
            }
            match self.read(at, header, payload) {
                Ok(()) => return,
                Err(NO_ROLES) => {}
                Err(_) => {
                    self.stop(reason);
                    self.unread(at, self.packets);
                    return;
                }
            }
        }
        *self = Self {
            broken: Some(NO_ROLES),
            packets: self.packets,
            ..Self::new(None)
        };
    }

    /// No more packets come. What still waits for a missing one can be read now, and gives the
    /// last events.
    pub fn finish(&mut self) {
        self.moved.clear();
        self.events.clear();
        self.weight = 0;
        // Each turn reads at least one segment that waited.
        while self.has_roles() && self.sides.iter().any(|side| !side.ahead.is_empty()) {
            self.stop(LOST);
        }
        if self.has_roles() && self.sides.iter().any(Side::lacks) {
            self.stop(LOST);
        }
        let half = self.sides.iter().any(|side| !side.message.is_empty());
        // Only what a proof has to explain can be wrong with it.
        let _ = self.answer();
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
            cut.extend(side.carriers.iter().map(|carrier| (at, carrier.packet)));
            waiting.extend(side.ahead.into_iter().map(|segment| (at, segment)));
        }
        waiting.sort_by_key(|(_, segment)| segment.packet);
        for (at, segment) in waiting {
            let packet = segment.packet;
            if self.take(at, segment).is_err() {
                let side = std::mem::take(&mut self.sides[at]);
                let begun = side.carriers.iter().map(|carrier| carrier.packet);
                let ahead = side.ahead.iter().map(|segment| segment.packet);
                for packet in begun.chain(ahead).chain([packet]) {
                    self.unread(at, packet);
                }
            }
        }
        for (at, packet) in cut {
            self.unread(at, packet);
        }
    }

    /// Nobody can tell which messages the bytes of this packet belong to.
    fn unread(&mut self, at: usize, packet: u64) {
        let (asks, answers) = match self.wire {
            Some(Wire::Modbus { server }) => (at != server, at == server),
            _ => (true, true),
        };
        if asks {
            self.events.push(Event::Unread { packet });
        }
        if !answers {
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
        let keep_alive = bytes.len() == 1 && !fin && end == side.got && end == side.last();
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
        if fin {
            let end = sequence.wrapping_add(bytes.len() as u32);
            self.sides[at].fin.get_or_insert(end);
        }
        // Whoever sends no bytes says with the number of its packet how many it has sent.
        let sent = (bytes.is_empty() && !fin && !reset).then_some(sequence);
        for (side, to) in [(1 - at, acknowledged), (at, sent)] {
            let got = &mut self.sides[side].got;
            if to.is_some_and(|to| got.is_none_or(|n| after(to, n))) {
                *got = to;
            }
        }
        self.answer()?;
        if self.early.len() > WAITING {
            // Those that came after the missing ones show that the capture lacks bytes.
            let lost = !self.sides[1 - at].ahead.is_empty();
            return Err(if lost {
                LOST
            } else {
                "response_without_request"
            });
        }
        let kept = self.open.len() + self.doubted.len() + self.refusable.len();
        if self.broken.is_none() && kept > OPEN {
            return Err("too_many_open_requests");
        }
        Ok(())
    }

    fn take(&mut self, at: usize, segment: Segment) -> Result<(), &'static str> {
        if self.wire.is_none() {
            self.wire = Some(Wire::of(&segment.bytes).ok_or(NO_ROLES)?);
        }
        let side = &mut self.sides[at];
        let whole = |wire: Wire| {
            let framing = wire.frame(&segment.bytes, &mut Progress::default());
            matches!(framing, Framing::Unit { .. })
        };
        if self.broken.is_some() && side.next.is_none() && self.wire.is_some_and(whole) {
            side.next = Some(segment.sequence);
        }
        match side.next {
            None if self.broken.is_some() => self.unread(at, segment.packet),
            None => return Err("start_not_captured"),
            Some(next) if after(segment.sequence, next) && side.ahead.len() >= WAITING => {
                return Err(LOST);
            }
            Some(_) => {
                let own = segment.packet;
                side.ahead.push(segment);
                return self.fill(at, own);
            }
        }
        Ok(())
    }

    /// Use the segments that have all bytes before them. Each byte belongs to the packet that had
    /// it first, also if later ones repeat it, and is only compared with those. `own` is the packet
    /// that just came. If anything is wrong with it, the caller knows what to do.
    fn fill(&mut self, at: usize, own: u64) -> Result<(), &'static str> {
        loop {
            let next = self.sides[at].next.ok_or("start_not_captured")?;
            let ahead = &mut self.sides[at].ahead;
            let ready = (0..ahead.len()).filter(|i| !after(ahead[*i].sequence, next));
            let Some(first) = ready.min_by_key(|i| ahead[*i].packet) else {
                return Ok(());
            };
            let mut segment = ahead.swap_remove(first);
            let packet = segment.packet;
            // From there on the bytes belong to a packet that came before this one.
            let earlier = ahead.iter().filter(|other| other.packet < packet);
            let place = |other: &Segment| other.sequence.wrapping_sub(segment.sequence) as usize;
            let further = earlier
                .filter(|other| after(other.sequence, next))
                .map(place);
            if let Some(place) = further.min().filter(|n| *n < segment.bytes.len()) {
                ahead.push(Segment {
                    sequence: segment.sequence.wrapping_add(place as u32),
                    bytes: segment.bytes.split_off(place),
                    ..segment
                });
            }
            if let Err(reason) = self.append(at, segment) {
                self.sides[at]
                    .ahead
                    .retain(|rest| rest.packet != packet && rest.packet != own);
                if packet != own {
                    self.unread(at, packet);
                }
                return Err(reason);
            }
            // Not only after all of them, or many requests seem to wait at a time.
            self.answer()?;
        }
    }

    /// Compare what is known already, and read the rest.
    fn append(&mut self, at: usize, segment: Segment) -> Result<(), &'static str> {
        let Segment {
            sequence,
            acknowledged,
            packet,
            mut bytes,
            doubted,
        } = segment;
        let next = self.sides[at].next.ok_or("start_not_captured")?;
        let mut back = next.wrapping_sub(sequence) as usize;
        let recent = self.sides[at].recent.len();
        if back > recent {
            // It begins before the place where the connection went on. Nobody has those bytes, but
            // others can wait for the end of it.
            if self.broken.is_some() {
                self.unread(at, packet);
            } else if self.sides[at].resumed {
                self.events.push(Event::Unread { packet });
            } else {
                return Err("copy_of_older_bytes");
            }
            bytes.drain(..bytes.len().min(back - recent));
            back = recent;
        }
        let known = back.min(bytes.len());
        let side = &mut self.sides[at];
        let from = side.recent.len() - back;
        if !side.recent.range(from..from + known).eq(&bytes[..known]) {
            return Err("conflicting_capture_bytes");
        }
        let new = &bytes[known..];
        if new.is_empty() {
            return Ok(());
        }
        let end = next.wrapping_add(new.len() as u32);
        if side.fin.is_some_and(|fin| after(end, fin)) {
            return Err("bytes_after_the_end");
        }
        side.next = Some(end);
        side.recent.extend(new);
        let excess = side.recent.len().saturating_sub(RECENT);
        side.recent.drain(..excess);
        side.resumed &= excess == 0;
        side.carriers.push(Carrier {
            from: side.message.len(),
            acknowledged,
            packet,
        });
        side.doubted |= doubted;
        // The sequence number of the first byte of `message`.
        let first = next.wrapping_sub(side.message.len() as u32);
        side.message.extend_from_slice(new);
        let wire = self.wire.ok_or(NO_ROLES)?;
        let mut start = 0;
        loop {
            let side = &mut self.sides[at];
            let rest = &side.message[start..];
            if rest.is_empty() {
                break;
            }
            let length = rest.len();
            let framing = wire.frame(rest, &mut side.progress);
            // Those of some stations are complete before those of others. The answer to one can
            // come before that.
            let complete = std::mem::take(&mut side.progress.complete);
            let units: Result<Vec<Unit>, _> = complete
                .iter()
                .map(|places| wire.read(rest, places, at, &mut side.unknown))
                .collect();
            for unit in units? {
                if let Some(numbers) = unit.numbers {
                    self.count(at, numbers)?;
                }
                self.weight = self.weight.saturating_add(unit.weight);
                for (places, said) in unit.said {
                    let places = places.iter().map(|p| start + p.start..start + p.end);
                    let sent = Sent::of(&self.sides[at].carriers, first, places);
                    self.hear(at, said, sent.ok_or(NO_ROLES)?)?;
                }
            }
            match framing {
                Framing::Unit { length } => {
                    self.sides[at].progress = Progress::default();
                    start += length;
                }
                Framing::NeedMore { .. } if length > MESSAGE => {
                    return Err("message_too_long");
                }
                Framing::NeedMore { .. } => break,
                Framing::Invalid(reason) => return Err(reason),
            }
        }
        let side = &mut self.sides[at];
        side.message.drain(..start);
        // Those of the bytes that are left. The first of them can have come with others.
        let gone = side
            .carriers
            .partition_point(|carrier| carrier.from <= start);
        let left = if side.message.is_empty() {
            side.carriers.len()
        } else {
            gone.saturating_sub(1)
        };
        side.carriers.drain(..left);
        // There can be very many as long as a message goes on.
        if start > 0 {
            for carrier in &mut side.carriers {
                carrier.from = carrier.from.saturating_sub(start);
            }
        }
        if side.doubted {
            side.doubted = !side.message.is_empty();
            self.events.push(Event::Interrupted);
        }
        Ok(())
    }

    /// What a message says that `at` sent.
    fn hear(&mut self, at: usize, said: Said, sent: Sent) -> Result<(), &'static str> {
        if said.unclear {
            for key in said.own().collect::<Vec<_>>() {
                self.doubt(key);
            }
        }
        let refusable = said.refusable.filter(|_| self.broken.is_none());
        if let Some(key) = refusable.filter(|key| self.refusable.insert(*key)) {
            self.moved.push((key, true));
        }
        let asks = match said.act {
            Act::Asks => true,
            Act::Answers | Act::Perhaps => false,
            Act::Neither => {
                self.sides[at].asks = true;
                return Ok(());
            }
        };
        if asks {
            for key in said.keys {
                self.ask(at, key, &said.form, sent.end);
                self.events.push(Event::Asked {
                    key,
                    sequence: sent.sequence,
                    end: sent.end,
                    packet: sent.packet,
                    read: modbus::reads(&said.form),
                });
                let message = Message {
                    at: sent.end,
                    had: sent.acknowledged,
                    form: said.form.clone(),
                    partner: said.partner,
                };
                self.request(at, key, message);
            }
            return Ok(());
        }
        let at_most = sent.acknowledged;
        self.early.push(Early {
            from: at,
            place: [sent.sequence, sent.end],
            sure: said.act == Act::Answers && !said.unclear,
            hides: said.hides,
            keys: said.keys,
            message: Message {
                at: at_most.ok_or("response_without_acknowledgement")?,
                had: None,
                form: said.form,
                partner: said.partner,
            },
        });
        Ok(())
    }

    fn request(&mut self, at: usize, key: Key, message: Message) {
        if self.broken.is_some() {
            return;
        }
        self.moved.push((key, true));
        if self.doubted.contains(&key) {
            self.moved.push((key, false));
            return;
        }
        let open = self.open.entry(key).or_default();
        open.requests.push_back(message);
        // The capture can have their responses, which wait for a packet that is missing.
        let held = !self.sides[1 - at].ahead.is_empty();
        if open.requests.len() > if held { OPEN_AT_ONCE } else { OVERLAP } {
            self.doubt(key);
        }
    }

    /// See [`Event::Doubted`]. After a loss nothing is certain anyway.
    fn doubt(&mut self, key: Key) {
        if self.broken.is_some() || !self.doubted.insert(key) {
            return;
        }
        self.events.push(Event::Doubted(key));
        self.moved.push((key, true));
        let waiting = self.open.remove(&key).map_or(0, |open| open.waiting());
        self.moved
            .extend(std::iter::repeat_n((key, false), waiting));
    }

    /// Give each response its request, once everything that its sender had got is here. The others
    /// go on waiting, and none waits for another one: the packets of an earlier message can have
    /// been sent once more, after its sender had got more.
    fn answer(&mut self) -> Result<(), &'static str> {
        if self.early.is_empty() {
            return Ok(());
        }
        let ends = [1, 0].map(|other| self.sides[other].end());
        let mut held = [false; 2];
        for early in std::mem::take(&mut self.early) {
            let known = match ends[early.from] {
                Some(end) => !after(early.message.at, end),
                None => self.broken.is_some(),
            };
            // The first one after missing bytes says where they end.
            if !known || held[early.from] && self.sides[early.from].hole.is_some() {
                held[early.from] = true;
                self.early.push(early);
                continue;
            }
            if self.is_missing(&early) {
                continue;
            }
            let acknowledged = early.message.at;
            if early.hides {
                self.events.push(Event::Interrupted);
            }
            // After a loss nobody knows which ones wait.
            let waits = |key: &&Key| {
                let sent = |open: &Open| open.sent(acknowledged) > open.responses.len();
                self.broken.is_some()
                    || self.doubted.contains(*key)
                    || self.refusable.contains(*key)
                    || self.open.get(key).is_some_and(sent)
            };
            let to: Vec<Key> = early.keys.iter().filter(waits).copied().collect();
            // Each station answers a request to all of them.
            let others = |key: &Key| early.keys.iter().any(|own| own.to_all() == Some(*key));
            match to[..] {
                [key] if early.sure && !others(&key) => {
                    self.answered(key, early.message);
                    self.events.push(Event::Answered { key, acknowledged });
                }
                [] if early.sure && self.reveals(&early)? => {}
                [] if early.sure => {
                    // All requests before it are here. So it is one answer too many, and each
                    // other one with these identifiers could be that of an earlier request.
                    let own = early.keys.iter().filter(|key| !others(key));
                    for key in own.copied().collect::<Vec<_>>() {
                        self.doubt(key);
                    }
                }
                // All of them go on waiting, so that what comes is not sure either.
                _ => {
                    for key in &to {
                        let key = *key;
                        self.events.push(Event::Perhaps { key, acknowledged });
                        if self.broken.is_none() {
                            self.moved.extend([(key, true), (key, false)]);
                        }
                    }
                    // If each of them gets another answer, there is one too many.
                    let own: Vec<_> = to.into_iter().filter(|key| !others(key)).collect();
                    let wait = own.iter().all(|key| self.open.contains_key(key));
                    if early.sure && own.len() > 1 && wait {
                        own.into_iter().for_each(|key| self.doubt(key));
                    }
                }
            }
            self.settle()?;
        }
        Ok(())
    }

    /// One of the requests got this response.
    fn answered(&mut self, key: Key, response: Message) {
        if self.broken.is_some() {
            return;
        }
        let Some(open) = self.open.get_mut(&key) else {
            // The key is doubted. The packets that show this message have to know it.
            self.moved.extend([(key, true), (key, false)]);
            return;
        };
        let to = response.at;
        open.responses.push(response);
        self.moved.push((key, false));
        self.match_up(key, to);
    }

    /// When each of the requests before `to` has a response, they have to fit. If not, a response
    /// came that is not to any of them, and the one that is can still come.
    fn match_up(&mut self, key: Key, to: u32) {
        let (Some(open), Some(wire)) = (self.open.get_mut(&key), self.wire) else {
            return;
        };
        let sent = open.sent(to);
        if open.responses.len() < sent {
            return;
        }
        if open.responses.len() > sent {
            return self.doubt(key);
        }
        let requests: Vec<_> = open.requests.drain(..sent).collect();
        let responses = std::mem::take(&mut open.responses);
        if open.requests.is_empty() {
            self.open.remove(&key);
        }
        let fit = matched([sent; 2], |request, response| {
            let (request, response) = (&requests[request], &responses[response]);
            !after(request.at, response.at) && wire.fits(&request.form, &response.form)
        });
        if !fit {
            self.doubt(key);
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
            let (Some(next), Some(end)) = (side.next, side.end()) else {
                return Err("start_not_captured");
            };
            // The capture can hold the missing bytes further on.
            if !side.ahead.is_empty() || side.got.is_some_and(|n| after(n, end)) {
                return Err("bytes_out_of_order");
            }
            // Whoever has only the later packets could not read this message and would not know that
            // it is there, nor whether the capture has the rest of it.
            if !side.message.is_empty() {
                return Err(INSIDE);
            }
            Ok(next)
        };
        Ok([of(&self.sides[0])?, of(&self.sides[1])?])
    }

    /// The requests that have no response yet. Not those of which only a refusal can be.
    pub fn waiting(&self) -> impl Iterator<Item = Key> + '_ {
        self.open.keys().chain(&self.doubted).copied()
    }

    /// How many requests with these identifiers have no response yet.
    pub fn open(&self, key: &Key) -> usize {
        let open = self.open.get(key).map_or(0, Open::waiting);
        let of = |all: &BTreeSet<Key>| usize::from(all.contains(key));
        open + of(&self.doubted) + of(&self.refusable)
    }

    /// The requests that the last packet completed (`true`) and those that it answered. One that it
    /// can answer and that goes on waiting has both.
    pub fn moved(&self) -> &[(Key, bool)] {
        &self.moved
    }

    /// What the last packet says about requests. Those with the same identifiers are in the order
    /// in which they were sent.
    pub fn events(&self) -> &[Event] {
        &self.events
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::wire::Endpoint;

    const SYN: u8 = 2;
    const ACK: u8 = 0x10;

    /// A connection whose client has direction 0. Both streams begin at sequence number 1.
    pub(super) struct Link {
        pub(super) reader: Continuity,
        next: [u32; 2],
    }

    impl Link {
        fn new() -> Self {
            Self::of(Some(Wire::Modbus { server: 1 }))
        }

        pub(super) fn of(wire: Option<Wire>) -> Self {
            let mut link = Self {
                reader: Continuity::new(wire),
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

        pub(super) fn send(&mut self, side: usize, payload: &[u8]) {
            self.packet(side, ACK, 0, payload);
            self.next[side] += payload.len() as u32;
        }

        fn poll(&mut self, id: u8) {
            self.send(0, &message(id));
            self.send(1, &message(id));
        }

        pub(super) fn state(&self) -> Result<[u32; 2], &'static str> {
            self.reader.sequences()
        }
    }

    /// A command to write one register. The device answers with the same bytes.
    fn message(id: u8) -> [u8; 12] {
        [0, id, 0, 0, 0, 6, 1, 6, 0, 9, 0, 1]
    }

    /// The same with a value.
    fn writes(id: u8, value: u8) -> [u8; 12] {
        let mut message = message(id);
        message[11] = value;
        message
    }

    fn key(id: u16) -> Key {
        format!("{id}:1:6").parse().unwrap()
    }

    #[test]
    fn a_start_has_one_spelling() {
        let start = Start {
            protocol: ProtocolId::Modbus,
            sequences: [u32::MAX, 0],
            open: [key(3), key(65535)].into(),
            reads: [(key(65535), [0, 125])].into(),
        };
        let text = "4294967295,0,3:1:6,65535:1:6:0:125";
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
            "7,8,3:1:3:4:05",
            "7,8,3:1:3:4:65536",
            "7,8,3:1:3:4:5:6",
            "7,8,3:1:3,3:1:3:4:5",
            "dnp3,7,8,d1:2:3:4:5",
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
        for moved in [&[(key(3), true)][..], &[(key(3), true), (key(3), false)]] {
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
        assert_eq!(link.reader.events(), [Event::Doubted(key(4))]);
        assert_eq!(link.reader.moved(), [(key(4), true), (key(4), false)]);
        assert_eq!(link.reader.open(&key(4)), 1);
        // A part that shows this one has to know it.
        link.send(1, &message(4));
        assert!(matches!(link.reader.events(), [Event::Answered { .. }]));
        assert_eq!(link.reader.moved(), [(key(4), true), (key(4), false)]);
        assert_eq!(link.reader.open(&key(4)), 1);
        assert_eq!(link.state(), Ok([85, 109]));
        // The end of a direction, and a reset, change nothing.
        link.packet(0, ACK | 1, 0, &[]);
        link.packet(1, ACK | 4, 0, &[]);
        assert_eq!(link.state(), Ok([85, 109]));
    }

    /// The end of a direction has a number as well, which the other side acknowledges.
    #[test]
    fn a_response_can_come_after_its_client_ended() {
        let mut link = Link::new();
        link.send(0, &message(1));
        link.packet(0, ACK | 1, 0, &[]);
        link.next[0] += 1;
        link.send(1, &message(1));
        assert!(matches!(link.reader.events(), [Event::Answered { .. }]));
        assert_eq!(link.state(), Ok([13, 13]));
        // Nobody knows what the client could have sent after that.
        link.next[0] += 1;
        link.send(1, &message(1));
        assert_eq!(link.state(), Err("response_before_its_request"));
        // The end comes after a byte that the capture does not have. The other side got that byte
        // but not the end, so the response can be to the second request.
        let mut link = Link::new();
        link.send(0, &message(1));
        let place = link.next[0];
        let (most, last) = (&message(1)[..11], &message(1)[11..]);
        link.send(0, most);
        link.packet(0, ACK | 1, 1, &[]);
        link.next[0] = place + 12;
        link.send(1, &message(1));
        assert_eq!(link.reader.events(), []);
        // It comes after all, only later than the end.
        link.packet(0, ACK, -1, last);
        assert!(matches!(link.reader.events(), [.., Event::Answered { .. }]));
        assert!(link.state().is_ok());
    }

    /// Each of several requests that wait at a time must get a response that fits.
    #[test]
    fn a_response_that_does_not_fit_leaves_its_identifiers_in_doubt() {
        let sent = |requests: &[u8], responses: &[u8]| {
            let mut link = Link::new();
            requests
                .iter()
                .for_each(|value| link.send(0, &writes(1, *value)));
            responses
                .iter()
                .for_each(|value| link.send(1, &writes(1, *value)));
            link
        };
        for (requests, responses, waiting) in [
            (&[1][..], &[1][..], 0),
            (&[1], &[2], 1),
            (&[1, 2], &[1, 2], 0),
            // Nothing says in which order a device answers.
            (&[1, 2, 3], &[3, 1, 2], 0),
            (&[1, 2], &[1], 1),
            (&[1, 2], &[1, 1], 1),
            (&[1, 2, 2], &[1, 1, 2], 1),
        ] {
            let mut link = sent(requests, responses);
            assert_eq!(
                link.reader.open(&key(1)),
                waiting,
                "{requests:?} {responses:?}"
            );
            // Once in doubt, no exchange ends it. A request that waits is another matter.
            let doubted = waiting == 1 && requests.len() == responses.len();
            let doubt = Event::Doubted(key(1));
            assert_eq!(link.reader.events().contains(&doubt), doubted);
            link.poll(1);
            assert_eq!(link.reader.open(&key(1)), waiting);
        }
        // A device can refuse any of them.
        let mut link = sent(&[1, 2], &[2]);
        link.send(1, &[0, 1, 0, 0, 0, 3, 1, 0x86, 2]);
        assert_eq!(link.reader.open(&key(1)), 0);
        // Nobody can read what this one says.
        for side in [0, 1] {
            let mut link = Link::new();
            link.send(side, &[0, 1, 0, 0, 0, 3, 1, 6, 2]);
            assert!(link.reader.events().contains(&Event::Doubted(key(1))));
            assert_eq!(link.reader.open(&key(1)), 1);
        }
        // So many that nobody can say which ones are in one exchange.
        let many = vec![1; OVERLAP + 1];
        assert_eq!(sent(&many, &many).reader.open(&key(1)), 1);
        assert_eq!(sent(&many[1..], &many[1..]).reader.open(&key(1)), 0);
    }

    /// A function that this program does not know has exchanges too. A long connection has any
    /// number of them.
    #[test]
    fn an_unknown_function_leaves_nothing_in_doubt() {
        let mut link = Link::new();
        let of = |content: u8| [0, 1, 0, 0, 0, 4, 1, 90, 0, content];
        link.send(0, &of(1));
        link.send(1, &of(2));
        let known = key(1);
        let own = "1:1:90".parse().unwrap();
        assert_eq!([&known, &own].map(|key| link.reader.open(key)), [0, 0]);
        link.send(0, &of(1));
        link.send(1, &[0, 1, 0, 0, 0, 3, 1, 90 | 0x80, 1]);
        assert_eq!(link.reader.open(&own), 0);
    }

    /// A response cannot be to a request of which its sender had only the first half.
    #[test]
    fn a_response_to_a_part_of_a_request_is_not_to_that_request() {
        let mut link = Link::new();
        link.send(0, &message(1)[..5]);
        link.send(0, &message(1)[5..]);
        link.next[0] -= 7;
        link.send(1, &message(1));
        link.next[0] += 7;
        assert_eq!(link.reader.events(), [Event::Doubted(key(1))]);
        link.poll(1);
        assert_eq!(link.reader.open(&key(1)), 1);
    }

    /// The first half of a response came again after another request.
    #[test]
    fn what_a_response_had_got_is_the_least_of_all_its_packets() {
        let mut link = Link::new();
        link.send(0, &message(1));
        link.packet(1, ACK, 5, &message(1)[5..]);
        link.send(0, &message(1));
        link.packet(1, ACK, 0, &message(1)[..5]);
        let answered = Event::Answered {
            key: key(1),
            acknowledged: 13,
        };
        assert_eq!(link.reader.events(), [answered]);
        assert_eq!(link.reader.open(&key(1)), 1);
        // One without a number says nothing.
        let mut link = Link::new();
        link.send(0, &message(1));
        link.packet(1, 0, 0, &message(1)[..5]);
        link.packet(1, ACK, 5, &message(1)[5..]);
        assert_eq!(link.reader.events(), [answered]);
    }

    /// A message is of the part with the first packet that has some of it.
    #[test]
    fn a_request_counts_from_its_first_packet_in_the_capture() {
        let mut link = Link::new();
        link.packet(0, ACK, 7, &message(1)[7..]);
        link.packet(0, ACK, 0, &message(1)[..7]);
        let asked = Event::Asked {
            key: key(1),
            sequence: 1,
            end: 13,
            packet: 3,
            read: None,
        };
        assert_eq!(link.reader.events(), [asked]);
    }

    /// A client that lost one packet often sends everything since then again, in one packet.
    #[test]
    fn a_message_belongs_to_the_packet_that_had_it_first() {
        let mut link = Link::new();
        // The first and the third one are lost.
        link.packet(0, ACK, 12, &message(2));
        link.packet(0, ACK, 36, &message(4));
        assert_eq!(link.reader.events(), []);
        let all = [1, 2, 3, 4, 5].map(message).concat();
        link.packet(0, ACK, 0, &all);
        let asked = |event: &Event| match event {
            Event::Asked { key, packet, .. } => (*key, *packet),
            other => panic!("{other:?}"),
        };
        let found: Vec<_> = link.reader.events().iter().map(asked).collect();
        let expected = [(1, 5), (2, 3), (3, 5), (4, 4), (5, 5)];
        assert_eq!(found, expected.map(|(id, packet)| (key(id), packet)));
        link.next[0] += all.len() as u32;
        assert_eq!(link.state(), Ok([61, 1]));
        // Another content in place of what waits is a contradiction.
        let mut link = Link::new();
        link.packet(0, ACK, 12, &message(2));
        link.packet(0, ACK, 0, &[message(1), message(3)].concat());
        assert_eq!(link.state(), Err("conflicting_capture_bytes"));
    }

    /// Whatever overlaps, and in whichever order it comes.
    #[test]
    fn each_byte_belongs_to_the_first_packet_with_it() {
        const IDS: u8 = 8;
        let all: Vec<u8> = (0..IDS).flat_map(message).collect();
        let mut state = 7u32;
        let mut below = |n: usize| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as usize % n
        };
        for _ in 0..500 {
            let mut link = Link::new();
            let mut owner = vec![0; all.len()];
            let mut found = Vec::new();
            for packet in 3.. {
                // Nobody waits for longer than this.
                let from = if packet > 40 { 0 } else { below(all.len()) };
                let to = if packet > 40 {
                    all.len()
                } else {
                    (from + 1 + below(30)).min(all.len())
                };
                for byte in &mut owner[from..to] {
                    *byte = if *byte == 0 { packet } else { *byte };
                }
                link.packet(0, ACK, from as i32, &all[from..to]);
                found.extend(link.reader.events().iter().map(|event| match event {
                    Event::Asked { key, packet, .. } => (*key, *packet),
                    other => panic!("{other:?}"),
                }));
                if to - from == all.len() {
                    break;
                }
            }
            let first = |id: u8| {
                let bytes = owner[usize::from(id) * 12..].iter().take(12);
                (key(id.into()), bytes.min().copied().unwrap())
            };
            assert_eq!(found, (0..IDS).map(first).collect::<Vec<_>>());
            link.next[0] += all.len() as u32;
            assert_eq!(link.state(), Ok([1 + all.len() as u32, 1]));
        }
    }

    /// One packet can have any number of responses, and what waits is bounded.
    #[test]
    fn only_responses_without_their_requests_are_too_many() {
        let many: Vec<u8> = (0..=WAITING as u8).flat_map(message).collect();
        let mut link = Link::new();
        link.send(0, &many);
        link.send(1, &many);
        assert_eq!(link.state(), Ok([1 + many.len() as u32; 2]));
        assert_eq!(link.reader.waiting().count(), 0);
        // The capture never has the requests to these.
        link.next[0] += 5000;
        for _ in 0..4 {
            link.send(1, &many);
        }
        assert_eq!(link.reader.broken(), Some("response_without_request"));
        for _ in 0..WAITING {
            link.send(1, &message(1));
            assert!(link.reader.early.len() <= WAITING);
        }
    }

    /// After a loss a client sends everything again, in one packet that begins before all that
    /// is known.
    #[test]
    fn what_waits_has_a_limit_whatever_comes_again() {
        let mut link = Link::new();
        let all = |ids: std::ops::Range<u8>| ids.flat_map(message).collect::<Vec<u8>>();
        let lost = |link: &mut Link, ids| {
            link.next[0] += 12;
            for id in ids {
                link.send(0, &message(id));
            }
        };
        lost(&mut link, 1..=WAITING as u8 + 1);
        assert_eq!(link.reader.broken(), Some(LOST));
        lost(&mut link, 67..=130);
        assert_eq!(link.reader.sides[0].ahead.len(), WAITING);
        link.packet(0, ACK, 1 - link.next[0] as i32, &all(0..120));
        assert!(link.reader.sides[0].ahead.is_empty());
        let asked = |event: &Event| matches!(event, Event::Asked { .. });
        // The one that was missing, and all that waited for it.
        assert_eq!(link.reader.events().iter().filter(|e| asked(e)).count(), 65);
        lost(&mut link, 131..=250);
        assert!(link.reader.sides[0].ahead.len() <= WAITING);
    }

    /// Its sender can have sent the earlier one again, after it had got more.
    #[test]
    fn a_response_does_not_wait_for_what_an_earlier_one_can_be_to() {
        let mut link = Link::new();
        link.send(0, &message(1));
        link.next[0] += 12;
        link.send(1, &message(2));
        link.next[0] -= 12;
        let answered = |id, acknowledged| Event::Answered {
            key: key(id),
            acknowledged,
        };
        link.send(1, &message(1));
        assert_eq!(link.reader.events(), [answered(1, 13)]);
        assert_eq!(link.state(), Err("response_before_its_request"));
        link.send(0, &message(2));
        assert_eq!(link.reader.events()[1..], [answered(2, 25)]);
        assert_eq!(link.state(), Ok([25, 25]));
    }

    /// The first request waits, the second one is half there, and the third one came before the
    /// rest of that.
    #[test]
    fn a_cut_leaves_nothing_certain_and_no_half_message() {
        let mut link = Link::new();
        link.send(0, &message(1));
        link.packet(0, ACK, 0, &message(2)[..5]);
        link.packet(0, ACK, 12, &message(3));
        let packets = link.reader.packets;
        link.reader.cut();
        assert_eq!(link.reader.packets, packets);
        assert_eq!(link.reader.broken(), Some(SEVERED));
        assert_eq!(link.state(), Err(SEVERED));
        let events = link.reader.events();
        assert!(events.contains(&Event::Interrupted));
        assert!(events.contains(&Event::Unread {
            packet: packets - 1
        }));
        let asked = |event: &&Event| matches!(event, Event::Asked { .. });
        assert_eq!(events.iter().filter(asked).count(), 1);
        // The answer to that one can lie beyond the cut as well.
        assert_eq!(events.last(), Some(&Event::Interrupted));
        let empty = |side: &Side| side.ahead.is_empty() && side.message.is_empty();
        assert!(link.reader.sides.iter().all(empty));
        // It reads on from the next message.
        link.next[0] += 24;
        link.send(0, &message(4));
        assert!(matches!(link.reader.events(), [Event::Asked { .. }]));
        link.reader.cut();
        assert_eq!(link.reader.events(), [Event::Interrupted]);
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
            end: sequence + 12,
            packet,
            read: None,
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
        // Both sides went on where they were, so the packet had nothing that matters.
        let waits = Event::Expected {
            key: key(1),
            count: 1,
        };
        let events = [answered(2, 25), Event::Regained, waits];
        assert_eq!(link.reader.events(), events);
        assert_eq!(link.state(), Ok([25, 13]));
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
                answered(1, 25),
                asked(1, 25, 5)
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
        assert_eq!(none.state(), Err(NO_ROLES));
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
            // It stays so, whatever comes. Only packets that may be missing can turn out not to be.
            link.poll(1);
            if [CUT, "packet_not_readable"].contains(&reason) {
                assert_eq!(link.state(), Ok(link.next));
                continue;
            }
            assert_eq!(link.state(), Err(reason));
            assert_eq!(link.reader.moved(), []);
        }
        for wire in [None, Some(Wire::Modbus { server: 0 })] {
            let state = Continuity::new(wire).sequences();
            assert_eq!(state, Err("start_not_captured"));
        }
    }
}
