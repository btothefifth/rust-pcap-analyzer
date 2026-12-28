//! What [`super::Continuity`] has to know of a protocol: where a message ends, and what it says
//! about the exchanges of the connection.
use crate::dnp3::{self, link, probe::Dnp3Probe, FunctionCode, MessageClass};
use crate::iec104::{self, probe::Iec104Probe, ApduFramer, Control};
use crate::modbus::{
    self, mbap, pairing::Key as ModbusKey, probe::ModbusProbe, transaction_prefix, Role,
};
use crate::provenance::{EvidenceBytes, PacketId};
use crate::report;
use crate::tcp::{StreamChunk, StreamResult};
use crate::{Framer, Framing, Limits, Probe, ProbeInput, ProbeResult, ProbeTransport, ProtocolId};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::iter;
use std::ops::Range;
use std::str::FromStr;

/// The protocol of a connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Wire {
    /// `server` is the direction of the responses, which no message says itself.
    Modbus {
        server: usize,
    },
    Dnp3,
    Iec104,
}

/// What tells the exchanges of a connection apart.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Key {
    Modbus(ModbusKey),
    Dnp3(dnp3::pairing::Key),
    /// A frame that controls the link, and who asked: both sides can.
    Link {
        pair: u8,
        asker: u8,
    },
    /// An IEC 104 message about an object.
    Command {
        asker: u8,
        station: u16,
        type_id: u8,
        originator: u8,
        object: Option<u32>,
        purpose: Purpose,
    },
}

/// What an IEC 104 message to a station is for.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Purpose {
    /// To do something.
    Do,
    /// To stop that.
    Stop,
    /// Neither, but the station can refuse it with the same words.
    Other,
}

impl Purpose {
    const ALL: [(Self, char); 3] = [(Self::Do, 'c'), (Self::Stop, 's'), (Self::Other, 'o')];

    fn letter(self) -> char {
        Self::ALL[self as usize].1
    }

    fn of(letter: char) -> Option<Self> {
        let found = Self::ALL.iter().find(|(_, own)| *own == letter);
        found.map(|(purpose, _)| *purpose)
    }

    pub(super) fn number(self) -> u8 {
        self as u8
    }

    pub(super) fn numbered(number: u8) -> Option<Self> {
        Self::ALL.get(usize::from(number)).map(|(one, _)| *one)
    }
}

/// What a message is for the exchanges.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Act {
    Asks,
    /// It answers a request.
    Answers,
    /// It can be the answer to a request that gets no other one.
    Perhaps,
    /// It has a request's identifiers and is none.
    Neither,
}

/// What a message says about the exchanges.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Said {
    pub act: Act,
    /// One for a request. An answer can be to one of several.
    pub keys: Vec<Key>,
    /// It can be something else than it seems, or be mistaken for a request that is not in the
    /// capture. So nobody can tell which messages after it belong together.
    pub unclear: bool,
    /// Other messages of this side can lie in it, because its length can be wrong.
    pub hides: bool,
    /// What a refusal of this message has, if it is no request itself. The other side can refuse
    /// it with the same words as a request.
    pub refusable: Option<Key>,
    /// What a request and its answer agree in.
    pub form: Vec<u8>,
    /// How long the other message of the exchange can be, at least and at most. A message of IEC
    /// 104 counts as one.
    pub partner: [u32; 2],
}

impl Said {
    fn new(act: Act, keys: Vec<Key>) -> Self {
        Self {
            act,
            keys,
            unclear: false,
            hides: false,
            refusable: None,
            form: Vec::new(),
            partner: [1; 2],
        }
    }

    /// The identifiers of the message itself, without those of the request to every station.
    pub(super) fn own(&self) -> impl Iterator<Item = Key> + '_ {
        let to_all = |key: &Key| self.keys.iter().any(|own| own.to_all() == Some(*key));
        self.keys.iter().copied().filter(move |key| !to_all(key))
    }
}

/// One or more messages that are complete.
#[derive(Debug, Default)]
pub struct Unit {
    /// Where the bytes of each message lie, in the order of the first ones. Those of others can lie
    /// between them.
    pub said: Vec<(Vec<Range<usize>>, Said)>,
    /// How many bytes of payload would give as much to decode as the values in it.
    pub weight: u64,
    /// The numbers of an IEC 104 message: its own, and that of the next one which its sender
    /// expects.
    pub numbers: Option<[Option<u16>; 2]>,
}

const NOT_DNP3: &str = "not_dnp3";
const NOT_IEC104: &str = "not_iec104";

/// `{}:{}` and so on. A letter tells the protocol.
impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Modbus(key) => key.fmt(f),
            Self::Dnp3(key) => write!(f, "d{key}"),
            Self::Link { pair, asker } => write!(f, "u{pair}:{asker}"),
            Self::Command {
                asker,
                station,
                type_id,
                originator,
                object,
                purpose,
            } => {
                let kind = purpose.letter();
                write!(f, "{kind}{asker}:{station}:{type_id}:{originator}")?;
                object.map_or(Ok(()), |object| write!(f, ":{object}"))
            }
        }
    }
}

/// Reads whatever a key displays, and other spellings of it.
impl FromStr for Key {
    type Err = ();
    fn from_str(text: &str) -> Result<Self, ()> {
        let Some(kind) = text.chars().next().filter(char::is_ascii_lowercase) else {
            return text.parse().map(Self::Modbus);
        };
        let mut fields = text[1..].split(':');
        fn next<T: FromStr>(from: Option<&str>) -> Result<T, ()> {
            from.ok_or(())?.parse().map_err(|_| ())
        }
        let side = |n: u8| (n < 2).then_some(n).ok_or(());
        let key = match kind {
            'd' => Self::Dnp3(dnp3::pairing::Key {
                controller: next(fields.next())?,
                outstation: next(fields.next())?,
                sequence: next(fields.next())?,
            }),
            'u' => Self::Link {
                pair: next(fields.next())?,
                asker: side(next(fields.next())?)?,
            },
            letter => {
                let purpose = Purpose::of(letter).ok_or(())?;
                Self::Command {
                    asker: side(next(fields.next())?)?,
                    station: next(fields.next())?,
                    type_id: next(fields.next())?,
                    originator: next(fields.next())?,
                    object: fields.next().map(|n| next(Some(n))).transpose()?,
                    purpose,
                }
            }
        };
        fields.next().map_or(Ok(key), |_| Err(()))
    }
}

impl Key {
    fn is_of(&self, protocol: ProtocolId) -> bool {
        match self {
            Self::Modbus(_) => protocol == ProtocolId::Modbus,
            Self::Dnp3(_) => protocol == ProtocolId::Dnp3,
            Self::Link { .. } | Self::Command { .. } => protocol == ProtocolId::Iec104,
        }
    }

    /// The same command to every station.
    pub(super) fn to_all(self) -> Option<Self> {
        match self {
            Self::Command {
                asker,
                station,
                type_id,
                originator,
                object,
                purpose,
            } if station != iec104::pairing::EVERY_STATION => Some(Self::Command {
                asker,
                station: iec104::pairing::EVERY_STATION,
                type_id,
                originator,
                object,
                purpose,
            }),
            _ => None,
        }
    }

    /// The requests that an answer can be to if it can be to this one. A refusal does not say of
    /// what it is, and one to this station can be to a command to all of them.
    fn rivals(self) -> Vec<Self> {
        let mut rivals = vec![self];
        for key in [Some(self), self.to_all()].into_iter().flatten() {
            if let Self::Command {
                asker,
                station,
                type_id,
                originator,
                object,
                ..
            } = key
            {
                rivals.extend(Purpose::ALL.map(|(purpose, _)| Self::Command {
                    asker,
                    station,
                    type_id,
                    originator,
                    object,
                    purpose,
                }));
            }
        }
        rivals
    }
}

impl Wire {
    /// The protocol on a port, given the direction from there.
    pub fn on(protocol: ProtocolId, server: usize) -> Self {
        match protocol {
            ProtocolId::Modbus => Self::Modbus {
                server: server.min(1),
            },
            ProtocolId::Dnp3 => Self::Dnp3,
            ProtocolId::Iec104 => Self::Iec104,
        }
    }

    /// The protocol of a connection that begins with these bytes. Those of Modbus do not say
    /// who asks.
    pub(super) fn of(bytes: &[u8]) -> Option<Self> {
        let input = ProbeInput {
            transport: ProbeTransport::Tcp,
            source_port: 0,
            destination_port: 0,
            prefix: bytes,
        };
        let is = |result| matches!(result, ProbeResult::Match { .. });
        if is(ModbusProbe.probe(&input)) {
            None
        } else if is(Dnp3Probe.probe(&input)) {
            Some(Self::Dnp3)
        } else {
            is(Iec104Probe.probe(&input)).then_some(Self::Iec104)
        }
    }

    pub fn protocol(self) -> ProtocolId {
        match self {
            Self::Modbus { .. } => ProtocolId::Modbus,
            Self::Dnp3 => ProtocolId::Dnp3,
            Self::Iec104 => ProtocolId::Iec104,
        }
    }

    /// Where the first messages end, so that none goes on after that place. `progress` is from
    /// the last time, if there were fewer of these bytes then. It gets the messages in
    /// [`Progress::complete`] as soon as they end, also if others around them go on.
    pub(super) fn frame(self, bytes: &[u8], progress: &mut Progress) -> Framing<&'static str> {
        let framing = match self {
            Self::Modbus { .. } => named(mbap::frame(bytes), "not_modbus"),
            Self::Iec104 => named(ApduFramer.frame(bytes), NOT_IEC104),
            Self::Dnp3 => return named(dnp3_messages(bytes, progress), NOT_DNP3),
        };
        if let Framing::Unit { length } = framing {
            progress.complete.push(iter::once(0..length).collect());
        }
        framing
    }

    /// What one of [`Progress::complete`] says that `direction` sent. `unknown` is the number of
    /// the last IEC 104 message of this direction, if nobody could read that one.
    pub(super) fn read(
        self,
        bytes: &[u8],
        places: &[Range<usize>],
        direction: usize,
        unknown: &mut Option<u16>,
    ) -> Result<Unit, &'static str> {
        let own: Vec<&[u8]> = places.iter().map(|place| &bytes[place.clone()]).collect();
        let mut unit = self.read_whole(&own.concat(), direction, unknown)?;
        // Where each of them begins without what lies between them.
        let begins: Vec<usize> = places
            .iter()
            .scan(0, |next, place| {
                let begin = *next;
                *next += place.len();
                Some(begin)
            })
            .collect();
        for place in unit.said.iter_mut().flat_map(|(places, _)| places) {
            let of = begins.partition_point(|begin| *begin <= place.start) - 1;
            let before = places[of].start - begins[of];
            *place = place.start + before..place.end + before;
        }
        Ok(unit)
    }

    fn read_whole(
        self,
        bytes: &[u8],
        direction: usize,
        unknown: &mut Option<u16>,
    ) -> Result<Unit, &'static str> {
        match self {
            Self::Modbus { server } => {
                let key = transaction_prefix(bytes)
                    .parse()
                    .map_err(|()| "not_modbus")?;
                let (act, role) = if direction == server {
                    (Act::Answers, Role::Response)
                } else {
                    (Act::Asks, Role::Request)
                };
                let form = modbus::form(&bytes[mbap::HEADER_LEN + 1..], role);
                let said = Said {
                    unclear: form.is_none(),
                    hides: modbus::hides(bytes, || form.is_some()),
                    form: form.unwrap_or_default().into_bytes(),
                    partner: modbus::partner_sizes(&bytes[mbap::HEADER_LEN + 1..], role),
                    ..Said::new(act, vec![Key::Modbus(key)])
                };
                Ok(Unit {
                    said: vec![(iter::once(0..bytes.len()).collect(), said)],
                    ..Unit::default()
                })
            }
            Self::Dnp3 => dnp3_unit(bytes),
            Self::Iec104 => iec104_unit(bytes, direction, unknown),
        }
    }

    /// Whether these bytes of one segment begin with a message, and have all of it.
    pub(super) fn begins(self, bytes: &[u8]) -> bool {
        let framing = self.frame(bytes, &mut Progress::default());
        matches!(framing, Framing::Unit { .. }) && !goes_on(bytes, Some(self.protocol()))
    }

    /// Whether an answer can be to a request, by the [`Said::form`] of both.
    pub(super) fn fits(self, request: &[u8], answer: &[u8]) -> bool {
        match self {
            Self::Modbus { .. } => modbus::forms_fit(request, answer),
            Self::Dnp3 | Self::Iec104 => request == answer,
        }
    }
}

fn named<D>(framing: Framing<D>, reason: &'static str) -> Framing<&'static str> {
    match framing {
        Framing::NeedMore { minimum_total } => Framing::NeedMore { minimum_total },
        Framing::Unit { length } => Framing::Unit { length },
        Framing::Invalid(_) => Framing::Invalid(reason),
    }
}

/// Whether the requests that wait at the start of a part make it unsure what this message
/// belongs to. A caller names only those that the messages of the part can be about.
pub fn contested<'a>(open: &BTreeSet<Key>, keys: impl IntoIterator<Item = &'a Key>) -> bool {
    let mut rivals = keys.into_iter().flat_map(|key| key.rivals());
    !open.is_empty() && rivals.any(|key| open.contains(&key))
}

/// Whether all keys are of this protocol.
pub fn all_of(open: &BTreeSet<Key>, protocol: ProtocolId) -> bool {
    open.iter().all(|key| key.is_of(protocol))
}

/// Whether a segment with these bytes goes on with a message that began before it, as far as it
/// shows that itself. Without a protocol it can be any of them.
pub fn goes_on(segment: &[u8], protocol: Option<ProtocolId>) -> bool {
    let can_be = |one| protocol.is_none_or(|own| own == one);
    match segment {
        [] => false,
        // Both parts of a DNP3 message say whether they are the first ones.
        [0x05, 0x64, length, .., _] if *length >= 5 && can_be(ProtocolId::Dnp3) => {
            let first = |at: usize, bit| segment.get(at).is_none_or(|byte| byte & bit != 0);
            *length > 6 && !(first(10, 0x40) && first(11, 0x80))
        }
        [iec104::START, ..] if can_be(ProtocolId::Iec104) && begins_iec104(segment) => false,
        [_, _, 0, 0, high, low, rest @ ..] if can_be(ProtocolId::Modbus) => {
            let length = usize::from(u16::from_be_bytes([*high, *low]));
            // It has at least two bytes after its length.
            if !(2..512).contains(&length) {
                return true;
            }
            // The end of an IEC 104 message can look like this before the next one.
            let next = [Some(low), rest.first()].contains(&Some(&iec104::START));
            protocol.is_none() && next && length > rest.len()
        }
        _ => true,
    }
}

/// Whether IEC 104 messages can begin with these bytes. A value inside a message can have the
/// start byte too, and nothing but the bytes after it shows that.
fn begins_iec104(mut bytes: &[u8]) -> bool {
    // Nobody sends less than the first six bytes in a packet of their own.
    if bytes.len() < 6 {
        return false;
    }
    while let [start, length, after @ ..] = bytes {
        let control = match after {
            [send, _, receive, _, ..] if send & 1 == 0 => *length > 4 && receive & 1 == 0,
            [send, high, receive, _, ..] if send & 2 == 0 => {
                *length == 4 && (*send, *high, receive & 1) == (1, 0, 0)
            }
            [kind, rest @ ..] if kind & 3 == 3 => {
                *length == 4 && rest.iter().take(3).all(|byte| *byte == 0)
            }
            _ => true,
        };
        // Type, number of objects and cause are not 0.
        let data = after
            .iter()
            .skip(4)
            .take(3.min(usize::from(*length).saturating_sub(4)));
        let named = data
            .zip([0xff, 0x7f, 0x3f])
            .all(|(byte, bits)| byte & bits != 0);
        if *start != iec104::START || !(4..=253).contains(length) || !control || !named {
            return false;
        }
        bytes = after.get(usize::from(*length)..).unwrap_or_default();
    }
    bytes.first().is_none_or(|start| *start == iec104::START)
}

/// The first two bytes of an application fragment: its control octet and its function.
fn class(head: &[u8; 2]) -> MessageClass {
    FunctionCode::from_wire(head[1]).class(head[0] & 0x10 != 0)
}

/// How far the bytes of unfinished messages are read.
#[derive(Clone, Default)]
pub(super) struct Progress {
    at: usize,
    /// By the addresses of the sender and the receiver.
    unfinished: BTreeMap<[u8; 4], Unfinished>,
    /// Where the bytes of each message lie that has ended, until the caller takes them from here.
    pub(super) complete: Vec<Vec<Range<usize>>>,
}

#[derive(Clone, Default)]
struct Unfinished {
    /// Those of a fragment that has not ended.
    frames: Vec<Range<usize>>,
    /// The first two bytes of that fragment, as far as they are here.
    fragment: Option<Vec<u8>>,
    /// The frames so far of the messages of which another fragment will come. A station can send a
    /// response among the fragments of a report that nobody asked for.
    messages: BTreeMap<MessageClass, Vec<Range<usize>>>,
}

/// The frames up to a place where no message is half done. Several stations can take turns.
fn dnp3_messages(bytes: &[u8], progress: &mut Progress) -> Framing<link::LinkDefect> {
    let Progress {
        at,
        unfinished,
        complete,
    } = progress;
    loop {
        let frame = &bytes[*at..];
        let length = match link::LinkFramer.frame(frame) {
            Framing::Unit { length } => length,
            Framing::NeedMore { minimum_total } => {
                return Framing::NeedMore {
                    minimum_total: *at + minimum_total,
                }
            }
            Framing::Invalid(defect) => return Framing::Invalid(defect),
        };
        let ends: [u8; 4] = [frame[4], frame[5], frame[6], frame[7]];
        let mut own = unfinished.remove(&ends).unwrap_or_default();
        own.frames.push(*at..*at + length);
        // The first block has the transport header and then bytes of the fragment.
        let data = usize::from(frame[2]) - 5;
        if let [transport, bytes @ ..] = &frame[10..10 + data.min(16)] {
            if transport & 0x40 != 0 {
                own.fragment = Some(Vec::new());
            }
            if let Some(head) = &mut own.fragment {
                head.extend(bytes.iter().take(2 - head.len()));
            }
            if transport & 0x80 != 0 {
                if let Some(head) = own.fragment.take() {
                    let head = [0, 1].map(|n| head.get(n).copied().unwrap_or(0));
                    let class = class(&head);
                    let mut message = own.messages.remove(&class).unwrap_or_default();
                    message.append(&mut own.frames);
                    if head[0] & 0x40 != 0 {
                        complete.push(message);
                    } else {
                        own.messages.insert(class, message);
                    }
                }
            }
        }
        *at += length;
        // A frame that belongs to no fragment.
        if own.fragment.is_none() && !own.frames.is_empty() {
            complete.push(std::mem::take(&mut own.frames));
        }
        if own.fragment.is_some() || !own.messages.is_empty() {
            unfinished.insert(ends, own);
        }
        if unfinished.is_empty() {
            return Framing::Unit { length: *at };
        }
    }
}

/// Bytes on their own, for a decoder that wants to know where they are from.
fn anywhere(bytes: &[u8]) -> EvidenceBytes {
    let packet = PacketId {
        capture: [0; 32],
        frame: 1,
        record_offset: 0,
    };
    EvidenceBytes::from_packet(bytes, packet, 0)
}

/// The shortest request: a frame with nothing but a function.
pub(super) const DNP3_REQUEST: u32 = 15;
/// A value takes about as much room as two bytes of a poll without any.
const DNP3_VALUE: u64 = 2;
/// The same for IEC 104.
const IEC104_VALUE: u64 = 4;

fn dnp3_unit(bytes: &[u8]) -> Result<Unit, &'static str> {
    let stream = StreamResult {
        base_sequence: Some(0),
        anchored: true,
        chunks: vec![StreamChunk {
            offset: 0,
            bytes: anywhere(bytes),
        }],
        gaps: Vec::new(),
        conflicts: Vec::new(),
        duplicate_observed_bytes: 0,
    };
    let limits = Limits::default();
    let decoded = dnp3::decode(&stream, &limits).map_err(|_| NOT_DNP3)?;
    // A message that nobody can read can be anything.
    if !decoded.unread().is_empty() || !decoded.unfinished().is_empty() {
        return Err(NOT_DNP3);
    }
    let mut unit = Unit::default();
    for (index, message) in decoded.messages().iter().enumerate() {
        let (from, to) = (message.source(), message.destination());
        let function = FunctionCode::from_wire(message.function());
        let key = |controller, outstation| {
            Key::Dnp3(dnp3::pairing::Key {
                controller,
                outstation,
                sequence: message.first_sequence(),
            })
        };
        let said = match message.class() {
            MessageClass::Request if function.suppresses_response() => None,
            // Every station gets it, and none answers.
            MessageClass::Request if dnp3::workflow::is_broadcast(to) => None,
            MessageClass::Request => Some((Act::Asks, key(from, to), !message.complete())),
            MessageClass::Response => Some((Act::Answers, key(to, from), !message.complete())),
            MessageClass::Unsolicited | MessageClass::Confirm => None,
            // Who asks has to prove who it is. That is in the middle of another exchange.
            MessageClass::Unknown
                if matches!(
                    function,
                    FunctionCode::AuthRequest | FunctionCode::AuthRequestNoAck
                ) =>
            {
                None
            }
            // Nobody knows whether a station answers it.
            MessageClass::Unknown if message.function() < 0x80 => {
                Some((Act::Asks, key(from, to), true))
            }
            MessageClass::Unknown => Some((Act::Perhaps, key(to, from), false)),
        };
        let result = &decoded;
        let frames = dnp3::pairing::MessageAt { result, index }.frames();
        let at = |offset: i64| usize::try_from(offset).ok();
        let places = frames.map(|place| place.and_then(|p| Some(at(p.start)?..at(p.end)?)));
        let places = places.collect::<Option<Vec<_>>>().ok_or(NOT_DNP3)?;
        unit.said.extend(said.map(|(act, key, unclear)| {
            let said = Said {
                unclear,
                partner: [DNP3_REQUEST, u32::MAX],
                ..Said::new(act, vec![key])
            };
            (places, said)
        }));
        let values = dnp3::objects::decode(
            message.objects(),
            dnp3::objects::Context::from_function(message.function()),
            report::Limits::default(),
        );
        let values = values.map_or(0, |report| report.records().len());
        unit.weight += DNP3_VALUE * values as u64;
    }
    let first = |places: &[Range<usize>]| places.first().map(|place| place.start);
    unit.said.sort_by_key(|(places, _)| first(places));
    Ok(unit)
}

fn iec104_unit(
    bytes: &[u8],
    direction: usize,
    unknown: &mut Option<u16>,
) -> Result<Unit, &'static str> {
    let message = iec104::decode_apdu(anywhere(bytes), 0, true).map_err(|_| NOT_IEC104)?;
    if let Control::I { send, .. } = message.control() {
        let before = unknown.take();
        // Its length can be wrong, and then it holds other messages.
        if before.is_some_and(|before| send != (before + 1) & 0x7fff) {
            return Err(NOT_IEC104);
        }
        if !message.complete() {
            *unknown = Some(send);
        }
    }
    let values = message.asdu().map_or(0, |asdu| asdu.object_count);
    let numbers = match message.control() {
        Control::I { send, receive } => Some([Some(send), Some(receive)]),
        Control::S { receive } => Some([None, Some(receive)]),
        Control::U { .. } => None,
    };
    Ok(Unit {
        numbers,
        said: iec104_says(&message, direction)
            .map(|said| (iter::once(0..bytes.len()).collect(), said))
            .into_iter()
            .collect(),
        weight: IEC104_VALUE * u64::from(values),
    })
}

/// What an IEC 104 message is for the exchanges.
pub(crate) fn iec104_says(message: &iec104::Iec104Message, direction: usize) -> Option<Said> {
    let of = |asker: usize| asker.min(1) as u8;
    let (own, other) = (of(direction), of(1 - direction.min(1)));
    if let Control::U { function } = message.control() {
        let (pair, act) = match function {
            0x07 => (0, Act::Asks),
            0x0b => (0, Act::Answers),
            0x13 => (1, Act::Asks),
            0x23 => (1, Act::Answers),
            0x43 => (2, Act::Asks),
            0x83 => (2, Act::Answers),
            _ => return None,
        };
        let asker = if act == Act::Asks { own } else { other };
        return Some(Said::new(act, vec![Key::Link { pair, asker }]));
    }
    let asdu = message.asdu()?;
    let command = |asker, purpose| Key::Command {
        asker,
        station: asdu.common_address,
        type_id: asdu.type_id,
        originator: asdu.originator,
        object: asdu.first_ioa,
        purpose,
    };
    let answers = |purposes: &[Purpose]| {
        let to = purposes.iter().map(|purpose| command(other, *purpose));
        let all = to.flat_map(|key| [Some(key), key.to_all()]);
        (Act::Answers, all.flatten().collect())
    };
    // Messages of a type that this program does not know never pair.
    let known = iec104::semantic::asdu_shape(asdu.type_id).is_some();
    let (act, keys) = match asdu.cause {
        6 => (Act::Asks, vec![command(own, Purpose::Do)]),
        8 => (Act::Asks, vec![command(own, Purpose::Stop)]),
        7 => answers(&[Purpose::Do]),
        9 => answers(&[Purpose::Stop]),
        // A refusal does not say of what.
        44..=47 => answers(&[Purpose::Do, Purpose::Stop, Purpose::Other]),
        _ if known && asdu.type_id >= TO_STATIONS => {
            (Act::Neither, vec![command(own, Purpose::Other)])
        }
        _ => return None,
    };
    let said = Said::new(act, keys);
    // A station can also take an answer for a message to it that it does not know.
    let to_station = act == Act::Answers && asdu.type_id >= TO_STATIONS;
    Some(if known {
        Said {
            unclear: act == Act::Neither || !message.complete(),
            refusable: to_station.then(|| command(own, Purpose::Other)),
            form: iec104::pairing::form(message),
            ..said
        }
    } else {
        said
    })
}

/// The first type of an IEC 104 message to a station. Those before it are reports, and nobody
/// refuses one.
const TO_STATIONS: u8 = 45;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::continuity::state::{Decoder, Encoder};
    use crate::continuity::{tests::Link, Continuity, Event, Start};
    use pcap_evidence_testkit::dnp3::link_frame;

    fn key(text: &str) -> Key {
        text.parse().unwrap()
    }

    fn waiting(link: &Link) -> Vec<String> {
        link.reader.waiting().map(|key| key.to_string()).collect()
    }

    /// The transport fragments of an application fragment, with so many bytes in each frame.
    fn frames(side: usize, station: u16, fragment: &[u8], size: usize) -> Vec<Vec<u8>> {
        let count = fragment.chunks(size).count();
        let parts = fragment.chunks(size).enumerate();
        let frames = parts.map(|(n, part)| {
            let (first, last) = (u8::from(n == 0) << 6, u8::from(n + 1 == count) << 7);
            let user = [&[first | last | n as u8][..], part].concat();
            match side {
                0 => link_frame(0xc4, station, 1, &user),
                _ => link_frame(0x44, 1, station, &user),
            }
        });
        frames.collect()
    }

    /// One message in one frame. The control octet has 0x80 for the first and 0x40 for the last
    /// fragment, and the number.
    fn dnp3(side: usize, station: u16, control: u8, function: u8) -> Vec<u8> {
        let fragment = match side {
            0 => vec![control, function, 60, 2, 6],
            _ => vec![control, function, 0, 0, 30, 2, 0, 0, 0, 1, 7, 0],
        };
        frames(side, station, &fragment, 100).concat()
    }

    /// A command to the point 9 of a station, or what the station says of it.
    fn iec104(kind: u8, cause: u8, station: u16, number: u8) -> Vec<u8> {
        let [low, high] = station.to_le_bytes();
        let head = [0x68, 14, number << 1, 0, 0, 0];
        [&head[..], &[kind, 1, cause, 0, low, high, 9, 0, 0, 1]].concat()
    }

    fn control(function: u8) -> [u8; 6] {
        [0x68, 4, function, 0, 0, 0]
    }

    #[test]
    fn an_identifier_has_one_spelling_and_belongs_to_one_protocol() {
        for text in [
            "3:1:3",
            "d1:10:15",
            "u2:0",
            "c0:1:45:0:9",
            "s1:65535:200:7",
            "o0:1:45:0:9",
        ] {
            assert_eq!(key(text).to_string(), text);
        }
        for text in [
            "",
            "d1:10",
            "d1:10:3:4",
            "d1:65536:3",
            "u0",
            "u0:2",
            "u0:1:1",
            "c2:1:45:0:9",
            "c0:1:45",
            "c0:1:45:0:9:9",
            "x1:1:1",
            "D1:10:3",
        ] {
            assert_eq!(text.parse::<Key>(), Err(()), "{text}");
        }
        for (text, protocol) in [
            ("5,6,3:1:3", ProtocolId::Modbus),
            ("dnp3,5,6", ProtocolId::Dnp3),
            ("dnp3,5,6,d1:10:3,d1:10:4", ProtocolId::Dnp3),
            ("iec104,5,6,u0:0,c0:1:45:0:9", ProtocolId::Iec104),
        ] {
            let start: Start = text.parse().unwrap();
            assert_eq!((start.protocol, start.to_string()), (protocol, text.into()));
        }
        for text in [
            "modbus,5,6",
            "5,6,d1:10:3",
            "dnp3,5,6,3:1:3",
            "dnp3,5,6,u0:0",
            "iec104,5,6,d1:10:3",
            "iec104,05,6",
            "iec104",
            "iec104,5",
            "dnp3,5,6,d1:10:4,d1:10:3",
        ] {
            assert_eq!(text.parse::<Start>(), Err(()), "{text}");
        }
    }

    /// There is no certain start in the middle of a message, although each of its frames is whole.
    #[test]
    fn a_dnp3_message_ends_with_its_last_frame_and_fragment() {
        let mut link = Link::of(Some(Wire::Dnp3));
        link.send(0, &dnp3(0, 10, 0xc3, 1));
        assert_eq!(waiting(&link), ["d1:10:3"]);
        // Two fragments, of which the first one has two frames or more. Its function can lie in the
        // second one.
        let first = [0x83, 129, 0, 0, 30, 2, 0, 0, 0, 1, 7, 0];
        let second = [0x44, 129, 0, 0, 30, 2, 0, 1, 1, 1, 8, 0];
        for size in [7, 1] {
            let mut parts = frames(1, 10, &first, size);
            parts.extend(frames(1, 10, &second, 100));
            let last = parts.pop().unwrap();
            for part in parts {
                link.send(1, &part);
                assert_eq!(link.state(), Err("inside_a_message"));
                assert_eq!(waiting(&link), ["d1:10:3"]);
            }
            link.send(1, &last);
            assert!(link.state().is_ok());
            assert_eq!(waiting(&link), Vec::<String>::new());
            link.send(0, &dnp3(0, 10, 0xc3, 1));
        }
        // While one station sends its frames, another one takes a turn.
        let long = frames(1, 10, &first, 7);
        link.send(1, &long[0]);
        link.send(1, &dnp3(1, 11, 0xc0, 129));
        assert_eq!(link.state(), Err("inside_a_message"));
    }

    /// A message among those of another one has its own place and its own packet, and counts from
    /// its own end on.
    #[test]
    fn a_dnp3_message_among_the_fragments_of_another_answers_what_was_asked_before_it() {
        let mut link = Link::of(Some(Wire::Dnp3));
        link.send(0, &dnp3(0, 11, 0xc1, 1));
        link.send(0, &dnp3(0, 10, 0xc1, 1));
        let sent = |link: &Link| link.state().unwrap()[0];
        let before = sent(&link);
        let long = frames(1, 11, &[0xc1, 129, 0, 0, 30, 2, 0, 0, 0, 1, 7, 0], 7);
        link.send(1, &long[0]);
        // The same request once more, which the answer of the other station cannot be about.
        link.send(0, &dnp3(0, 10, 0xc1, 1));
        let between = before + dnp3(0, 10, 0xc1, 1).len() as u32;
        let answered = |station: u16, acknowledged| Event::Answered {
            key: key(&format!("d1:{station}:1")),
            acknowledged,
        };
        link.send(1, &dnp3(1, 10, 0xc1, 129));
        assert_eq!(link.reader.events(), [answered(10, between)]);
        assert_eq!(link.reader.moved(), [(key("d1:10:1"), false)]);
        assert_eq!(link.state(), Err("inside_a_message"));
        link.send(1, &long[1]);
        assert_eq!(link.reader.events(), [answered(11, before)]);
        assert_eq!(waiting(&link), ["d1:10:1"]);
        // The same with requests. The answer to the one in between comes before the end of the
        // other.
        let long = frames(0, 11, &[0xc2, 1, 60, 2, 6, 60, 3, 6], 5);
        let start = sent(&link);
        link.send(
            0,
            &[long[0].clone(), dnp3(0, 10, 0xc2, 1)[..9].to_vec()].concat(),
        );
        assert_eq!(link.reader.events(), []);
        link.send(0, &dnp3(0, 10, 0xc2, 1)[9..]);
        let asked = |station: u16, sequence, end| Event::Asked {
            key: key(&format!("d1:{station}:2")),
            sequence,
            end,
            packet: 9,
            read: None,
        };
        let inner = start + long[0].len() as u32;
        let end = inner + dnp3(0, 10, 0xc2, 1).len() as u32;
        assert_eq!(link.reader.events(), [asked(10, inner, end)]);
        // Whoever goes on from here does not read it again.
        let mut saved = Encoder::default();
        link.reader.save(&mut saved).unwrap();
        link.reader = Continuity::load(&mut Decoder::new(&saved.0)).unwrap();
        link.send(1, &dnp3(1, 10, 0xc2, 129));
        let answered = Event::Answered {
            key: key("d1:10:2"),
            acknowledged: end,
        };
        assert_eq!(link.reader.events(), [answered]);
        link.send(0, &long[1]);
        assert_eq!(link.reader.events(), [asked(11, start, sent(&link))]);
        assert_eq!(waiting(&link), ["d1:10:1", "d1:11:2"]);
    }

    /// A station can answer while it waits for the confirmation of a part of its report.
    #[test]
    fn a_dnp3_response_among_the_fragments_of_a_report_counts_from_its_own_end() {
        let mut link = Link::of(Some(Wire::Dnp3));
        link.send(0, &dnp3(0, 10, 0xc5, 1));
        link.send(1, &dnp3(1, 10, 0xb1, 130));
        assert_eq!(waiting(&link), ["d1:10:5"]);
        // The first fragment of the response comes before another one of the report.
        link.send(1, &dnp3(1, 10, 0x85, 129));
        link.send(1, &dnp3(1, 10, 0x32, 130));
        assert_eq!(link.reader.events(), []);
        link.send(1, &dnp3(1, 10, 0x46, 129));
        assert!(matches!(link.reader.events(), [Event::Answered { .. }]));
        assert_eq!(waiting(&link), Vec::<String>::new());
        assert_eq!(link.state(), Err("inside_a_message"));
        link.send(1, &dnp3(1, 10, 0x73, 130));
        assert_eq!(link.reader.events(), []);
        assert!(link.state().is_ok());
    }

    /// Only a request to one station that asks for a response waits for one, and only a
    /// response ends that.
    #[test]
    fn some_dnp3_messages_neither_ask_nor_answer() {
        let mut link = Link::of(Some(Wire::Dnp3));
        // Direct operate without acknowledgment, and a request to all.
        link.send(0, &dnp3(0, 10, 0xc1, 6));
        link.send(0, &dnp3(0, 0xffff, 0xc2, 1));
        assert_eq!(waiting(&link), Vec::<String>::new());
        link.send(0, &dnp3(0, 10, 0xc3, 1));
        // An unsolicited response, its confirmation, and the question who asks.
        link.send(1, &dnp3(1, 10, 0xf3, 130));
        link.send(0, &frames(0, 10, &[0xd3, 0], 100).concat());
        link.send(0, &dnp3(0, 10, 0xc3, 0x20));
        assert_eq!(waiting(&link), ["d1:10:3"]);
        // An answer that nobody can read. The real one can still come.
        link.send(1, &dnp3(1, 10, 0xc3, 0x83));
        assert!(matches!(link.reader.events(), [Event::Perhaps { .. }]));
        // It counts as one more and one less, so that both parts know of it.
        let same = key("d1:10:3");
        assert_eq!(link.reader.moved(), [(same, true), (same, false)]);
        assert_eq!(waiting(&link), ["d1:10:3"]);
        // An answer that its station begins again, and only then sends whole. The first one can
        // have been to an earlier request, so the real one can still come.
        link.send(1, &dnp3(1, 10, 0x83, 129));
        assert_eq!(link.reader.events(), []);
        link.send(1, &dnp3(1, 10, 0xc3, 129));
        let events = link.reader.events();
        assert!(matches!(
            events,
            [
                Event::Doubted(_),
                Event::Perhaps { .. },
                Event::Answered { .. }
            ]
        ));
        assert_eq!(waiting(&link), ["d1:10:3"]);
        // A function that nobody knows can have an answer as well, or none.
        link.send(0, &dnp3(0, 10, 0xc4, 0x70));
        assert_eq!(waiting(&link), ["d1:10:3", "d1:10:4"]);
        link.send(1, &dnp3(1, 10, 0xc4, 129));
        assert_eq!(waiting(&link), ["d1:10:3", "d1:10:4"]);
        assert!(link.state().is_ok());
        link.send(1, &[5, 0x64, 5, 0x44, 1, 0, 10, 0, 1, 1]);
        assert_eq!(link.state(), Err("not_dnp3"));
    }

    #[test]
    fn an_iec_104_answer_ends_what_it_can_only_belong_to() {
        let mut link = Link::of(Some(Wire::Iec104));
        // Both sides test the link at the same time.
        link.send(0, &control(0x43));
        link.send(1, &control(0x43));
        assert_eq!(waiting(&link), ["u2:0", "u2:1"]);
        link.send(1, &control(0x83));
        assert_eq!(waiting(&link), ["u2:1"]);
        link.send(0, &control(0x83));
        // One side starts the data, and the other one stops it.
        for (side, asks, confirms) in [(0, 0x07, 0x0b), (1, 0x13, 0x23)] {
            link.send(side, &control(asks));
            assert_eq!(waiting(&link).len(), 1);
            link.send(1 - side, &control(confirms));
            assert_eq!(waiting(&link), Vec::<String>::new());
        }
        // A command and the request to stop it.
        link.send(0, &iec104(45, 6, 1, 0));
        link.send(0, &iec104(45, 8, 1, 1));
        assert_eq!(waiting(&link), ["c0:1:45:0:9", "s0:1:45:0:9"]);
        link.send(1, &iec104(45, 7, 1, 0));
        assert_eq!(waiting(&link), ["s0:1:45:0:9"]);
        link.send(1, &iec104(45, 45, 1, 1));
        assert_eq!(waiting(&link), Vec::<String>::new());
        link.send(0, &iec104(45, 8, 1, 2));
        link.send(1, &iec104(45, 9, 1, 2));
        assert_eq!(waiting(&link), Vec::<String>::new());
        // A refusal can belong to either. If both get another answer, one was to an earlier one.
        link.send(0, &iec104(45, 6, 1, 3));
        link.send(0, &iec104(45, 8, 1, 4));
        link.send(1, &iec104(45, 45, 1, 3));
        let of = |wanted: fn(&Event) -> bool| {
            let events = link.reader.events();
            events.iter().filter(|event| wanted(event)).count()
        };
        assert_eq!(of(|event| matches!(event, Event::Perhaps { .. })), 2);
        assert_eq!(of(|event| matches!(event, Event::Doubted(_))), 2);
        link.send(1, &iec104(45, 7, 1, 4));
        link.send(1, &iec104(45, 9, 1, 5));
        assert_eq!(waiting(&link), ["c0:1:45:0:9", "s0:1:45:0:9"]);
        let mut link = Link::of(Some(Wire::Iec104));
        // Reports ask nothing.
        link.send(1, &iec104(13, 3, 1, 4));
        assert_eq!(waiting(&link), Vec::<String>::new());
        assert!(link.state().is_ok());
    }

    /// A refusal has everything of the refused message but its cause, whatever that was.
    #[test]
    fn a_refusal_can_be_of_a_message_that_is_no_command() {
        let mut link = Link::of(Some(Wire::Iec104));
        link.send(0, &iec104(45, 5, 1, 0));
        assert_eq!(waiting(&link), ["o0:1:45:0:9"]);
        link.send(0, &iec104(45, 6, 1, 1));
        link.send(1, &iec104(45, 45, 1, 0));
        assert!(matches!(
            link.reader.events(),
            [Event::Perhaps { .. }, Event::Perhaps { .. }]
        ));
        assert_eq!(waiting(&link), ["c0:1:45:0:9", "o0:1:45:0:9"]);
        // Only a refusal can be to that one.
        link.send(1, &iec104(45, 7, 1, 1));
        assert!(matches!(link.reader.events(), [Event::Answered { .. }]));
        assert_eq!(waiting(&link), ["o0:1:45:0:9"]);
        // Not even an answer is safe from that. It counts from the refusal on.
        for cause in [7, 9, 10, 44] {
            let mut link = Link::of(Some(Wire::Iec104));
            link.send(0, &iec104(45, cause, 1, 0));
            let other = key("o0:1:45:0:9");
            assert_eq!(link.reader.open(&other), 1, "{cause}");
            assert_eq!(link.reader.moved()[0], (other, true));
            link.send(0, &iec104(45, 6, 1, 1));
            link.send(1, &iec104(45, 45, 1, 0));
            assert!(matches!(
                link.reader.events(),
                [Event::Perhaps { .. }, Event::Perhaps { .. }]
            ));
            let both = [true, false].map(|asked| (other, asked));
            assert!(link.reader.moved().ends_with(&both));
        }
        // Nobody refuses a report, and a type that nobody knows never pairs.
        let mut link = Link::of(Some(Wire::Iec104));
        link.send(1, &iec104(1, 3, 1, 0));
        link.send(1, &iec104(200, 3, 1, 1));
        assert_eq!(waiting(&link), Vec::<String>::new());
    }

    /// A confirmation repeats what the command says of its objects.
    #[test]
    fn a_confirmation_of_another_value_is_not_of_this_command() {
        for (value, open) in [(1, 0), (0, 1)] {
            let mut link = Link::of(Some(Wire::Iec104));
            link.send(0, &iec104(45, 6, 1, 0));
            let mut confirms = iec104(45, 7, 1, 0);
            confirms[15] = value;
            link.send(1, &confirms);
            assert_eq!(waiting(&link).len(), open);
        }
    }

    /// Each station answers with its own address, so nobody knows whether more will.
    #[test]
    fn a_command_to_every_station_waits_for_good_beside_others() {
        let mut link = Link::of(Some(Wire::Iec104));
        link.send(0, &iec104(100, 6, 0xffff, 0));
        link.send(0, &iec104(100, 6, 1, 1));
        link.send(1, &iec104(100, 7, 1, 0));
        assert_eq!(link.reader.events().len(), 2);
        assert_eq!(waiting(&link), ["c0:1:100:0:9", "c0:65535:100:0:9"]);
        let open = link.reader.waiting().collect();
        assert!(contested(&open, &[key("c0:7:100:0:9")]));
        assert!(!contested(
            &open,
            &[key("c0:7:45:0:9"), key("c1:7:100:0:9")]
        ));
        assert!(!contested(&BTreeSet::new(), &[key("c0:7:100:0:9")]));
    }

    /// The part can have a refusal, which is to this command or to what waits.
    #[test]
    fn whatever_a_refusal_can_be_to_makes_a_command_unsure() {
        for open in [
            "c0:1:45:0:9",
            "s0:1:45:0:9",
            "o0:1:45:0:9",
            "o0:65535:45:0:9",
        ] {
            let open = [key(open)].into();
            assert!(contested(&open, &[key("c0:1:45:0:9")]), "{open:?}");
            for other in ["c0:1:46:0:9", "c0:1:45:0:8", "c0:1:45:1:9", "c1:1:45:0:9"] {
                assert!(!contested(&open, &[key(other)]), "{open:?} {other}");
            }
        }
        // A message to one station says nothing of the others.
        let open = [key("o0:1:45:0:9")].into();
        assert!(!contested(&open, &[key("c0:2:45:0:9")]));
    }

    /// Either side can ask and answer, whichever sent the packet that nobody can read.
    #[test]
    fn a_packet_that_cannot_be_read_can_hold_requests_and_answers() {
        for (wire, server) in [
            (Wire::Dnp3, None),
            (Wire::Iec104, None),
            (Wire::Modbus { server: 1 }, Some(1)),
        ] {
            for side in [0, 1] {
                let mut link = Link::of(Some(wire));
                link.reader.stop("start_not_captured");
                link.reader.events.clear();
                link.reader.unread(side, 7);
                let events = link.reader.events();
                let asks = events.contains(&Event::Unread { packet: 7 });
                let answers = events.contains(&Event::Interrupted);
                let can = |own: bool| server.is_none() || own;
                let expected = (can(server != Some(side)), can(server == Some(side)));
                assert_eq!((asks, answers), expected, "{side}");
            }
        }
    }

    #[test]
    fn one_station_does_not_answer_for_all() {
        let mut link = Link::of(Some(Wire::Iec104));
        link.send(0, &iec104(100, 6, 0xffff, 0));
        for (number, station) in [(0, 1), (1, 2)] {
            link.send(1, &iec104(100, 7, station, number));
            assert!(matches!(link.reader.events(), [Event::Perhaps { .. }]));
            assert_eq!(waiting(&link), ["c0:65535:100:0:9"]);
        }
        // This one does.
        link.send(1, &iec104(100, 7, 0xffff, 2));
        assert!(matches!(link.reader.events(), [Event::Answered { .. }]));
        assert_eq!(waiting(&link).len(), 0);
    }

    /// Its length can be wrong. Only the number of the next one shows it.
    #[test]
    fn after_an_unknown_iec_104_message_the_numbers_have_to_go_on() {
        for (number, state) in [(1, None), (3, Some("not_iec104"))] {
            let mut link = Link::of(Some(Wire::Iec104));
            link.send(0, &iec104(200, 6, 1, 0));
            link.send(0, &iec104(45, 6, 1, number));
            assert_eq!(link.state().err(), state);
        }
        // The number after the last one is 0. A saved one that nobody can send is damaged.
        let mut link = Link::of(Some(Wire::Iec104));
        let mut last = iec104(200, 6, 1, 0);
        last[2..4].copy_from_slice(&[0xfe, 0xff]);
        link.send(0, &last);
        let mut saved = Encoder::default();
        link.reader.save(&mut saved).unwrap();
        let number = |high| [1, 0xff, high, 0, 0];
        let at = saved.0.windows(5).position(|five| five == number(0x7f));
        let at = at.unwrap();
        let load = |bytes: &[u8]| Continuity::load(&mut Decoder::new(bytes));
        link.reader = load(&saved.0).unwrap();
        link.send(0, &iec104(45, 6, 1, 0));
        assert!(link.state().is_ok());
        saved.0[at..at + 5].copy_from_slice(&number(0x80));
        assert!(load(&saved.0).is_err());
    }

    #[test]
    fn the_first_bytes_tell_the_protocol_on_another_port() {
        for (first, protocol) in [
            (dnp3(0, 10, 0xc3, 1), Some(ProtocolId::Dnp3)),
            (control(0x07).to_vec(), Some(ProtocolId::Iec104)),
            // They do not say which side is the server.
            (vec![0, 1, 0, 0, 0, 6, 1, 3, 0, 9, 0, 1], None),
            (b"GET / HTTP/1.1".to_vec(), None),
        ] {
            let mut link = Link::of(None);
            link.send(0, &first);
            assert_eq!(link.reader.protocol(), protocol);
            assert_eq!(link.state().is_ok(), protocol.is_some());
        }
    }

    /// One byte can have eight points, and each of them has a row.
    #[test]
    fn many_values_in_few_bytes_count_like_more_bytes() {
        let packed = |points: u8| {
            let head = [0xc0, 129, 0, 0, 1, 1, 0, 0, points - 1];
            let values = vec![0x55; usize::from(points).div_ceil(8)];
            frames(1, 10, &[&head[..], &values].concat(), 200).concat()
        };
        let weight = |wire, bytes: &[u8]| {
            let mut link = Link::of(Some(wire));
            link.send(1, bytes);
            link.reader.weight()
        };
        let [few, many] = [8, 128].map(|points| weight(Wire::Dnp3, &packed(points)));
        assert_eq!(many - few, DNP3_VALUE * 120);
        let mut bits = iec104(1, 20, 1, 0);
        for count in [1, 100] {
            bits[7] = 0x80 | count;
            bits[1] = 13 + count;
            bits.resize(usize::from(bits[1]) + 2, 1);
            assert_eq!(weight(Wire::Iec104, &bits), IEC104_VALUE * u64::from(count));
        }
        assert_eq!(weight(Wire::Iec104, &control(0x43)), 0);
    }

    #[test]
    fn a_segment_shows_whether_a_message_began_before_it() {
        let long = frames(1, 10, &[0xc0; 30], 12);
        let second = frames(1, 10, &[0x40, 129, 0, 0], 100).concat();
        for (segment, inside) in [
            (&[][..], false),
            (&dnp3(0, 10, 0xc3, 1), false),
            (&long[0], false),
            (&long[1], true),
            (&second, true),
            // The status of the link has no message.
            (&link_frame(0x0b, 1, 10, &[]), false),
            (&iec104(45, 6, 1, 0), false),
            (&iec104(45, 6, 1, 0)[6..], true),
            (&control(0x43)[1..], true),
            (&[0, 1, 0, 0, 0, 6, 1, 3], false),
            (&[0, 0, 0, 6, 1, 3], true),
            // No message is so short.
            (&[0, 1, 0, 0, 0, 1, 1, 3], true),
        ] {
            assert_eq!(goes_on(segment, None), inside, "{segment:?}");
        }
        // The ends of two IEC 104 messages, each before a whole one.
        let next = iec104(45, 6, 1, 1);
        for end in [&[0, 2, 0, 0, 0][..], &[1, 0, 0, 0, 0, 0x15]] {
            let segment = [end, &next].concat();
            assert!(goes_on(&segment, None) && goes_on(&segment, Some(ProtocolId::Iec104)));
            assert!(!goes_on(&segment, Some(ProtocolId::Modbus)));
        }
        // The port says what else the bytes cannot be.
        let poll = [0x68, 1, 0, 0, 0, 6, 1, 3, 0, 9, 0, 1];
        for (protocol, inside) in [
            (ProtocolId::Modbus, false),
            (ProtocolId::Iec104, true),
            (ProtocolId::Dnp3, true),
        ] {
            assert_eq!(goes_on(&poll, Some(protocol)), inside);
        }
        assert!(goes_on(&poll[1..], Some(ProtocolId::Modbus)));
        assert!(goes_on(&dnp3(0, 10, 0xc3, 1), Some(ProtocolId::Iec104)));
        assert_eq!(Continuity::new(None).weight(), 0);
    }

    /// The byte 0x68 inside a value is not the start of a message.
    #[test]
    fn a_start_byte_alone_does_not_begin_an_iec104_message() {
        let own = |segment: &[u8]| !goes_on(segment, Some(ProtocolId::Iec104));
        let report = iec104(13, 3, 1, 5);
        let acknowledges = [0x68, 4, 1, 0, 8, 0];
        for begins in [
            // Whole ones, several in one packet, and the first bytes of one.
            [&report[..], &acknowledges, &control(0x0b), &report].concat(),
            report[..6].to_vec(),
            report[..9].to_vec(),
            [&report[..], &report[..1]].concat(),
            [&report[..], &report[..7]].concat(),
        ] {
            assert!(own(&begins), "{begins:?}");
        }
        let changed = |message: &[u8], at: usize, byte| {
            let mut message = message.to_vec();
            message[at] = byte;
            message
        };
        for inside in [
            // The end of a value, its quality, and perhaps the next message.
            vec![0x68, 0x41, 0, 0x68, 14, 2, 0, 0, 0, 13, 1, 3, 0, 1, 0, 7],
            vec![0x68, 14, 0],
            vec![0x68, 0x41, 0x10, 0x68, 14, 2, 0],
            [&report[..], &[0x41]].concat(),
            // A length, type, count and cause that no message has.
            changed(&report, 1, 3),
            changed(&report, 1, 254),
            changed(&report, 6, 0),
            changed(&report, 7, 0x80),
            changed(&report, 8, 0x40),
            // Control fields.
            changed(&report, 4, 1),
            changed(&acknowledges, 1, 5),
            changed(&acknowledges, 3, 1),
            changed(&acknowledges, 4, 9),
            changed(&control(0x43), 1, 14),
            changed(&control(0x43), 5, 1),
        ] {
            assert!(!own(&inside), "{inside:?}");
        }
    }
}
