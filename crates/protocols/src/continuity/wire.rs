//! What [`super::Continuity`] has to know of a protocol: where a message ends, and what it says
//! about the exchanges of the connection.
use crate::dnp3::{self, link, probe::Dnp3Probe, FunctionCode, MessageClass};
use crate::iec104::{self, probe::Iec104Probe, ApduFramer, Control};
use crate::modbus::{mbap, pairing::Key as ModbusKey, probe::ModbusProbe, transaction_prefix};
use crate::provenance::{EvidenceBytes, PacketId};
use crate::report;
use crate::tcp::{StreamChunk, StreamResult};
use crate::{Framer, Framing, Limits, Probe, ProbeInput, ProbeResult, ProbeTransport, ProtocolId};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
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
    /// An IEC 104 command to do something, or to `stop` that.
    Command {
        asker: u8,
        station: u16,
        type_id: u8,
        originator: u8,
        object: Option<u32>,
        stop: bool,
    },
}

/// What a message is for the exchanges.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Said {
    Asks(Key),
    /// It answers one request with one of these identifiers.
    Answers(Vec<Key>),
    /// It can be an answer to such a request, but nobody can read it.
    Perhaps(Key),
}

/// The messages of some bytes that no message crosses.
#[derive(Debug, Default)]
pub struct Unit {
    /// By the place of the first byte of each message.
    pub said: Vec<(usize, Said)>,
    /// How many bytes of payload would give as much to decode as the values in it.
    pub weight: u64,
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
                stop,
            } => {
                let kind = if *stop { 's' } else { 'c' };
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
            'c' | 's' => Self::Command {
                asker: side(next(fields.next())?)?,
                station: next(fields.next())?,
                type_id: next(fields.next())?,
                originator: next(fields.next())?,
                object: fields.next().map(|n| next(Some(n))).transpose()?,
                stop: kind == 's',
            },
            _ => return Err(()),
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
                stop,
            } if station != iec104::pairing::EVERY_STATION => Some(Self::Command {
                asker,
                station: iec104::pairing::EVERY_STATION,
                type_id,
                originator,
                object,
                stop,
            }),
            _ => None,
        }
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

    /// Where the first messages end, so that none goes on after that place.
    pub(super) fn frame(self, bytes: &[u8]) -> Framing<&'static str> {
        let framing = match self {
            Self::Modbus { .. } => return named(mbap::frame(bytes), "not_modbus"),
            Self::Iec104 => return named(ApduFramer.frame(bytes), NOT_IEC104),
            Self::Dnp3 => dnp3_messages(bytes),
        };
        named(framing, NOT_DNP3)
    }

    /// What a [`Framing::Unit`] of `direction` says. `unknown` is the number of the last IEC 104
    /// message of this direction, if nobody could read that one.
    pub(super) fn read(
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
                let key = Key::Modbus(key);
                let said = if direction == server {
                    Said::Answers(vec![key])
                } else {
                    Said::Asks(key)
                };
                Ok(Unit {
                    said: vec![(0, said)],
                    weight: 0,
                })
            }
            Self::Dnp3 => dnp3_unit(bytes),
            Self::Iec104 => iec104_unit(bytes, direction, unknown),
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
/// belongs to.
pub fn contested<'a>(open: &BTreeSet<Key>, keys: impl IntoIterator<Item = &'a Key>) -> bool {
    let to_all = |key: &Key| key.to_all().is_some_and(|key| open.contains(&key));
    keys.into_iter()
        .any(|key| open.contains(key) || to_all(key))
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

/// The frames up to a place where no message is half done. Several stations can take turns.
fn dnp3_messages(bytes: &[u8]) -> Framing<link::LinkDefect> {
    let mut at = 0;
    let mut fragments = BTreeMap::new();
    let mut messages = BTreeSet::new();
    loop {
        let frame = &bytes[at..];
        let length = match link::LinkFramer.frame(frame) {
            Framing::Unit { length } => length,
            Framing::NeedMore { minimum_total } => {
                return Framing::NeedMore {
                    minimum_total: at + minimum_total,
                }
            }
            Framing::Invalid(defect) => return Framing::Invalid(defect),
        };
        let ends: [u8; 4] = [frame[4], frame[5], frame[6], frame[7]];
        // The first block has the transport header and the first bytes of the fragment.
        let data = usize::from(frame[2]) - 5;
        if let Some(transport) = (data > 0).then(|| frame[10]) {
            if transport & 0x40 != 0 {
                let byte = |i: usize| if data > i { frame[10 + i] } else { 0 };
                fragments.insert(ends, [byte(1), byte(2)]);
            }
            if transport & 0x80 != 0 {
                if let Some(head) = fragments.remove(&ends) {
                    if head[0] & 0x40 != 0 {
                        messages.remove(&(ends, class(&head)));
                    } else {
                        messages.insert((ends, class(&head)));
                    }
                }
            }
        }
        at += length;
        if fragments.is_empty() && messages.is_empty() {
            return Framing::Unit { length: at };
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
            MessageClass::Request => Some(Said::Asks(key(from, to))),
            MessageClass::Response if message.complete() => {
                Some(Said::Answers(vec![key(to, from)]))
            }
            MessageClass::Response => Some(Said::Perhaps(key(to, from))),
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
            MessageClass::Unknown if message.function() < 0x80 => Some(Said::Asks(key(from, to))),
            MessageClass::Unknown => Some(Said::Perhaps(key(to, from))),
        };
        let result = &decoded;
        let place = dnp3::pairing::MessageAt { result, index }.place();
        let place = usize::try_from(place.ok_or(NOT_DNP3)?.start).map_err(|_| NOT_DNP3)?;
        unit.said.extend(said.map(|said| (place, said)));
        let values = dnp3::objects::decode(
            message.objects(),
            dnp3::objects::Context::from_function(message.function()),
            report::Limits::default(),
        );
        let values = values.map_or(0, |report| report.records().len());
        unit.weight += DNP3_VALUE * values as u64;
    }
    unit.said.sort_by_key(|(place, _)| *place);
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
    Ok(Unit {
        said: iec104_says(&message, direction)
            .map(|said| (0, said))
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
        let link = |pair, asker| Key::Link { pair, asker };
        return Some(match function {
            0x07 => Said::Asks(link(0, own)),
            0x0b => Said::Answers(vec![link(0, other)]),
            0x13 => Said::Asks(link(1, own)),
            0x23 => Said::Answers(vec![link(1, other)]),
            0x43 => Said::Asks(link(2, own)),
            0x83 => Said::Answers(vec![link(2, other)]),
            _ => return None,
        });
    }
    let asdu = message.asdu()?;
    let command = |asker, stop| Key::Command {
        asker,
        station: asdu.common_address,
        type_id: asdu.type_id,
        originator: asdu.originator,
        object: asdu.first_ioa,
        stop,
    };
    let answers = |stops: &[bool]| {
        let to = stops.iter().map(|stop| command(other, *stop));
        let all = to.flat_map(|key| [Some(key), key.to_all()]);
        Some(Said::Answers(all.flatten().collect()))
    };
    match asdu.cause {
        6 => Some(Said::Asks(command(own, false))),
        8 => Some(Said::Asks(command(own, true))),
        7 => answers(&[false]),
        9 => answers(&[true]),
        // A refusal does not say of what.
        44..=47 => answers(&[false, true]),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
        for text in ["3:1:3", "d1:10:15", "u2:0", "c0:1:45:0:9", "s1:65535:200:7"] {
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
        // Two fragments, of which the first one has two frames.
        let first = [0x83, 129, 0, 0, 30, 2, 0, 0, 0, 1, 7, 0];
        let second = [0x44, 129, 0, 0, 30, 2, 0, 1, 1, 1, 8, 0];
        let mut parts = frames(1, 10, &first, 7);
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
        // While one station sends its frames, another one takes a turn.
        let long = frames(1, 10, &first, 7);
        link.send(1, &long[0]);
        link.send(1, &dnp3(1, 11, 0xc0, 129));
        assert_eq!(link.state(), Err("inside_a_message"));
    }

    /// What waits for the last fragment of one message has its own place and its own packet.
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
        link.send(1, &dnp3(1, 10, 0xc1, 129));
        assert_eq!(link.reader.events(), []);
        link.send(1, &long[1]);
        let answered = |station: u16, acknowledged| Event::Answered {
            key: key(&format!("d1:{station}:1")),
            acknowledged,
        };
        let expected = [answered(11, before), answered(10, between)];
        assert_eq!(link.reader.events(), expected);
        // Requests in one unit also have a place each.
        let long = frames(0, 11, &[0xc2, 1, 60, 2, 6, 60, 3, 6], 5);
        let start = sent(&link);
        link.send(
            0,
            &[long[0].clone(), dnp3(0, 10, 0xc2, 1)[..9].to_vec()].concat(),
        );
        link.send(0, &dnp3(0, 10, 0xc2, 1)[9..]);
        link.send(0, &long[1]);
        let asked = |station: u16, sequence| Event::Asked {
            key: key(&format!("d1:{station}:2")),
            sequence,
            packet: 9,
        };
        let expected = [asked(11, start), asked(10, start + long[0].len() as u32)];
        assert_eq!(link.reader.events(), expected);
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
        // An answer that its station begins again, and only then sends whole.
        link.send(1, &dnp3(1, 10, 0x83, 129));
        assert_eq!(link.reader.events(), []);
        link.send(1, &dnp3(1, 10, 0xc3, 129));
        let events = link.reader.events();
        assert!(matches!(
            events,
            [Event::Perhaps { .. }, Event::Answered { .. }]
        ));
        assert_eq!(waiting(&link), Vec::<String>::new());
        // A function that nobody knows asks as well.
        link.send(0, &dnp3(0, 10, 0xc4, 0x70));
        assert_eq!(waiting(&link), ["d1:10:4"]);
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
        // A refusal can belong to either. The next answers are then not certain.
        link.send(1, &iec104(45, 45, 1, 0));
        assert_eq!(link.reader.events().len(), 2);
        assert_eq!(waiting(&link).len(), 2);
        link.send(1, &iec104(45, 7, 1, 1));
        assert_eq!(waiting(&link), ["s0:1:45:0:9"]);
        link.send(1, &iec104(45, 45, 1, 2));
        assert_eq!(waiting(&link), Vec::<String>::new());
        link.send(0, &iec104(45, 8, 1, 2));
        link.send(1, &iec104(45, 9, 1, 3));
        assert_eq!(waiting(&link), Vec::<String>::new());
        // Reports ask nothing.
        link.send(1, &iec104(13, 3, 1, 4));
        assert_eq!(waiting(&link), Vec::<String>::new());
        assert!(link.state().is_ok());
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
