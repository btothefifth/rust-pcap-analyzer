//! A [`Continuity`] in bytes, so that a later run can go on where this one stopped. It is then
//! the same as one that read every packet itself.
//!
//! Such bytes are a shortcut and never evidence. Whoever keeps them can lose them at any time and
//! read the packets again. A reader refuses those that no [`Continuity`] can have.
//!
//! What is saved names every field, so that a new one cannot be forgotten.
use super::{
    proof::{Gone, Hidden, Hole, GROUPS},
    Carrier, Continuity, Early, Key, Message, Open, Purpose, Segment, Side, Wire, CUT, INSIDE,
    LOST, MESSAGE, NO_ROLES, OPEN_AT_ONCE, RECENT, RESTART, SEVERED, WAITING,
};
use crate::{dnp3, modbus, Framing};
use pcap_evidence_core::{
    codec::{self, Dialect},
    Error, ErrorCode, Result,
};
use std::collections::{BTreeMap, VecDeque};

/// Error fields of a saved state.
pub struct State;
impl Dialect for State {
    const BLOB: &'static str = "planner_state";
    const OFFSET: &'static str = "planner_state";
    const RECORD: &'static str = "planner_state";
    const BOOLEAN: &'static str = "planner_state";
    const TEXT: &'static str = "planner_state";
    fn malformed(field: &'static str, offset: usize, detail: &'static str) -> Error {
        Error::new(ErrorCode::InvalidIndex, offset as u64, field, detail)
    }
}
pub type Encoder = codec::Encoder<State>;
pub type Decoder<'a> = codec::Decoder<'a, State>;

/// What a state says that no run can have saved.
pub fn malformed(detail: &'static str) -> Error {
    State::malformed(State::RECORD, 0, detail)
}

/// Every reason that a plan can give. A state has the number of one, counted from 1.
const REASONS: [&str; 22] = [
    LOST,
    CUT,
    RESTART,
    "bytes_after_the_end",
    "bytes_out_of_order",
    "conflicting_capture_bytes",
    SEVERED,
    "copy_of_older_bytes",
    INSIDE,
    "message_too_long",
    "not_dnp3",
    "not_iec104",
    "not_modbus",
    "packet_not_readable",
    "request_not_readable",
    "reset_with_data",
    "response_before_its_request",
    "response_without_acknowledgement",
    "response_without_request",
    NO_ROLES,
    "start_not_captured",
    "too_many_open_requests",
];

/// A reason, or 0 without one.
pub fn save_reason(out: &mut Encoder, reason: Option<&'static str>) -> Result<()> {
    let number = match reason {
        None => 0,
        Some(reason) => {
            let at = REASONS.iter().position(|known| *known == reason);
            at.ok_or_else(|| malformed("unknown reason"))? + 1
        }
    };
    out.u8(number as u8);
    Ok(())
}

pub fn load_reason(from: &mut Decoder<'_>) -> Result<Option<&'static str>> {
    match usize::from(from.u8()?) {
        0 => Ok(None),
        number => match REASONS.get(number - 1) {
            Some(reason) => Ok(Some(reason)),
            None => Err(malformed("unknown reason")),
        },
    }
}

/// A number of packets, or of something of which each packet has at most a few. No recording has
/// more than this, and one more never overflows.
pub fn load_total(from: &mut Decoder<'_>) -> Result<u64> {
    match from.u64()? {
        total if total >> 48 == 0 => Ok(total),
        _ => Err(malformed("too many packets")),
    }
}

/// How many items follow. Each one takes at least a byte, so a wrong number ends the reading.
pub fn save_count(out: &mut Encoder, count: usize) -> Result<()> {
    out.u32(u32::try_from(count).map_err(|_| Error::limit(State::BLOB))?);
    Ok(())
}

pub fn save_key(out: &mut Encoder, key: &Key) {
    match *key {
        Key::Modbus(modbus::pairing::Key {
            unit,
            transaction,
            function,
        }) => {
            out.u8(0);
            out.u8(unit);
            out.u16(transaction);
            out.u8(function);
        }
        Key::Dnp3(dnp3::pairing::Key {
            controller,
            outstation,
            sequence,
        }) => {
            out.u8(1);
            out.u16(controller);
            out.u16(outstation);
            out.u8(sequence);
        }
        Key::Link { pair, asker } => {
            out.u8(2);
            out.u8(pair);
            out.u8(asker);
        }
        Key::Command {
            asker,
            station,
            type_id,
            originator,
            object,
            purpose,
        } => {
            out.u8(3);
            out.u8(asker);
            out.u16(station);
            out.u8(type_id);
            out.u8(originator);
            out.option_u32(object);
            out.u8(purpose.number());
        }
    }
}

pub fn load_key(from: &mut Decoder<'_>) -> Result<Key> {
    Ok(match from.u8()? {
        0 => Key::Modbus(modbus::pairing::Key {
            unit: from.u8()?,
            transaction: from.u16()?,
            function: from.u8()?,
        }),
        1 => Key::Dnp3(dnp3::pairing::Key {
            controller: from.u16()?,
            outstation: from.u16()?,
            sequence: from.u8()?,
        }),
        2 => Key::Link {
            pair: from.u8()?,
            asker: from.boolean()?.into(),
        },
        3 => Key::Command {
            asker: from.boolean()?.into(),
            station: from.u16()?,
            type_id: from.u8()?,
            originator: from.u8()?,
            object: from.option_u32()?,
            purpose: Purpose::numbered(from.u8()?).ok_or_else(|| malformed("unknown purpose"))?,
        },
        _ => return Err(malformed("unknown kind of request")),
    })
}

fn save_wire(out: &mut Encoder, wire: Option<Wire>) {
    out.u8(match wire {
        None => 0,
        Some(Wire::Modbus { server }) => 1 + server as u8,
        Some(Wire::Dnp3) => 3,
        Some(Wire::Iec104) => 4,
    });
}

fn load_wire(from: &mut Decoder<'_>) -> Result<Option<Wire>> {
    Ok(Some(match from.u8()? {
        0 => return Ok(None),
        1 => Wire::Modbus { server: 0 },
        2 => Wire::Modbus { server: 1 },
        3 => Wire::Dnp3,
        4 => Wire::Iec104,
        _ => return Err(malformed("unknown protocol")),
    }))
}

/// A set or the keys of a map, which are in order.
pub fn load_keys<T>(
    from: &mut Decoder<'_>,
    mut value: impl FnMut(&mut Decoder<'_>) -> Result<T>,
) -> Result<BTreeMap<Key, T>> {
    let mut all = BTreeMap::new();
    for _ in 0..from.u32()? {
        let key = load_key(from)?;
        if all.last_key_value().is_some_and(|(last, _)| *last >= key) {
            return Err(malformed("identifiers out of order"));
        }
        all.insert(key, value(from)?);
    }
    Ok(all)
}

impl Message {
    fn save(&self, out: &mut Encoder) -> Result<()> {
        let Self {
            at,
            had,
            form,
            partner,
        } = self;
        out.u32(*at);
        out.option_u32(*had);
        partner.iter().for_each(|size| out.u32(*size));
        out.bytes(form)
    }

    fn load(from: &mut Decoder<'_>) -> Result<Self> {
        Ok(Self {
            at: from.u32()?,
            had: from.option_u32()?,
            partner: match [from.u32()?, from.u32()?] {
                [least, most] if least <= most => [least, most],
                _ => return Err(malformed("no length of a message")),
            },
            form: from.bytes(MESSAGE)?.to_vec(),
        })
    }
}

impl Open {
    fn save(&self, out: &mut Encoder) -> Result<()> {
        let Self {
            requests,
            responses,
        } = self;
        save_count(out, requests.len())?;
        requests.iter().try_for_each(|one| one.save(out))?;
        save_count(out, responses.len())?;
        responses.iter().try_for_each(|one| one.save(out))
    }

    fn load(from: &mut Decoder<'_>) -> Result<Self> {
        let mut all = |most: usize| {
            let count = from.u32()? as usize;
            if count > most {
                return Err(malformed("too many messages"));
            }
            (0..count).map(|_| Message::load(from)).collect()
        };
        let requests: VecDeque<_> = all(OPEN_AT_ONCE)?;
        // One waits.
        let most = requests.len().checked_sub(1);
        let most = most.ok_or_else(|| malformed("no request"))?;
        let responses = all(most)?.into();
        Ok(Self {
            requests,
            responses,
        })
    }
}

impl Segment {
    fn save(&self, out: &mut Encoder) -> Result<()> {
        let Self {
            sequence,
            acknowledged,
            packet,
            bytes,
            doubted,
        } = self;
        out.u32(*sequence);
        out.option_u32(*acknowledged);
        out.u64(*packet);
        out.u8(u8::from(*doubted));
        out.bytes(bytes)
    }

    fn load(from: &mut Decoder<'_>) -> Result<Self> {
        Ok(Self {
            sequence: from.u32()?,
            acknowledged: from.option_u32()?,
            packet: from.u64()?,
            doubted: from.boolean()?,
            bytes: from.bytes(RECENT)?.to_vec(),
        })
    }
}

impl Side {
    fn save(&self, out: &mut Encoder) -> Result<()> {
        let Self {
            first,
            next,
            message,
            carriers,
            doubted,
            recent,
            ahead,
            got,
            fin,
            unknown,
            // Whoever loads this reads the message again.
            progress: _,
            numbers,
            asks,
            hides,
            hidden,
            hole,
            resumed,
            unseen,
        } = self;
        for number in [first, next, got, fin] {
            out.option_u32(*number);
        }
        out.u8(u8::from(*doubted));
        out.option_u32(unknown.map(u32::from));
        out.bytes(message)?;
        save_count(out, carriers.len())?;
        for carrier in carriers {
            out.u64(carrier.from as u64);
            out.option_u32(carrier.acknowledged);
            out.u64(carrier.packet);
        }
        out.bytes(&recent.iter().copied().collect::<Vec<_>>())?;
        save_count(out, ahead.len())?;
        ahead.iter().try_for_each(|segment| segment.save(out))?;
        numbers.iter().for_each(|number| out.u16(*number));
        for one in [asks, hides, resumed, unseen] {
            out.u8(u8::from(*one));
        }
        hidden.save(out);
        out.u8(u8::from(hole.is_some()));
        hole.iter().try_for_each(|hole| hole.save(out))
    }

    fn load(from: &mut Decoder<'_>) -> Result<Self> {
        let mut number = || from.option_u32();
        let [first, next, got, fin] = [number()?, number()?, number()?, number()?];
        let mut side = Self {
            first,
            next,
            got,
            doubted: from.boolean()?,
            fin,
            unknown: match from.option_u32()?.map(u16::try_from) {
                None => None,
                Some(Ok(number)) if number >> 15 == 0 => Some(number),
                Some(_) => return Err(malformed("no number of a message")),
            },
            message: from.bytes(MESSAGE + RECENT)?.to_vec(),
            carriers: Vec::new(),
            recent: VecDeque::new(),
            ahead: Vec::new(),
            ..Self::default()
        };
        for _ in 0..from.u32()? {
            let carrier = Carrier {
                from: load_total(from)? as usize,
                acknowledged: from.option_u32()?,
                packet: from.u64()?,
            };
            let before = side.carriers.last().map(|last| last.from);
            if before.map_or(carrier.from != 0, |before| carrier.from <= before) {
                return Err(malformed("packets out of order"));
            }
            side.carriers.push(carrier);
        }
        let last = side.carriers.last().map(|last| last.from);
        if last.map_or(!side.message.is_empty(), |last| last >= side.message.len()) {
            return Err(malformed("packets without bytes"));
        }
        side.recent = from.bytes(RECENT)?.iter().copied().collect();
        let ahead = from.u32()? as usize;
        if ahead > WAITING {
            return Err(malformed("too many segments"));
        }
        for _ in 0..ahead {
            side.ahead.push(Segment::load(from)?);
        }
        for number in &mut side.numbers {
            *number = number_of_15_bits(from.u16()?)?;
        }
        for one in [
            &mut side.asks,
            &mut side.hides,
            &mut side.resumed,
            &mut side.unseen,
        ] {
            *one = from.boolean()?;
        }
        side.hidden = Hidden::load(from)?;
        side.hole = match from.boolean()? {
            true => Some(Hole::load(from)?),
            false => None,
        };
        Ok(side)
    }
}

fn number_of_15_bits(number: u16) -> Result<u16> {
    match number >> 15 {
        0 => Ok(number),
        _ => Err(malformed("no number of a message")),
    }
}

impl Hidden {
    fn save(&self, out: &mut Encoder) {
        let Self { left, slack } = self;
        [left, slack].map(|size| out.u64(*size as u64));
    }

    fn load(from: &mut Decoder<'_>) -> Result<Self> {
        Ok(Self {
            left: load_total(from)? as usize,
            slack: load_total(from)? as usize,
        })
    }
}

impl Hole {
    fn save(&self, out: &mut Encoder) -> Result<()> {
        let Self {
            place,
            request,
            beyond,
            found,
            sure,
        } = self;
        place.iter().for_each(|n| out.u32(*n));
        out.u8(u8::from(*beyond));
        out.u8(u8::from(*sure));
        out.u16(*found);
        out.u8(u8::from(request.is_some()));
        request.iter().try_for_each(|(key, end, form)| {
            save_key(out, key);
            out.u32(*end);
            out.bytes(form)
        })
    }

    fn load(from: &mut Decoder<'_>) -> Result<Self> {
        Ok(Self {
            place: [from.u32()?, from.u32()?],
            beyond: from.boolean()?,
            sure: from.boolean()?,
            found: number_of_15_bits(from.u16()?)?,
            request: match from.boolean()? {
                false => None,
                true => Some((load_key(from)?, from.u32()?, from.bytes(MESSAGE)?.to_vec())),
            },
        })
    }
}

impl Gone {
    fn save(&self, out: &mut Encoder) -> Result<()> {
        let Self { bytes, to } = self;
        out.u64(*bytes as u64);
        save_count(out, to.len())?;
        for (key, last) in to {
            save_key(out, key);
            out.u32(*last);
        }
        Ok(())
    }

    fn load(from: &mut Decoder<'_>) -> Result<Self> {
        Ok(Self {
            bytes: match load_total(from)? as usize {
                0 => return Err(malformed("no missing bytes")),
                bytes => bytes,
            },
            to: load_keys(from, |from| from.u32())?,
        })
    }
}

impl Continuity {
    /// Everything that matters for the packets to come. What the last packet said is not there.
    pub fn save(&self, out: &mut Encoder) -> Result<()> {
        let Self {
            sides,
            wire,
            open,
            doubted,
            refusable,
            early,
            moved: _,
            events: _,
            packets,
            weight: _,
            broken,
            gone,
            proof,
        } = self;
        out.u64(*packets);
        save_wire(out, *wire);
        save_reason(out, *broken)?;
        sides.iter().try_for_each(|side| side.save(out))?;
        save_count(out, open.len())?;
        for (key, open) in open {
            save_key(out, key);
            open.save(out)?;
        }
        for keys in [doubted, refusable] {
            save_count(out, keys.len())?;
            keys.iter().for_each(|key| save_key(out, key));
        }
        save_count(out, early.len())?;
        for Early {
            from,
            place,
            keys,
            sure,
            hides,
            message,
        } in early
        {
            out.u8(*from as u8);
            out.u8(u8::from(*sure));
            out.u8(u8::from(*hides));
            place.iter().for_each(|n| out.u32(*n));
            message.save(out)?;
            save_count(out, keys.len())?;
            keys.iter().for_each(|key| save_key(out, key));
        }
        save_count(out, gone.len())?;
        gone.iter().try_for_each(|gone| gone.save(out))?;
        out.u8(u8::from(proof.is_some()));
        proof.iter().try_for_each(|proof| proof.save(out))
    }

    pub fn load(from: &mut Decoder<'_>) -> Result<Self> {
        let mut state = Self::load_one(from)?;
        if from.boolean()? {
            let proof = Self::load_one(from)?;
            // It explains a loss, and has none of its own.
            if state.broken.is_none() || proof.broken.is_some() || from.boolean()? {
                return Err(malformed("a proof of nothing"));
            }
            state.proof = Some(Box::new(proof));
        }
        Ok(state)
    }

    /// Without its [`Continuity::proof`].
    fn load_one(from: &mut Decoder<'_>) -> Result<Self> {
        let mut state = Self {
            packets: load_total(from)?,
            wire: load_wire(from)?,
            broken: load_reason(from)?,
            sides: [Side::load(from)?, Side::load(from)?],
            ..Self::new(None)
        };
        state.open = load_keys(from, Open::load)?;
        for keys in [&mut state.doubted, &mut state.refusable] {
            *keys = load_keys(from, |_| Ok(()))?.into_keys().collect();
        }
        for _ in 0..from.u32()? {
            let mut early = Early {
                from: from.boolean()?.into(),
                sure: from.boolean()?,
                hides: from.boolean()?,
                place: [from.u32()?, from.u32()?],
                message: Message::load(from)?,
                keys: Vec::new(),
            };
            for _ in 0..from.u32()? {
                early.keys.push(load_key(from)?);
            }
            state.early.push(early);
        }
        let gone = from.u32()? as usize;
        if gone > GROUPS {
            return Err(malformed("too many groups of responses"));
        }
        for _ in 0..gone {
            state.gone.push(Gone::load(from)?);
        }
        for side in state
            .sides
            .iter_mut()
            .filter(|side| !side.message.is_empty())
        {
            let framing = state
                .wire
                .map(|wire| wire.frame(&side.message, &mut side.progress));
            if !matches!(framing, Some(Framing::NeedMore { .. })) {
                return Err(malformed("bytes of no unfinished message"));
            }
            // What is complete in there has been read before.
            side.progress.complete.clear();
        }
        Ok(state)
    }
}
