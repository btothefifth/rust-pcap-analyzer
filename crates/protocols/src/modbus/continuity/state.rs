//! A [`Continuity`] in bytes, so that a later run can go on where this one stopped. It is then
//! the same as one that read every packet itself.
//!
//! Such bytes are a shortcut and never evidence. Whoever keeps them can lose them at any time and
//! read the packets again. A reader refuses those that no [`Continuity`] can have.
//!
//! What is saved names every field, so that a new one cannot be forgotten.
use super::{Continuity, Early, Segment, Side, CUT, LOST, RECENT, RESTART, WAITING};
use crate::modbus::pairing::Key;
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
const REASONS: [&str; 18] = [
    LOST,
    CUT,
    RESTART,
    "bytes_after_the_end",
    "bytes_out_of_order",
    "conflicting_capture_bytes",
    "copy_of_older_bytes",
    "inside_a_message",
    "not_modbus",
    "packet_not_readable",
    "request_not_readable",
    "reset_with_data",
    "response_before_its_request",
    "response_without_acknowledgement",
    "response_without_request",
    "role_unknown",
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
    out.u8(key.unit);
    out.u16(key.transaction);
    out.u8(key.function);
}

pub fn load_key(from: &mut Decoder<'_>) -> Result<Key> {
    Ok(Key {
        unit: from.u8()?,
        transaction: from.u16()?,
        function: from.u8()?,
    })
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
            acknowledged,
            packet,
            doubted,
            recent,
            ahead,
            got,
            fin,
        } = self;
        for number in [first, next, acknowledged, got] {
            out.option_u32(*number);
        }
        out.u64(*packet);
        out.u8(u8::from(*doubted));
        out.u8(u8::from(*fin));
        out.bytes(message)?;
        out.bytes(&recent.iter().copied().collect::<Vec<_>>())?;
        save_count(out, ahead.len())?;
        ahead.iter().try_for_each(|segment| segment.save(out))
    }

    fn load(from: &mut Decoder<'_>) -> Result<Self> {
        let [first, next, acknowledged, got] = [
            from.option_u32()?,
            from.option_u32()?,
            from.option_u32()?,
            from.option_u32()?,
        ];
        let mut side = Self {
            first,
            next,
            acknowledged,
            got,
            packet: from.u64()?,
            doubted: from.boolean()?,
            fin: from.boolean()?,
            message: from.bytes(RECENT)?.to_vec(),
            recent: from.bytes(RECENT)?.iter().copied().collect(),
            ahead: Vec::new(),
        };
        let ahead = from.u32()? as usize;
        if ahead > WAITING {
            return Err(malformed("too many segments"));
        }
        for _ in 0..ahead {
            side.ahead.push(Segment::load(from)?);
        }
        Ok(side)
    }
}

impl Continuity {
    /// Everything that matters for the packets to come. What the last packet said is not there.
    pub fn save(&self, out: &mut Encoder) -> Result<()> {
        let Self {
            sides,
            server,
            open,
            doubted,
            early,
            moved: _,
            events: _,
            packets,
            broken,
        } = self;
        out.u64(*packets);
        out.u8(*server as u8);
        save_reason(out, *broken)?;
        sides.iter().try_for_each(|side| side.save(out))?;
        save_count(out, open.len())?;
        for (key, sequences) in open {
            save_key(out, key);
            save_count(out, sequences.len())?;
            sequences.iter().for_each(|sequence| out.u32(*sequence));
        }
        save_count(out, doubted.len())?;
        doubted.iter().for_each(|key| save_key(out, key));
        save_count(out, early.len())?;
        for Early { key, acknowledged } in early {
            save_key(out, key);
            out.u32(*acknowledged);
        }
        Ok(())
    }

    pub fn load(from: &mut Decoder<'_>) -> Result<Self> {
        let mut state = Self {
            packets: load_total(from)?,
            server: usize::from(from.boolean()?),
            broken: load_reason(from)?,
            sides: [Side::load(from)?, Side::load(from)?],
            ..Self::new(None)
        };
        state.open = load_keys(from, |from| {
            let mut sequences = VecDeque::new();
            for _ in 0..from.u32()? {
                sequences.push_back(from.u32()?);
            }
            match sequences.is_empty() {
                true => Err(malformed("no request")),
                false => Ok(sequences),
            }
        })?;
        state.doubted = load_keys(from, |_| Ok(()))?.into_keys().collect();
        for _ in 0..from.u32()? {
            state.early.push_back(Early {
                key: load_key(from)?,
                acknowledged: from.u32()?,
            });
        }
        Ok(state)
    }
}
