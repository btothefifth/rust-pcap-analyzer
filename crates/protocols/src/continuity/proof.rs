//! Certain again after a loss, only by proof.
//!
//! After a loss a request that nobody saw can wait for its response, and any later response with
//! the same identifiers can be the one to it. A device that is one response behind gives good
//! pairs for as long as it likes. So good pairs prove nothing. What proves something is to count
//! what the missing bytes can hold.
//!
//! [`Continuity::suppose`] keeps what was known at the loss, and [`Continuity::prove`] reads on
//! from there with the rules of a connection without a loss. Where bytes are missing it goes on
//! at the next message, and notes what it skipped:
//!
//! - **Requests** ([`Hidden`]). A response to which no known request belongs is to a missing one,
//!   and says how long that is. Once the missing requests fill the missing bytes, there is no
//!   other one.
//! - **Responses** ([`Gone`]). All requests are known then. If all but one of the responses that
//!   the missing bytes can hold are too short to fill them, each request that waited has its
//!   response there. Otherwise those requests go on waiting. That only leaves their own
//!   identifiers open, because one response too few came for them.
//! - **Where the bytes end** ([`Hole`]). A value in the middle of a message can look like the
//!   beginning of one. So the first message after the missing bytes has to belong to one of the
//!   other side, or the missing requests have to end there exactly.
//!
//! It assumes what is assumed without a loss as well: a request gets at most one response, and
//! nothing is a response without a request.
//!
//! The other two protocols say more about their messages. Each frame of DNP3 has a checksum. The
//! numbers of IEC 104 tell how many messages with data are missing. But their stations send
//! reports as well, so missing bytes never show that a request was answered in there.
#[cfg(doc)]
use super::Said;
use super::{
    after, Continuity, Early, Event, Key, Message, Open, Progress, Segment, Side, Wire, CUT, LOST,
    MESSAGE, NO_ROLES, WAITING,
};
use crate::{wire::TcpHeader, Framing};
use std::collections::{BTreeMap, BTreeSet};

/// The proof ends with these. Whatever the packets say then has no simple explanation.
const TOO_MANY: &str = "more_messages_than_missing_bytes";
const TOO_FEW: &str = "missing_bytes_without_messages";
/// The most bytes that may be missing. A connection that nobody saw begin has its numbers anywhere.
const MOST: u32 = 1 << 24;
/// How many groups of missing responses are kept to learn more about them.
pub(super) const GROUPS: usize = 8;
/// The shortest IEC 104 message with data.
const NUMBERED: u32 = 12;
/// How many of those a direction can have got before the capture shows them.
const EARLY: u16 = 1 << 10;

/// The requests of one direction that the capture can lack.
#[derive(Clone, Debug, Default)]
pub(super) struct Hidden {
    /// What no known request accounts for: bytes, and in IEC 104 messages.
    pub left: usize,
    /// How much more than its shortest form those can have that a response revealed.
    pub slack: usize,
}

/// Missing bytes of one direction, before which and after which messages are known.
#[derive(Clone, Debug)]
pub(super) struct Hole {
    /// The sequence numbers of the first one and after the last one.
    pub place: [u32; 2],
    /// The first request after them, by its last sequence number and [`Said::form`].
    pub request: Option<(Key, u32, Vec<u8>)>,
    /// Whether a response revealed a request that can lie after them.
    pub beyond: bool,
    /// The requests in there which a response revealed, before their number was known.
    pub found: u16,
    /// Whether the message after them has the numbers that it can have there.
    pub sure: bool,
}

/// Missing responses.
#[derive(Clone, Debug)]
pub(super) struct Gone {
    pub bytes: usize,
    /// The requests that can have their responses in there: by their identifiers, the sequence
    /// number after the last one.
    pub to: BTreeMap<Key, u32>,
}

impl Hole {
    fn len(&self) -> u32 {
        self.place[1].wrapping_sub(self.place[0])
    }
}

impl Wire {
    /// The shortest message that can be a request, in what [`Hidden::left`] counts.
    fn least(self) -> usize {
        match self {
            Self::Modbus { .. } => 8,
            Self::Dnp3 => 15,
            Self::Iec104 => 1,
        }
    }
}

impl Side {
    /// Account for the missing requests that a response revealed, or for none.
    fn reveal(&mut self, wire: Wire, partner: [u32; 2]) -> Result<(), &'static str> {
        let [least, most] = partner.map(|n| n as usize);
        let hidden = &mut self.hidden;
        hidden.left = hidden.left.checked_sub(least).ok_or(TOO_MANY)?;
        hidden.slack = (hidden.slack + most - least).min(MOST as usize);
        self.fill_up(wire)
    }

    /// Nothing is hidden any more if no message fits into what is left.
    fn fill_up(&mut self, wire: Wire) -> Result<(), &'static str> {
        let hidden = &mut self.hidden;
        if hidden.left >= wire.least() {
            return Ok(());
        }
        // Only DNP3 has shorter messages, which are no requests.
        if matches!(wire, Wire::Modbus { .. }) && hidden.left > hidden.slack {
            return Err(TOO_FEW);
        }
        *hidden = Hidden::default();
        // All of them lie before the message after the hole, so that is where it ends.
        if matches!(wire, Wire::Modbus { .. }) {
            self.hole = self.hole.take().filter(|hole| hole.beyond);
        }
        Ok(())
    }

    /// Whether the segments after a hole have a whole message that begins at `sequence`.
    fn has_message(&self, wire: Wire, sequence: u32) -> bool {
        let mut bytes = Vec::new();
        loop {
            let next = sequence.wrapping_add(bytes.len() as u32);
            let more = |s: &&Segment| !after(s.sequence, next) && after(s.end(), next);
            let Some(segment) = self.ahead.iter().find(more) else {
                return false;
            };
            bytes.extend_from_slice(&segment.bytes[next.wrapping_sub(segment.sequence) as usize..]);
            if wire.begins(&bytes) {
                return true;
            }
            let framing = wire.frame(&bytes, &mut Progress::default());
            if !matches!(framing, Framing::NeedMore { .. }) || bytes.len() > MESSAGE {
                return false;
            }
        }
    }

    /// So many IEC 104 messages with data are missing.
    fn number(&mut self, missing: u16) -> Result<(), &'static str> {
        let Some(hole) = self.hole.take() else {
            return Ok(());
        };
        if u32::from(missing) * NUMBERED > hole.len() || hole.found > missing {
            return Err(TOO_MANY);
        }
        self.numbers[0] = (self.numbers[0] + missing) & 0x7fff;
        self.hide(usize::from(missing - hole.found));
        Ok(())
    }

    /// This much of the capture's gap can be requests. Nobody will ever reveal those of a side
    /// that never asked.
    fn hide(&mut self, amount: usize) {
        if self.asks {
            self.hidden.left += amount;
        } else {
            self.hides |= amount > 0;
        }
    }
}

impl Continuity {
    /// Keep what is known before a loss.
    pub(super) fn suppose(&mut self) {
        if self.broken.is_none() && self.has_roles() {
            self.proof = Some(Box::new(self.clone()));
        }
    }

    /// Packets may be missing here, and only what comes next can show whether any is.
    pub(super) fn unsee(&mut self) {
        for side in self.proof.iter_mut().flat_map(|proof| &mut proof.sides) {
            side.unseen = true;
        }
    }

    /// Read a packet as if nothing were lost before it. If everything is explained then, that is
    /// what is known from here on.
    pub(super) fn prove(&mut self, at: usize, header: &TcpHeader, bytes: &[u8]) {
        let Some(mut proof) = self.proof.take() else {
            return;
        };
        if header.payload_len != Some(bytes.len()) {
            self.proof = Some(proof);
            return self.unsee();
        }
        proof.next();
        proof.packets = self.packets;
        if proof.go_on_after_loss(at, header, bytes).is_err() {
            return;
        }
        if !proof.is_complete() {
            self.proof = Some(proof);
            return;
        }
        let keys = |of: &Self| -> BTreeSet<Key> {
            of.waiting().chain(of.refusable.iter().copied()).collect()
        };
        proof.moved.clear();
        for key in &keys(self) | &keys(&proof) {
            let (before, now) = (self.open(&key), proof.open(&key));
            let more = std::iter::repeat_n((key, true), now.saturating_sub(before));
            let fewer = std::iter::repeat_n((key, false), before.saturating_sub(now));
            proof.moved.extend(more.chain(fewer));
        }
        proof.events = std::mem::take(&mut self.events);
        proof.events.push(Event::Regained);
        let doubted = proof.doubted.iter().map(|key| Event::Doubted(*key));
        let expected = proof.open.iter().map(|(key, open)| Event::Expected {
            key: *key,
            count: open.waiting(),
        });
        let known: Vec<_> = doubted.chain(expected).collect();
        proof.events.extend(known);
        proof.weight = self.weight;
        *self = *proof;
    }

    /// Whether nothing that is missing can matter for what comes.
    fn is_complete(&self) -> bool {
        let known = |side: &Side| side.hole.is_none() && !side.unseen && side.hidden.left == 0;
        self.sides.iter().all(known) && self.sequences().is_ok()
    }

    fn go_on_after_loss(
        &mut self,
        at: usize,
        header: &TcpHeader,
        bytes: &[u8],
    ) -> Result<(), &'static str> {
        // Its sender has sent nothing else before it.
        let side = &mut self.sides[at];
        side.unseen &= side.next != Some(header.sequence);
        loop {
            match self.read(at, header, bytes) {
                Err(LOST) if self.early.len() > WAITING => self.jump(1 - at)?,
                Err(LOST) => self.jump(at)?,
                Err(CUT) => return Err(CUT),
                other => return other,
            }
        }
    }

    /// Go on after missing bytes, at the first segment that begins with a message. The next ones can
    /// have the rest of it.
    fn jump(&mut self, at: usize) -> Result<(), &'static str> {
        let wire = self.wire.ok_or(NO_ROLES)?;
        let side = &mut self.sides[at];
        let next = side.next.ok_or(LOST)?;
        let later = side.ahead.iter().map(|segment| segment.sequence);
        let begins = later.filter(|at| after(*at, next) && side.has_message(wire, *at));
        let place = begins.map(|at| at.wrapping_sub(next));
        let end = next.wrapping_add(place.min().ok_or(LOST)?);
        side.ahead.retain(|segment| !after(end, segment.sequence));
        let mut hole = Hole {
            // Nobody has the rest of a message that has begun.
            place: [next.wrapping_sub(side.message.len() as u32), end],
            request: None,
            beyond: false,
            found: 0,
            sure: false,
        };
        if let Some(before) = side.hole.take() {
            hole.place[0] = before.place[0];
            hole.found = before.found;
            match wire {
                // Of its requests nobody knows which ones are real.
                Wire::Modbus { server } if at != server => return Err(LOST),
                // Nothing between the two belongs to a request.
                Wire::Modbus { .. } => self.early.retain(|early| early.from != at),
                _ => {}
            }
        }
        if hole.len() > MOST {
            return Err(LOST);
        }
        let side = &mut self.sides[at];
        *side = Side {
            next: Some(end),
            message: Vec::new(),
            carriers: Vec::new(),
            doubted: false,
            recent: Default::default(),
            unknown: None,
            progress: Default::default(),
            resumed: true,
            unseen: false,
            ..std::mem::take(side)
        };
        let bytes = hole.len() as usize;
        match wire {
            Wire::Modbus { server } => {
                side.hole = Some(hole);
                if at != server {
                    side.hidden.left += bytes;
                }
            }
            Wire::Dnp3 if bytes >= wire.least() => side.hide(bytes),
            Wire::Dnp3 => {}
            Wire::Iec104 => {
                side.hole = Some(hole);
                // Messages that control the link have no number.
                let asker = at as u8;
                (0..3).for_each(|pair| self.doubt(Key::Link { pair, asker }));
            }
        }
        self.fill(at, u64::MAX)
    }

    /// An IEC 104 message of `at` has these numbers: its own, if it carries data, and up to which
    /// one its sender has got the messages of the other side.
    pub(super) fn count(
        &mut self,
        at: usize,
        [own, got]: [Option<u16>; 2],
    ) -> Result<(), &'static str> {
        let sent = self.sides[1 - at].numbers[0];
        let side = &mut self.sides[at];
        if let Some(got) = got {
            let since = |number: u16| number.wrapping_sub(side.numbers[1]) & 0x7fff;
            let most = since(sent) + EARLY;
            if let Some(hole) = side.hole.as_mut().filter(|hole| !hole.sure) {
                hole.sure = true;
                if since(got) > most {
                    return Err(TOO_FEW);
                }
            }
            side.numbers[1] = got;
        }
        if let Some(own) = own {
            side.number(own.wrapping_sub(side.numbers[0]) & 0x7fff)?;
            side.numbers[0] = (own + 1) & 0x7fff;
        }
        self.found(at)
    }

    /// No other message with data fits into the hole.
    fn found(&mut self, at: usize) -> Result<(), &'static str> {
        let side = &mut self.sides[at];
        match &side.hole {
            Some(hole) if hole.sure && hole.len() / NUMBERED == u32::from(hole.found) => {
                side.number(hole.found)
            }
            _ => Ok(()),
        }
    }

    /// `at` sent a request.
    pub(super) fn ask(&mut self, at: usize, key: Key, form: &[u8], end: u32) {
        if self.broken.is_some() || matches!(key, Key::Link { .. }) {
            return;
        }
        let side = &mut self.sides[at];
        side.asks = true;
        // This is so since the loss, and no news of this packet.
        if side.hides && self.doubted.insert(key) {
            self.events.push(Event::Doubted(key));
        }
        if let Some(hole) = side.hole.as_mut().filter(|hole| hole.request.is_none()) {
            hole.request = Some((key, end, form.to_vec()));
        }
    }

    /// Whether a response is one more of the bytes that are missing before it, because nothing
    /// shows that they end there.
    pub(super) fn is_missing(&mut self, early: &Early) -> bool {
        let Some(wire @ Wire::Modbus { .. }) = self.wire else {
            return false;
        };
        if self.broken.is_some() {
            return false;
        }
        let ([key], at) = (&early.keys[..], early.message.at) else {
            return false;
        };
        let fits = |form: &[u8]| early.sure && wire.fits(form, &early.message.form);
        if let Some(hole) = &mut self.sides[early.from].hole {
            let open = self.open.get(key);
            let sent = open.map(|open| open.requests.iter().take(open.sent(at)));
            if !sent.is_some_and(|mut sent| sent.any(|request| fits(&request.form))) {
                hole.place[1] = early.place[1];
                return true;
            }
            hole.place[1] = early.place[0];
            let end = early.place[0];
            // Whoever had a response before sending a request did not get that to it.
            let to = self.open.iter().filter_map(|(key, open)| {
                let mut sent = open.requests.iter().take(open.sent(at)).rev();
                let last = sent.find(|m| m.had.is_none_or(|had| after(end, had)))?;
                Some((*key, last.at))
            });
            let gone = Gone {
                bytes: hole.len() as usize,
                to: to.collect(),
            };
            self.sides[early.from].hole = None;
            if self.gone.len() == GROUPS {
                self.gone.remove(0);
            }
            self.gone.push(gone);
        }
        let hole = &mut self.sides[1 - early.from].hole;
        let first = hole.as_ref().and_then(|hole| hole.request.as_ref());
        if first.is_some_and(|(own, end, form)| own == key && !after(*end, at) && fits(form)) {
            *hole = None;
        }
        false
    }

    /// Whether a response to which no known request belongs is to one that the capture lacks.
    pub(super) fn reveals(&mut self, early: &Early) -> Result<bool, &'static str> {
        let (Some(wire), None) = (self.wire, self.broken) else {
            return Ok(false);
        };
        let asker = 1 - early.from;
        let side = &mut self.sides[asker];
        if early.keys.iter().any(|key| matches!(key, Key::Link { .. })) {
            return Ok(false);
        }
        if let (Wire::Iec104, Some(hole)) = (wire, &mut side.hole) {
            hole.found += 1;
            side.asks = true;
            self.found(asker)?;
            return Ok(true);
        }
        if side.hidden.left < wire.least() {
            return Ok(false);
        }
        if let Some(hole) = &mut side.hole {
            hole.beyond |= after(early.message.at, hole.place[1]);
        }
        side.reveal(wire, early.message.partner)?;
        Ok(true)
    }

    /// Learn from every response that came which ones the missing bytes have to hold.
    pub(super) fn settle(&mut self) -> Result<(), &'static str> {
        let Some(wire @ Wire::Modbus { server }) = self.wire.filter(|_| !self.gone.is_empty())
        else {
            return Ok(());
        };
        if !self.doubted.is_empty() {
            // Any number of requests can wait for those.
            self.gone.clear();
            return Ok(());
        }
        let mut at = 0;
        while let Some(gone) = self.gone.get_mut(at) {
            // The longest response that each request can have.
            let mut sizes = Vec::new();
            gone.to.retain(|key, last| {
                let Some(open) = self.open.get(key) else {
                    return false;
                };
                let first = open.requests.iter().take(open.sent(*last));
                let mut own: Vec<_> = first.map(|m| m.partner[1] as usize).collect();
                own.sort_unstable_by(|a, b| b.cmp(a));
                own.truncate(open.waiting());
                sizes.extend(&own);
                !own.is_empty()
            });
            // So can those that the capture lacks.
            let hidden = self.sides[1 - server].hidden.left / wire.least();
            let all = sizes.iter().sum::<usize>() + hidden * LONGEST;
            let least = sizes.iter().min().copied().unwrap_or(LONGEST);
            if gone.bytes > all {
                return Err(TOO_FEW);
            }
            if gone.bytes <= all - least {
                at += 1;
                continue;
            }
            // Without any one of them there would not be so many bytes.
            let gone = self.gone.remove(at);
            self.sides[1 - server].hidden = Hidden::default();
            gone.to
                .into_iter()
                .for_each(|(key, last)| self.close(key, last));
            // The others can say more now.
            at = 0;
        }
        Ok(())
    }

    /// The requests with these identifiers up to `last` have their responses, except for those to
    /// which one of the known responses is.
    fn close(&mut self, key: Key, last: u32) {
        let Some(open) = self.open.get_mut(&key) else {
            return;
        };
        let (first, waiting) = (open.sent(last), open.waiting());
        if first <= waiting {
            open.requests.drain(..first);
        } else if let Some(wire) = self.wire {
            // Each of them has one, and nobody can tell which one is to which request.
            let any = |m: &Message| {
                open.requests
                    .iter()
                    .any(|own| wire.fits(&own.form, &m.form))
            };
            if !open.responses.iter().all(any) {
                return self.doubt(key);
            }
            open.requests.clear();
        }
        self.moved
            .extend(std::iter::repeat_n((key, false), first.min(waiting)));
        if open.requests.is_empty() {
            self.open.remove(&key);
        }
        if let Some(to) = self.open.get(&key).and_then(Open::acknowledged) {
            self.match_up(key, to);
        }
        let count = self.open.get(&key).map_or(0, Open::waiting);
        self.events.push(Event::Expected { key, count });
    }
}

/// The longest Modbus message.
const LONGEST: usize = 260;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::continuity::state::{Decoder, Encoder};
    use crate::wire::Endpoint;
    use pcap_evidence_testkit::dnp3::link_frame;

    const SYN: u8 = 2;
    const ACK: u8 = 0x10;

    /// Numbers that are the same every time.
    struct Random(u64);

    impl Random {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 20) as usize % n
        }

        fn once_in(&mut self, n: usize) -> bool {
            n > 0 && self.below(n) == 0
        }
    }

    /// How the client and the device of a seed behave.
    #[derive(Clone, Copy, Debug)]
    struct Habits {
        wire: Wire,
        /// How many different numbers the client gives its requests, and how many of them it has
        /// under way.
        numbers: usize,
        ahead: usize,
        /// The device answers a request only after so many later ones, one of `silent` never, and
        /// some before others.
        late: usize,
        silent: usize,
        mixed: bool,
        /// Whether a message can have another content than the one before.
        varied: bool,
        /// One of so many messages comes in two segments, one of so many segments is sent again
        /// because nobody acknowledged it, and one of so many pauses has a sign of life with
        /// anything in it.
        split: usize,
        repeated: usize,
        kept: usize,
        /// Whose packets the capture lacks: 0, 1, or 2 for both. One loss takes up to `burst` of
        /// them, and about `between` come before the next one.
        lossy: usize,
        burst: usize,
        between: usize,
    }

    impl Habits {
        fn of(wire: Wire, random: &mut Random) -> Self {
            let mut one_of = |all: &[usize]| all[random.below(all.len())];
            Self {
                wire,
                numbers: one_of(match wire {
                    Wire::Dnp3 => &[1, 16],
                    _ => &[1, 1, 3, 16, 65536],
                }),
                ahead: one_of(&[1, 1, 1, 2, 4]),
                late: one_of(&[0, 0, 0, 1]),
                silent: one_of(&[0, 0, 7, 40]),
                mixed: one_of(&[0, 0, 1]) == 1,
                varied: one_of(&[0, 1]) == 1,
                split: one_of(&[0, 0, 0, 3, 1]),
                repeated: one_of(&[0, 0, 5]),
                kept: one_of(&[0, 0, 20]),
                lossy: one_of(&[0, 1, 2]),
                burst: one_of(&[1, 1, 2, 5]),
                between: one_of(&[60, 300, 900]),
            }
        }
    }

    fn adu(id: u16, pdu: &[u8]) -> Vec<u8> {
        let mut bytes = id.to_be_bytes().to_vec();
        bytes.extend([0, 0, 0, 1 + pdu.len() as u8, 1]);
        bytes.extend(pdu);
        bytes
    }

    fn poll(id: u16, random: &mut Random, varied: bool) -> [Vec<u8>; 2] {
        let count = if varied {
            1 + random.below(9) as u8
        } else {
            10
        };
        let kind = if varied { random.below(8) } else { 0 };
        let mut value = || random.below(5) as u8;
        let [request, response] = match kind {
            0..=3 => {
                let mut response = vec![3, 2 * count];
                (0..count).for_each(|_| response.extend([0, value()]));
                [vec![3, 0, value(), 0, count], response]
            }
            4 => [0, 1].map(|_| vec![6, 0, 9, 0, 1]),
            5 | 6 => {
                let mut request = vec![16, 0, 0, 0, count, 2 * count];
                (0..count).for_each(|_| request.extend([0, value()]));
                [request, vec![16, 0, 0, 0, count]]
            }
            _ => [vec![7], vec![7, value()]],
        };
        let refusal = vec![request[0] | 0x80, 2];
        let refused = varied && random.once_in(10);
        [
            adu(id, &request),
            adu(id, if refused { &refusal } else { &response }),
        ]
    }

    /// An application fragment between the master 1 and a station.
    fn dnp3(side: usize, station: u16, control: u8, rest: &[u8]) -> Vec<u8> {
        let user = [&[0xc0, 0xc0 | control][..], rest].concat();
        match side {
            0 => link_frame(0xc4, station, 1, &user),
            _ => link_frame(0x44, 1, station, &user),
        }
    }

    /// A request that waits for its response, or a message that nobody answers.
    struct Message {
        bytes: Vec<u8>,
        /// The identifiers, and the response.
        asks: Option<(Key, Vec<u8>)>,
    }

    /// The next message that `side` sends without being asked.
    fn message(side: usize, count: usize, habits: &Habits, random: &mut Random) -> Message {
        let plain = |bytes| Message { bytes, asks: None };
        let id = (count % habits.numbers) as u16;
        let key = |text: String| text.parse().unwrap();
        match (habits.wire, side) {
            (Wire::Modbus { .. }, _) => {
                let [request, response] = poll(id, random, habits.varied);
                let key = key(format!("{id}:1:{}", request[7]));
                Message {
                    asks: Some((key, response)),
                    ..plain(request)
                }
            }
            (Wire::Dnp3, 0) => {
                let station = if habits.varied && random.once_in(2) {
                    11
                } else {
                    10
                };
                let number = id as u8 % 16;
                if habits.varied && random.once_in(6) {
                    // It confirms something.
                    return plain(dnp3(0, station, number, &[0]));
                }
                let long = [1, 60, 2, 6, 60, 3, 6];
                let request = if random.once_in(3) { &long } else { &long[..4] };
                let response = dnp3(1, station, number, &[129, 0, 0, 30, 2, 0, 0, 0, 1, 7, 0]);
                Message {
                    asks: Some((key(format!("d1:{station}:{number}")), response)),
                    ..plain(dnp3(0, station, number, request))
                }
            }
            (Wire::Dnp3, _) => plain(dnp3(1, 10, 0x30, &[130, 0, 0, 30, 2, 0, 0, 0, 1, 7, 0])),
            (Wire::Iec104, _) if habits.varied && random.once_in(5) => Message {
                asks: Some((key(format!("u2:{side}")), vec![0x68, 4, 0x83, 0, 0, 0])),
                ..plain(vec![0x68, 4, 0x43, 0, 0, 0])
            },
            (Wire::Iec104, 0) if habits.varied && random.once_in(2) => {
                plain(vec![0x68, 4, 1, 0, 0, 0])
            }
            (Wire::Iec104, 0) => {
                let [low, high] = id.to_le_bytes();
                let of = |cause| {
                    let head = [0x68, 14, 0, 0, 0, 0, 45, 1, cause, 0, 1, 0];
                    [&head[..], &[low, high, 0, 1]].concat()
                };
                Message {
                    bytes: of(6),
                    asks: Some((key(format!("c0:1:45:0:{id}")), of(7))),
                }
            }
            (Wire::Iec104, _) => plain(vec![0x68, 14, 0, 0, 0, 0, 1, 1, 3, 0, 1, 0, 9, 0, 0, 1]),
        }
    }

    #[derive(Debug)]
    struct Asked {
        side: usize,
        key: Key,
        place: [u32; 2],
        /// Where its response begins, if there is one.
        response: Option<u32>,
        /// Whether the capture has all of it.
        seen: bool,
    }

    /// What the reader said at some place.
    struct Said {
        place: [u32; 2],
        open: BTreeSet<Key>,
        hides: [bool; 2],
    }

    /// One connection, and what the reader said of it after each packet since the first loss.
    #[derive(Default)]
    struct Talk {
        asked: Vec<Asked>,
        /// Where the messages of both sides begin.
        begins: [BTreeSet<u32>; 2],
        said: Vec<Said>,
        packets: usize,
        lost: usize,
    }

    impl Talk {
        /// What the reader says after a packet.
        fn look(&mut self, reader: &Continuity) {
            if self.lost == 0 {
                return;
            }
            self.packets += 1;
            if let Ok(place) = reader.sequences() {
                assert!(reader.waiting().all(|key| reader.open(&key) > 0));
                self.said.push(Said {
                    place,
                    open: reader.waiting().collect(),
                    hides: [0, 1].map(|side| reader.sides[side].hides),
                });
            }
        }
    }

    /// Both sides get every packet, and the capture lacks some.
    fn talk(habits: Habits, random: &mut Random) -> Talk {
        let mut reader = Continuity::new(Some(habits.wire));
        let mut talk = Talk {
            begins: [[1].into(), [1].into()],
            ..Talk::default()
        };
        // What each side sent, and what it has got of the other one: bytes, and numbers of IEC 104.
        let (mut next, mut got) = ([1u32; 2], [1u32; 2]);
        // Up to where a side said that it got the other one, and what the other one heard of that.
        let (mut told, mut heard) = ([1u32; 2], [1u32; 2]);
        let mut segments: [Vec<(u32, Vec<u8>)>; 2] = Default::default();
        let (mut sent, mut had) = ([0u16; 2], [0u16; 2]);
        // The requests that a side has not answered.
        let mut due: [Vec<(usize, Vec<u8>)>; 2] = Default::default();
        let mut losing = 0;
        for (side, flags) in [(0, SYN), (1, SYN | ACK)] {
            push(&mut reader, side, flags, [0, 1], &[]);
        }
        for _ in 0..1500 {
            let side = random.below(2);
            if !random.once_in(4) {
                (got[side], had[side]) = (next[1 - side], sent[1 - side]);
                heard[side] = told[1 - side];
            }
            let old = segments[side].iter().rev().take(8);
            let old = old.filter(|(at, bytes)| at + bytes.len() as u32 > heard[side]);
            if let Some((at, bytes)) = old.last().filter(|_| random.once_in(habits.repeated)) {
                told[side] = got[side];
                push(&mut reader, side, ACK, [*at, got[side]], bytes);
                talk.look(&reader);
            } else if heard[side] == next[side] && random.once_in(habits.kept) {
                let bytes = [random.below(256) as u8];
                told[side] = got[side];
                push(&mut reader, side, ACK, [next[side] - 1, got[side]], &bytes);
                talk.look(&reader);
            }
            let mut bytes = Vec::new();
            let known = |(which, _): &&(usize, _)| {
                let asked: &Asked = &talk.asked[*which];
                asked.place[1] <= got[side]
            };
            let ready = due[side].iter().filter(known).count();
            let own = |asked: &&Asked| {
                let waits = asked.response.is_none_or(|at| at >= got[side]);
                asked.side == side && waits
            };
            let waiting = talk.asked.iter().rev().take(16).filter(own).count();
            // The device is late only for requests, and nobody waits for ever.
            if ready > if side == 1 { habits.late } else { 0 } {
                let which = if habits.mixed { random.below(ready) } else { 0 };
                let (request, response) = due[side].remove(which);
                if !random.once_in(habits.silent) {
                    talk.asked[request].response = Some(next[side]);
                    bytes = response;
                }
            } else if match (side, habits.wire) {
                (0, _) => waiting < habits.ahead + habits.late || random.once_in(12),
                (_, Wire::Modbus { .. }) => false,
                _ => random.once_in(4),
            } {
                let message = message(side, talk.asked.len(), &habits, random);
                bytes = message.bytes;
                if let Some((key, response)) = message.asks {
                    due[1 - side].push((talk.asked.len(), response));
                    talk.asked.push(Asked {
                        side,
                        key,
                        place: [next[side], next[side] + bytes.len() as u32],
                        response: None,
                        seen: true,
                    });
                }
            } else if !random.once_in(3) {
                continue;
            }
            if habits.wire == Wire::Iec104 && bytes.len() > 2 {
                let numbers = [sent[side], had[side]].map(|n| (n << 1).to_le_bytes());
                if bytes[2] & 1 == 0 {
                    bytes[2..6].copy_from_slice(&numbers.concat());
                    sent[side] += 1;
                } else if bytes[2] & 3 == 1 {
                    bytes[4..6].copy_from_slice(&numbers[1]);
                }
            }
            let end = next[side] + bytes.len() as u32;
            talk.begins[side].insert(end);
            let whole = if bytes.len() > 1 && random.once_in(habits.split) {
                1 + random.below(bytes.len() - 1)
            } else {
                bytes.len()
            };
            let (first, second) = bytes.split_at(whole);
            for segment in [first, second] {
                if segment.is_empty() && whole > 0 {
                    continue;
                }
                let sequence = next[side];
                next[side] += segment.len() as u32;
                told[side] = got[side];
                if !segment.is_empty() {
                    segments[side].push((sequence, segment.to_vec()));
                }
                if losing == 0 && random.once_in(habits.between) {
                    losing = 1 + random.below(habits.burst);
                }
                if losing > 0 && [side, 2].contains(&habits.lossy) {
                    losing -= 1;
                    talk.lost += segment.len();
                    let own = |asked: &&mut Asked| {
                        asked.side == side && (asked.place[0]..asked.place[1]).contains(&sequence)
                    };
                    if let Some(asked) = talk.asked.iter_mut().rev().take(8).find(own) {
                        asked.seen = false;
                    }
                    if random.once_in(8) {
                        // A file of the capture is missing, and everybody knows.
                        reader.cut();
                    }
                    continue;
                }
                push(&mut reader, side, ACK, [sequence, got[side]], segment);
                if random.once_in(64) {
                    let mut saved = Encoder::default();
                    reader.save(&mut saved).unwrap();
                    let mut from = Decoder::new(&saved.0);
                    reader = Continuity::load(&mut from).unwrap();
                    from.finish().unwrap();
                }
                talk.look(&reader);
                if segment.is_empty() {
                    break;
                }
            }
        }
        talk
    }

    fn push(reader: &mut Continuity, side: usize, flags: u8, [at, got]: [u32; 2], bytes: &[u8]) {
        let end = |port| Endpoint {
            address: [192, 0, 2, port as u8].into(),
            port,
        };
        let header = TcpHeader {
            source: end(1 + side as u16),
            destination: end(2 - side as u16),
            sequence: at,
            acknowledgement: got,
            flags,
            payload_len: Some(bytes.len()),
        };
        reader.push(side, &header, bytes);
    }

    /// Something that the reader said and that is not so: no message begins where it says, or a
    /// request from before the place has its response after it, and the reader did not know. If a
    /// side can have requests that nobody will ever know of, none of its later ones is certain.
    fn wrong(talk: &Talk) -> Option<String> {
        // Up to where the reader knew each side when it said that this one can have such requests.
        let since = [0, 1].map(|side| Some(talk.said.iter().find(|s| s.hides[side])?.place[side]));
        talk.said.iter().find_map(|said| {
            let place = said.place;
            if (0..2).any(|side| !talk.begins[side].contains(&place[side])) {
                return Some(format!("no message begins at {place:?}"));
            }
            let missed = talk.asked.iter().find(|asked| {
                let before = asked.place[1] <= place[asked.side];
                let later = asked.response.is_some_and(|at| at >= place[1 - asked.side]);
                let unsure = match since[asked.side].filter(|_| said.hides[asked.side]) {
                    Some(since) => asked.seen && (later || asked.place[0] >= since),
                    None => later,
                };
                before && unsure && !said.open.contains(&asked.key)
            });
            missed.map(|asked| format!("{place:?} {:?} {asked:?}", said.open))
        })
    }

    /// `SEEDS` says how many connections of each protocol.
    #[test]
    fn whatever_is_lost_nothing_is_certain_that_is_not_so() {
        let seeds = std::env::var("SEEDS").map_or(400, |n| n.parse().unwrap());
        for (wire, least) in [
            (Wire::Modbus { server: 1 }, 40),
            (Wire::Dnp3, 30),
            (Wire::Iec104, 40),
        ] {
            let (mut losses, mut again, mut found) = (0, 0, BTreeMap::new());
            for seed in 1..=seeds {
                let mut random = Random(u64::wrapping_mul(seed, 0x9e37_79b9_7f4a_7c15) | 1);
                let habits = Habits::of(wire, &mut random);
                let talk = talk(habits, &mut random);
                if let Some(what) = wrong(&talk) {
                    panic!("seed {seed}: {habits:?}: {what}");
                }
                if talk.lost > 0 {
                    let one = usize::from(!talk.said.is_empty());
                    (losses, again) = (losses + 1, again + one);
                    let what = (habits.lossy, habits.burst, habits.late, habits.numbers);
                    let sums = found.entry(what).or_insert([0; 3]);
                    let share = 100 * talk.said.len() / talk.packets.max(1);
                    *sums = [sums[0] + 1, sums[1] + one, sums[2] + share];
                }
            }
            for ((side, burst, late, numbers), [all, again, share]) in found {
                println!(
                    "side {side}, up to {burst} packets, late by {late}, {numbers} numbers: \
                     {again} of {all}, {}% of the places",
                    share / all
                );
            }
            println!("{wire:?}: {again} of {losses} are certain again");
            assert!(100 * again > least * losses);
        }
    }

    /// A packet: whose it is, what it carries, and whether the capture lacks it. Side 2 is the
    /// device when it sends its last byte again.
    type Packet = (usize, Vec<u8>, bool);

    /// Polls of one register, whose device is `behind` by so many. The capture lacks the packets
    /// at these places.
    fn polls(behind: usize, id: impl Fn(usize) -> u16, lost: &[usize]) -> Vec<Packet> {
        let request = |n: usize| (0, adu(id(n), &[3, 0, n as u8, 0, 1]), false);
        let response = |n: usize| (1, adu(id(n), &[3, 2, 0, n as u8]), false);
        let poll = |n: usize| {
            let late = n.checked_sub(behind).map(response);
            [Some(request(n)), late].into_iter().flatten()
        };
        let mut packets: Vec<_> = (0..300).flat_map(poll).collect();
        lost.iter().for_each(|at| packets[*at].2 = true);
        packets
    }

    /// What is known at the end of a connection with these packets.
    fn read(wire: Wire, packets: &[Packet]) -> Continuity {
        let mut reader = Continuity::new(Some(wire));
        let mut next = [1u32; 2];
        for (side, flags) in [(0, SYN), (1, SYN | ACK)] {
            push(&mut reader, side, flags, [0, 1], &[]);
        }
        for (side, bytes, lost) in packets {
            if *side == 2 {
                push(&mut reader, 0, ACK, next, &[]);
                push(&mut reader, 1, ACK, [next[1] - 1, next[0]], bytes);
                continue;
            }
            let at = next[*side];
            next[*side] += bytes.len() as u32;
            if !lost {
                push(&mut reader, *side, ACK, [at, next[1 - side]], bytes);
            }
        }
        assert!(reader.sequences().map_or(true, |place| place == next));
        reader
    }

    /// Whether everything is certain again at the end, and how many requests wait then.
    fn again(packets: &[Packet]) -> Option<usize> {
        let reader = read(Wire::Modbus { server: 1 }, packets);
        reader.sequences().ok()?;
        Some(reader.open(&"0:1:3".parse().unwrap()))
    }

    /// The client gives each request the same number. Nothing but the count of the bytes shows
    /// then that no other request waits.
    #[test]
    fn missing_bytes_that_can_hold_only_one_history_leave_nothing_open() {
        for lost in [
            // A request, a response, and both.
            &[88][..],
            &[89],
            &[88, 89],
            // The same twice, one after the other and with others between them.
            &[88, 90],
            &[89, 91],
            &[88, 91],
            &[89, 90],
            &[88, 188],
            &[89, 189],
            &[188, 89],
            &[88, 89, 188, 189],
        ] {
            assert_eq!(again(&polls(0, |_| 0, lost)), Some(0), "{lost:?}");
        }
        // One of two whole polls can also have no response, and a request of another length.
        assert_eq!(again(&polls(0, |_| 0, &[88, 89, 90, 91])), None);
        // Half of a message, whatever it lacks.
        for place in [88, 89] {
            for (half, length) in [(0, 5), (0, 7), (0, 9), (1, 5), (1, 7), (1, 9)] {
                let mut packets = polls(0, |_| 0, &[]);
                let (side, bytes, _) = packets.remove(place);
                let (first, second) = bytes.split_at(length);
                let halves = [(first, half == 0), (second, half == 1)];
                let halves = halves.map(|(half, lost)| (side, half.to_vec(), lost));
                packets.splice(place..place, halves);
                assert_eq!(again(&packets), Some(0), "{place} {half} {length}");
            }
        }
    }

    /// The responses come in two segments each, or the device sends its last byte again to see
    /// whether the client is still there, with anything in it.
    #[test]
    fn what_comes_after_missing_bytes_need_not_be_whole_messages() {
        let mut halves = Vec::new();
        let mut signs = Vec::new();
        for (side, bytes, lost) in polls(0, |_| 0, &[89]) {
            let half = bytes.len() / 2;
            halves.push((side, bytes[..half].to_vec(), lost));
            halves.push((side, bytes[half..].to_vec(), lost));
            signs.push((side, bytes, lost));
            if side == 1 && !lost {
                signs.push((2, vec![77], false));
            }
        }
        assert_eq!(again(&halves), Some(0));
        assert_eq!(again(&signs), Some(0));
    }

    /// The capture lacks a request to write and the response of a poll. The device writes only
    /// after more polls. Until then the one without its response can be any of them.
    #[test]
    fn responses_that_came_before_the_proof_have_to_fit_as_well() {
        let request = |count: u8| (0, adu(0, &[3, 0, 1, 0, count]), false);
        let response = |count: u8| {
            let values = vec![0; 2 * usize::from(count)];
            (1, adu(0, &[&[3, 2 * count][..], &values].concat()), false)
        };
        let write = |side, lost| (side, adu(7, &[6, 0, 9, 0, 1]), lost);
        let mut lost = response(1);
        lost.2 = true;
        for (count, waits) in [(2, 0), (1, 1)] {
            let mut packets = polls(0, |_| 0, &[]);
            packets.extend([write(0, true), request(1), lost.clone()]);
            packets.extend([request(1), response(1), request(2), response(count)]);
            packets.push(write(1, false));
            packets.extend(polls(0, |n| 8 + n as u16, &[]));
            assert_eq!(again(&packets), Some(waits));
        }
    }

    /// A station that never asked anything can have done so in the missing bytes, and nobody
    /// would ever know.
    #[test]
    fn a_side_that_never_asked_can_have_begun_to_where_bytes_are_missing() {
        let request = |side, station| (side, dnp3(0, station, 3, &[1, 60, 2, 6]), false);
        let response = |side, station| (side, dnp3(1, station, 3, &[129, 0, 0]), false);
        for lost in [false, true] {
            let mut packets: Vec<Packet> = (0..200)
                .flat_map(|_| [request(0, 10), response(1, 10)])
                .collect();
            packets[89].2 = lost;
            packets.extend([request(1, 11), response(0, 11)]);
            let reader = read(Wire::Dnp3, &packets);
            assert!(reader.sequences().is_ok());
            let key = "d1:11:3".parse().unwrap();
            assert_eq!(reader.waiting().any(|other| other == key), lost);
        }
    }

    /// Bytes that look like a message of IEC 104 have to say as well that their sender has got
    /// messages that the other side can have sent.
    #[test]
    fn a_message_after_missing_bytes_has_numbers_that_it_can_have() {
        for (got, fits) in [(0, true), (20_000, false)] {
            let packets: Vec<Packet> = (0..200u16)
                .map(|n| {
                    let got = if n > 89 { got } else { 0 };
                    let numbers = [n, got].map(|n| (n << 1).to_le_bytes()).concat();
                    let rest = [1, 1, 3, 0, 1, 0, 9, 0, 0, 1];
                    (1, [&[0x68, 14][..], &numbers, &rest].concat(), n == 89)
                })
                .collect();
            assert_eq!(read(Wire::Iec104, &packets).sequences().is_ok(), fits);
        }
    }

    /// A command of IEC 104 to a station about its object 9, what the station says of it, or a report.
    fn about(side: usize, type_id: u8, cause: u8, station: u16) -> Packet {
        let [low, high] = station.to_le_bytes();
        let asdu = [type_id, 1, cause, 0, low, high, 9, 0, 0, 1];
        (side, [&[0x68, 14, 0, 0, 0, 0][..], &asdu].concat(), false)
    }

    /// Give the IEC 104 messages their numbers. Whoever sends one has got all before it.
    fn numbered(mut packets: Vec<Packet>) -> Vec<Packet> {
        let mut sent = [0u16; 2];
        for (side, bytes, _) in &mut packets {
            for message in bytes.chunks_mut(16) {
                let numbers = [sent[*side], sent[1 - *side]].map(|n| (n << 1).to_le_bytes());
                message[2..6].copy_from_slice(&numbers.concat());
                sent[*side] = (sent[*side] + 1) & 0x7fff;
            }
        }
        packets
    }

    fn waits(reader: &Continuity, key: &str) -> bool {
        let key = key.parse().unwrap();
        reader.waiting().any(|other| other == key)
    }

    /// The capture lacks a command to every station and one to a station. Each station confirms the
    /// first one, so two confirmations are not of two commands.
    #[test]
    fn many_stations_can_confirm_one_missing_command() {
        for both in [false, true] {
            let mut packets = vec![about(0, 45, 6, 1), about(1, 45, 7, 1)];
            let mut lost = about(0, 100, 6, 0xffff);
            lost.2 = true;
            if both {
                lost.1.extend(about(0, 45, 6, 1).1);
            }
            packets.push(lost);
            packets.extend([about(1, 100, 7, 1), about(1, 100, 7, 2)]);
            for _ in 0..80 {
                packets.extend([about(0, 46, 6, 1), about(1, 46, 7, 1)]);
            }
            let reader = read(Wire::Iec104, &numbered(packets));
            assert_eq!(reader.sequences().is_ok(), !both);
            // A third station can still confirm it.
            assert!(both || waits(&reader, "c0:65535:100:0:9"));
            assert!(!waits(&reader, "c0:1:46:0:9"));
        }
    }

    /// The numbers of IEC 104 begin again after 32,768 messages.
    #[test]
    fn a_gap_with_room_for_all_numbers_says_nothing() {
        for (count, known) in [(1, false), (32_767, false), (32_768, false), (0, true)] {
            let mut packets = vec![about(0, 45, 6, 1), about(1, 45, 7, 1)];
            let commands = (0..count).flat_map(|_| about(0, 46, 6, 1).1).collect();
            packets.push((0, commands, true));
            for _ in 0..80 {
                packets.extend([about(0, 45, 6, 1), about(1, 45, 7, 1)]);
            }
            let reader = read(Wire::Iec104, &numbered(packets));
            assert_eq!(reader.sequences().is_ok(), known, "{count}");
        }
    }

    /// The device sends an old reply again, just when the capture lacks a request to which it
    /// never replies.
    #[test]
    fn a_repeated_reply_is_no_proof() {
        for repeated in [80, 60] {
            let mut packets = polls(0, |n| n as u16, &[88]);
            packets[89] = packets[2 * (repeated / 2) + 1].clone();
            assert_eq!(again(&packets), None, "{repeated}");
        }
    }

    /// Two requests wait. The capture lacks the long reply to one of them, and the device sends it
    /// once more when everything is certain again.
    #[test]
    fn a_reply_that_comes_twice_leaves_only_its_own_number_open() {
        let long = [&[3, 200][..], &[0; 200]].concat();
        let asked = [&[3, 0, 0, 0, 100][..], &[3, 0, 0, 0, 1]];
        let mut packets = polls(0, |n| n as u16, &[]);
        let asked = [9001, 9002].into_iter().zip(asked);
        let asked = asked.map(|(id, pdu)| (0, adu(id, pdu), false));
        packets.splice(20..20, asked);
        packets.insert(40, (1, adu(9001, &long), true));
        let mut twice = packets.clone();
        twice.insert(400, (1, adu(9001, &long), false));
        for (packets, waiting) in [(packets, 2), (twice, 2)] {
            let reader = read(Wire::Modbus { server: 1 }, &packets);
            assert!(reader.sequences().is_ok());
            assert_eq!(reader.waiting().count(), waiting);
            assert!(reader.save(&mut Encoder::default()).is_ok());
        }
    }

    /// Each poll looks good, and has the value of the one before it.
    #[test]
    fn good_polls_prove_nothing() {
        // With only one number, or with a few that it uses in turn.
        for numbers in [1, 3] {
            for lost in 80..100 {
                for more in 0..4 {
                    let lost: Vec<_> = (lost..=lost + more).collect();
                    let packets = polls(1, |n| (n % numbers) as u16, &lost);
                    let waits = again(&packets);
                    // The last request, or the one before it, is the only one with its number.
                    let last = if numbers == 1 { 1 } else { 0 };
                    assert!(waits.is_none_or(|n| n == last), "{lost:?} {waits:?}");
                }
            }
        }
        // The capture lacks a request to which the device never answers. It could still do that.
        for numbers in [1, 65536] {
            let mut packets = polls(0, |n| (n % numbers) as u16, &[88]);
            packets.remove(89);
            assert_eq!(again(&packets), None);
            // If the capture has the request, that one waits, and then its number says nothing.
            packets[88].2 = false;
            packets[188].2 = true;
            assert_eq!(again(&packets), (numbers > 1).then_some(0));
        }
    }
}
