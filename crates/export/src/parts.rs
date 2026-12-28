//! Divide a long session into parts small enough to replay. Each part owns a
//! run of the session's packets and shares a few more with its neighbors.
use crate::{
    bad,
    edges::{self, Seen, LOOK, MARGIN},
    later::{Later, Requests},
    ports::Ports,
    retrieval::{each_packet, Packet},
    selection::Sessions,
    source::Store,
    Limits,
};
use pcap_evidence::engine::Start;
use pcap_evidence_core::{
    json::Json as J,
    tcp::{ending::Ending, FlowKey},
    wire::{decode_transport, ChecksumPolicy, Datagram, TcpSegment, Transport},
    Result,
};
use pcap_evidence_protocols::{
    continuity::{
        self,
        state::{self, malformed, Decoder, Encoder},
        Continuity, Key, Wire,
    },
    ProtocolId,
};
use std::collections::{BTreeMap, BTreeSet};

/// Whether a text is what [`session_parts`] says of the packets after a part.
pub fn is_later(text: &str) -> bool {
    Later::is_text(text)
}

const SCHEMA: &str = "pcap-evidence.session-parts.v1";
/// The most requests without a response that a start names.
const MOST_OPEN: usize = 256;

/// The most one part owns. Every part has at least one packet, however large. One that ends inside
/// a message can grow to the end of that, but not beyond three times this size.
#[derive(Clone, Copy, Debug)]
pub struct Size {
    pub packets: u64,
    /// The values of DNP3 and IEC 104 count as well, because a byte can have eight of them.
    pub payload_bytes: u64,
}

impl Default for Size {
    /// A transaction bundle of any poll of this size fits its limits.
    fn default() -> Self {
        Self {
            packets: 4096,
            payload_bytes: 14_000,
        }
    }
}

/// How many times its size a part can have. An answer of a DNP3 station can have many fragments,
/// and nobody can read half of one.
const STRETCH: u64 = 3;

/// The first number of a state. Another one means that this program cannot read it.
const STATE: u16 = 7;

/// What one packet changed.
struct Step {
    /// The start that the packets before it give.
    before: std::result::Result<[u32; 2], &'static str>,
    moved: Vec<(Key, bool)>,
    broken: Option<&'static str>,
    /// How much there is to decode in what it completed, beyond its payload.
    weight: u64,
}

/// Reads the messages of a session to find a [`Start`] for each part.
#[derive(Default)]
struct Reader {
    /// Since the first packet, whose ports can say who asks whom.
    continuity: Option<Continuity>,
    steps: Vec<Step>,
    requests: Requests,
    ending: Ending,
}

/// The direction of a packet, what its ports say of the protocol, and its segment.
fn segment(
    datagram: Option<&Datagram>,
    ports: &Ports,
) -> Option<(usize, Option<Wire>, TcpSegment)> {
    let datagram = datagram.filter(|d| d.fragment.is_none())?;
    let Ok(Transport::Tcp(segment)) = decode_transport(datagram, ChecksumPolicy::Observe) else {
        return None;
    };
    let scope = datagram.scope.clone();
    let (key, direction) = FlowKey::new(scope, segment.source, segment.destination);
    Some((direction, ports.wire([key.a.port, key.b.port]), segment))
}

impl Step {
    fn save(&self, out: &mut Encoder) -> Result<()> {
        state::save_reason(out, self.before.err())?;
        for sequence in self.before.iter().flatten() {
            out.u32(*sequence);
        }
        state::save_reason(out, self.broken)?;
        state::save_count(out, self.moved.len())?;
        for (key, asked) in &self.moved {
            state::save_key(out, key);
            out.u8(u8::from(*asked));
        }
        out.u64(self.weight);
        Ok(())
    }

    fn load(from: &mut Decoder<'_>) -> Result<Self> {
        let before = match state::load_reason(from)? {
            Some(reason) => Err(reason),
            None => Ok([from.u32()?, from.u32()?]),
        };
        let broken = state::load_reason(from)?;
        let mut moved = Vec::new();
        for _ in 0..from.u32()? {
            moved.push((state::load_key(from)?, from.boolean()?));
        }
        Ok(Self {
            before,
            moved,
            broken,
            weight: state::load_total(from)?,
        })
    }
}

impl Reader {
    fn push(&mut self, datagram: Option<&Datagram>, ports: &Ports) {
        let read = segment(datagram, ports);
        let wire = read.as_ref().and_then(|(_, wire, _)| *wire);
        let continuity = self.continuity.get_or_insert_with(|| Continuity::new(wire));
        let before = continuity.sequences();
        match read {
            Some((direction, _, s)) => {
                let header = s.header();
                self.ending.push(direction, &header);
                continuity.push(direction, &header, s.payload.data());
            }
            None => {
                self.ending.skip();
                continuity.skip("packet_not_readable");
            }
        }
        self.steps.push(Step {
            before,
            moved: continuity.moved().to_vec(),
            broken: continuity.broken(),
            weight: continuity.weight(),
        });
        self.requests.push(continuity.events());
    }

    /// Before the next packet.
    fn cut(&mut self) {
        // Nothing comes before the first one.
        if let Some(continuity) = &mut self.continuity {
            continuity.cut();
            self.requests.cut(continuity.events());
        }
    }

    /// What the packets before place `from` say about those from it up to `to`.
    fn start(&self, from: usize, to: usize) -> std::result::Result<Start, &'static str> {
        let (Some(continuity), Some(shown @ [first, .., last])) =
            (&self.continuity, self.steps.get(from..to))
        else {
            return Err("start_not_captured");
        };
        let sequences = first.before?;
        let protocol = continuity.protocol().ok_or("role_unknown")?;
        let mut keys: BTreeSet<_> = moves(shown).map(|(key, _)| key).collect();
        match last.broken {
            None => {}
            // The replay sees a loss itself, and what it can still read before it.
            Some(reason) if continuity::is_loss(reason) => keys.extend(continuity.waiting()),
            Some(reason) => return Err(reason),
        }
        // Those that wait now, without the ones that came since and with the ones answered.
        let mut open: BTreeMap<_, _> = keys
            .iter()
            .map(|key| (*key, continuity.open(key)))
            .collect();
        for (key, asked) in moves(&self.steps[from..]) {
            if let Some(open) = open.get_mut(&key) {
                *open = if asked {
                    open.wrapping_sub(1)
                } else {
                    open.wrapping_add(1)
                };
            }
        }
        open.retain(|_, open| *open > 0);
        if open.len() > MOST_OPEN {
            return Err("too_many_open_requests");
        }
        let open = open.into_keys().collect();
        Ok(Start {
            protocol,
            sequences,
            open,
        })
    }
}

fn moves(steps: &[Step]) -> impl Iterator<Item = (Key, bool)> + '_ {
    steps.iter().flat_map(|step| step.moved.iter().copied())
}

/// A part whose edges are decided.
struct Row {
    first: u64,
    last: u64,
    payload_bytes: u64,
    /// The first and the last time in what it shows.
    times: [Option<i128>; 2],
    /// The same of only the packets that it owns.
    own_times: [Option<i128>; 2],
    untimed: u64,
    /// Not for the part that shows the start of the session itself.
    start: Option<std::result::Result<Start, &'static str>>,
}

impl Row {
    fn save(&self, out: &mut Encoder) -> Result<()> {
        out.u64(self.first);
        out.u64(self.last);
        out.u64(self.payload_bytes);
        for time in self.times.iter().chain(&self.own_times) {
            out.option_i128(*time);
        }
        out.u64(self.untimed);
        out.u8(u8::from(self.start.is_some()));
        let Some(start) = &self.start else {
            return Ok(());
        };
        state::save_reason(out, start.as_ref().err().copied())?;
        if let Ok(start) = start {
            out.text(start.protocol.as_str())?;
            start.sequences.iter().for_each(|n| out.u32(*n));
            state::save_count(out, start.open.len())?;
            start.open.iter().for_each(|key| state::save_key(out, key));
        }
        Ok(())
    }

    fn load(from: &mut Decoder<'_>) -> Result<Self> {
        Ok(Self {
            first: from.u64()?,
            last: from.u64()?,
            payload_bytes: from.u64()?,
            times: [from.option_i128()?, from.option_i128()?],
            own_times: [from.option_i128()?, from.option_i128()?],
            untimed: from.u64()?,
            start: match from.boolean()? {
                false => None,
                true => Some(match state::load_reason(from)? {
                    Some(reason) => Err(reason),
                    None => Ok(Start {
                        protocol: ProtocolId::from_name(&from.text(16)?)
                            .ok_or_else(|| malformed("unknown protocol"))?,
                        sequences: [from.u32()?, from.u32()?],
                        open: state::load_keys(from, |_| Ok(()))?.into_keys().collect(),
                    }),
                }),
            },
        })
    }

    fn document(self, later: Later, joined: bool) -> J {
        let (start, start_unverified) = match self.start {
            None => (J::Null, J::Null),
            Some(Ok(start)) => (start.to_string().into(), J::Null),
            Some(Err(reason)) => (J::Null, reason.into()),
        };
        let (later, later_unverified) = match later {
            // The replay of a part tells whether two halves belong together. This has read only
            // what each of them says.
            Later::Known(ended, all) if joined => {
                let unsure = all.into_keys().map(|sequence| (sequence, false)).collect();
                (Later::text(ended, &unsure).into(), J::Null)
            }
            Later::Known(ended, all) => (Later::text(ended, &all).into(), J::Null),
            Later::Unknown(reason) => (J::Null, reason.into()),
        };
        let [first, last] = self.times;
        let [own_first, own_last] = self.own_times;
        J::object([
            ("first", J::int(self.first)),
            ("last", J::int(self.last)),
            ("payload_bytes", J::int(self.payload_bytes)),
            ("first_timestamp_ns", J::opt_int(first)),
            ("last_timestamp_ns", J::opt_int(last)),
            ("own_first_timestamp_ns", J::opt_int(own_first)),
            ("own_last_timestamp_ns", J::opt_int(own_last)),
            ("packets_without_timestamp", J::int(self.untimed)),
            ("start", start),
            ("start_unverified", start_unverified),
            ("later", later),
            ("later_unverified", later_unverified),
        ])
    }
}

/// Divides packets as they come. It holds those of one part and its surroundings.
struct Divider {
    size: Size,
    ports: Ports,
    packets: Vec<Seen>,
    /// One step for each of `packets`.
    reader: Reader,
    /// The packets of the session before `packets`.
    gone: usize,
    // Places in `packets`: the part that is open, what it shows, and how far it is full.
    start: usize,
    shown: usize,
    full: usize,
    payload: u64,
    parts: Vec<Row>,
    /// Whether the session ended because something is missing after it. Its connection can go on.
    severed: bool,
}

impl Divider {
    fn new(size: Size) -> Self {
        Self {
            size,
            ports: Ports::default(),
            packets: Vec::new(),
            reader: Reader::default(),
            gone: 0,
            start: 0,
            shown: 0,
            full: 0,
            payload: 0,
            parts: Vec::new(),
            severed: false,
        }
    }

    fn push(&mut self, packet: &Packet) {
        let datagram = edges::datagram(packet);
        self.packets
            .push(Seen::new(packet, datagram.as_ref(), &self.ports));
        self.reader.push(datagram.as_ref(), &self.ports);
        self.close(false);
    }

    /// The first packet that the open part has no room for.
    fn limit(&mut self) -> Option<usize> {
        while let Some(p) = self.packets.get(self.full) {
            let weight = p
                .payload
                .saturating_add(self.reader.steps[self.full].weight);
            let payload = self.payload.saturating_add(weight);
            let count = (self.full - self.start) as u64;
            let over = |times| {
                count >= self.size.packets.saturating_mul(times)
                    || payload > self.size.payload_bytes.saturating_mul(times)
            };
            let inside = self.reader.steps[self.full].before == Err(continuity::INSIDE);
            if count > 0 && over(if inside { STRETCH } else { 1 }) {
                return Some(self.full);
            }
            self.payload = payload;
            self.full += 1;
        }
        None
    }

    fn row(&mut self, end: usize) {
        // The end of an exchange can lie in the margin, so its times count as well.
        let shown = self.shown..edges::shown_to(&self.packets, end);
        let shown_to = shown.end;
        // The first one shows the start of the session itself.
        let start =
            (self.gone + shown.start > 0).then(|| self.reader.start(shown.start, shown.end));
        let shown = &self.packets[shown];
        let times = |packets: &[Seen]| {
            let times = || packets.iter().filter_map(|p| p.time);
            [times().min(), times().max()]
        };
        let owned = &self.packets[self.start..end];
        let last = (self.gone + end) as u64;
        self.reader
            .requests
            .close(last, last + (shown_to - end) as u64);
        self.parts.push(Row {
            first: (self.gone + self.start + 1) as u64,
            last,
            payload_bytes: owned.iter().map(|p| p.payload).sum(),
            times: times(shown),
            own_times: times(owned),
            untimed: shown.iter().filter(|p| p.time.is_none()).count() as u64,
            start,
        });
    }

    /// Close the parts that are full, once the packets which decide their edges are here.
    fn close(&mut self, ended: bool) {
        while let Some(limit) = self.limit() {
            if !ended && self.packets.len() < limit + LOOK {
                return;
            }
            let end = edges::cut(&self.packets, self.start, limit);
            self.row(end);
            let shown = edges::shown_from(&self.packets, end);
            let spent = end.saturating_sub(LOOK);
            self.packets.drain(..spent);
            self.reader.steps.drain(..spent);
            self.gone += spent;
            (self.start, self.shown) = (end - spent, shown - spent);
            (self.full, self.payload) = (self.start, 0);
        }
    }

    /// Everything that the packets to come need. `through` is the last member that was read.
    fn save(&self, session: &str, through: u32) -> Result<Vec<u8>> {
        // Every field, so that a new one cannot be forgotten.
        let Self {
            size,
            ports,
            packets,
            reader,
            gone,
            start,
            shown,
            full,
            payload,
            parts,
            severed,
        } = self;
        let Reader {
            continuity,
            steps,
            requests,
            ending,
        } = reader;
        let mut out = Encoder::default();
        out.u16(STATE);
        out.u64(size.packets);
        out.u64(size.payload_bytes);
        out.text(&ports.json().encode())?;
        out.text(session)?;
        out.u32(through);
        for place in [gone, start, shown, full] {
            out.u64(*place as u64);
        }
        out.u64(*payload);
        out.u8(u8::from(*severed));
        state::save_count(&mut out, packets.len())?;
        for (packet, step) in packets.iter().zip(steps) {
            packet.save(&mut out)?;
            step.save(&mut out)?;
        }
        out.u8(u8::from(continuity.is_some()));
        if let Some(continuity) = continuity {
            continuity.save(&mut out)?;
        }
        requests.save(&mut out)?;
        ending.save(&mut out);
        state::save_count(&mut out, parts.len())?;
        parts.iter().try_for_each(|row| row.save(&mut out))?;
        Ok(out.0)
    }

    /// Go on after an earlier plan of the same session. Returns the last member that it read.
    fn load(self, bytes: &[u8], session: &str) -> Result<(Self, u32)> {
        let mut from = Decoder::new(bytes);
        let divider = self.read(&mut from, session)?;
        from.finish()?;
        Ok(divider)
    }

    fn read(self, from: &mut Decoder<'_>, session: &str) -> Result<(Self, u32)> {
        let size = self.size;
        let known = from.u16()? == STATE
            && from.u64()? == size.packets
            && from.u64()? == size.payload_bytes
            && from.text(1 << 12)? == self.ports.json().encode()
            && from.text(64)? == session;
        if !known {
            return Err(malformed("another plan"));
        }
        let through = from.u32()?;
        let mut places = [0; 4];
        for place in &mut places {
            *place = state::load_total(from)? as usize;
        }
        let [gone, start, shown, full] = places;
        let mut divider = Self {
            gone,
            start,
            shown,
            full,
            payload: from.u64()?,
            severed: from.boolean()?,
            ..self
        };
        // The open part and what lies around it. A longer one would have been closed.
        let count = from.u32()?;
        let most = size.packets.saturating_mul(STRETCH);
        if u64::from(count) >= most.saturating_add(2 * LOOK as u64) {
            return Err(malformed("too many open packets"));
        }
        for _ in 0..count {
            divider.packets.push(Seen::load(from)?);
            divider.reader.steps.push(Step::load(from)?);
        }
        if from.boolean()? {
            divider.reader.continuity = Some(Continuity::load(from)?);
        }
        divider.reader.requests = Requests::load(from)?;
        divider.reader.ending = Ending::load(from)?;
        for _ in 0..from.u32()? {
            divider.parts.push(Row::load(from)?);
        }
        // Without this a wrong state could end the program instead of this plan.
        let packets = divider.packets.len();
        let passed = gone.checked_add(packets).map(|n| n as u64);
        if !(shown <= start && start <= full && full <= packets)
            || passed != Some(divider.reader.requests.packets())
            || divider.packets.iter().any(|p| p.payload > u32::MAX.into())
        {
            return Err(malformed("places that do not fit"));
        }
        Ok((divider, through))
    }

    fn document(mut self, session: &str, joined: bool) -> J {
        self.close(true);
        if self.start < self.packets.len() {
            self.row(self.packets.len());
        }
        if self.severed {
            self.reader.cut();
        }
        let continuity = self.reader.continuity.as_mut();
        let later = continuity.filter(|c| c.has_roles()).map(|continuity| {
            continuity.finish();
            let end = self.reader.ending.end();
            self.reader.requests.finish(continuity.events(), end)
        });
        let mut later = later.into_iter().flatten();
        let parts = self.parts.into_iter().map(|row| {
            let next = later.next();
            row.document(next.unwrap_or(Later::Unknown("role_unknown")), joined)
        });
        J::object([
            ("schema", SCHEMA.into()),
            ("verification", "record_verified".into()),
            ("session", session.into()),
            ("packets", J::int(self.gone + self.packets.len())),
            ("margin_packets", J::int(MARGIN)),
            ("parts", J::array(parts)),
        ])
    }
}

/// One document for each session, in the order they were asked for. It depends
/// only on `size` and the packets of that session.
pub fn session_parts(
    sessions: Sessions,
    store: &impl Store,
    size: Size,
    limits: &Limits,
) -> Result<Vec<J>> {
    let states = vec![None; sessions.ids.len()];
    let plans = plan(sessions, store, size, limits, &states, false)?;
    Ok(plans.into_iter().map(|plan| plan.document).collect())
}

/// How a session divides, and what a plan of it with more members needs of this one.
pub struct Plan {
    pub document: J,
    /// Without one, a later plan reads all members again.
    pub state: Option<Vec<u8>>,
}

/// The same as [`session_parts`], but with a state of an earlier plan it reads only the members
/// after that. The document and the state are the same as those of a plan that reads all of them.
/// The caller has to know that the earlier plan had the same members before.
pub fn resumed_parts(
    sessions: Sessions,
    store: &impl Store,
    size: Size,
    limits: &Limits,
    states: &[Option<Vec<u8>>],
) -> Result<Vec<Plan>> {
    plan(sessions, store, size, limits, states, true)
}

fn plan(
    sessions: Sessions,
    store: &impl Store,
    size: Size,
    limits: &Limits,
    states: &[Option<Vec<u8>>],
    keep: bool,
) -> Result<Vec<Plan>> {
    if size.packets == 0 || limits.max_packets == 0 {
        return Err(bad("part_packets"));
    }
    let through = *sessions.range.end();
    let mut dividers = Vec::new();
    for (id, state) in sessions.ids.iter().zip(states) {
        let new = Divider {
            ports: sessions.ports.clone(),
            ..Divider::new(size)
        };
        dividers.push(match state {
            None => (new, None),
            Some(state) => {
                let (divider, read) = new.load(state, id)?;
                // It ends within the members at hand, and none is missing after it.
                if read > through || read.saturating_add(1) < *sessions.range.start() {
                    return Err(malformed("other members"));
                }
                (divider, Some(read))
            }
        });
    }
    // The files of one member are open at a time, however many a rotation has.
    for mut part in sessions.members {
        let member = part.member.number;
        let mut index = part.member.range_index(limits)?;
        for (session, (divider, read)) in dividers.iter_mut().enumerate() {
            if read.is_some_and(|read| member <= read) {
                continue;
            }
            let mut cuts = part
                .cuts
                .remove(&session)
                .unwrap_or_default()
                .into_iter()
                .peekable();
            let frames = |position, count| part.frames(session, position, count);
            each_packet(store, member, &mut index, limits, frames, |p| {
                if cuts.next_if(|cut| *cut <= p.entry.frame).is_some() {
                    // Several between the same packets are one.
                    while cuts.next_if(|cut| *cut <= p.entry.frame).is_some() {}
                    divider.reader.cut();
                }
                divider.push(p)
            })?;
            if cuts.next().is_some() {
                divider.reader.cut();
            }
        }
    }
    for &session in &sessions.severed {
        dividers[session].0.severed = true;
    }
    let mut left = limits.max_document_bytes;
    let mut plans = Vec::new();
    for (session, ((divider, _), id)) in dividers.into_iter().zip(&sessions.ids).enumerate() {
        let state = keep.then(|| divider.save(id, through).ok()).flatten();
        let document = divider.document(id, sessions.joined.contains(&session));
        left -= 1 + document.encoded_len_bounded(left.saturating_sub(1))?;
        plans.push(Plan { document, state });
    }
    Ok(plans)
}

#[cfg(test)]
mod tests;
