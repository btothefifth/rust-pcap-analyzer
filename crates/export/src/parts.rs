//! Divide a long session into parts small enough to replay. Each part owns a
//! run of the session's packets and shares a few more with its neighbors.
use crate::{
    bad,
    edges::{self, Seen, LOOK, MARGIN},
    later::{Later, Requests},
    retrieval::{each_packet, Packet},
    selection::Sessions,
    source::Store,
    Limits,
};
use pcap_evidence::engine::{Config, Start};
use pcap_evidence_core::{
    json::Json as J,
    tcp::FlowKey,
    wire::{decode_transport, ChecksumPolicy, Datagram, TcpSegment, Transport},
    Result,
};
use pcap_evidence_protocols::{
    modbus::{
        continuity::{self, Continuity},
        pairing::Key,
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

/// The most one part owns. Every part has at least one packet, however large.
#[derive(Clone, Copy, Debug)]
pub struct Size {
    pub packets: u64,
    pub payload_bytes: u64,
}

impl Default for Size {
    /// A transaction bundle of any Modbus poll of this size fits its limits.
    fn default() -> Self {
        Self {
            packets: 4096,
            payload_bytes: 14_000,
        }
    }
}

/// What one packet changed.
struct Step {
    /// The start that the packets before it give.
    before: std::result::Result<[u32; 2], &'static str>,
    moved: Vec<(Key, bool)>,
    broken: Option<&'static str>,
}

/// Reads the Modbus messages of a session to find a [`Start`] for each part.
#[derive(Default)]
struct Reader {
    /// Since the first packet, which says who the server is.
    continuity: Option<Continuity>,
    steps: Vec<Step>,
    requests: Requests,
}

/// The direction of a packet, and which one is that of the server, with its segment.
fn segment(datagram: Option<&Datagram>) -> Option<(usize, Option<usize>, TcpSegment)> {
    let datagram = datagram.filter(|d| d.fragment.is_none())?;
    let Ok(Transport::Tcp(segment)) = decode_transport(datagram, ChecksumPolicy::Observe) else {
        return None;
    };
    let scope = datagram.scope.clone();
    let (key, direction) = FlowKey::new(scope, segment.source, segment.destination);
    let config = Config::default();
    let ports = config.ports(ProtocolId::Modbus);
    let server = match [key.a.port, key.b.port].map(|port| ports.contains(&port)) {
        [true, false] => Some(0),
        [false, true] => Some(1),
        _ => None,
    };
    Some((direction, server, segment))
}

impl Reader {
    fn push(&mut self, datagram: Option<&Datagram>) {
        let read = segment(datagram);
        let server = read.as_ref().and_then(|(_, server, _)| *server);
        let continuity = self
            .continuity
            .get_or_insert_with(|| Continuity::new(server));
        let before = continuity.sequences();
        match read {
            Some((direction, _, s)) => continuity.push(direction, &s.header(), s.payload.data()),
            None => continuity.skip("packet_not_readable"),
        }
        self.steps.push(Step {
            before,
            moved: continuity.moved().to_vec(),
            broken: continuity.broken(),
        });
        self.requests.push(continuity.events());
    }

    /// What the packets before place `from` say about those from it up to `to`.
    fn start(&self, from: usize, to: usize) -> std::result::Result<Start, &'static str> {
        let (Some(continuity), Some(shown @ [first, .., last])) =
            (&self.continuity, self.steps.get(from..to))
        else {
            return Err("start_not_captured");
        };
        let sequences = first.before?;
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
        Ok(Start { sequences, open })
    }
}

fn moves(steps: &[Step]) -> impl Iterator<Item = (Key, bool)> + '_ {
    steps.iter().flat_map(|step| step.moved.iter().copied())
}

/// Divides packets as they come. It holds those of one part and its surroundings.
struct Divider {
    size: Size,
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
    parts: Vec<Vec<(&'static str, J)>>,
}

impl Divider {
    fn new(size: Size) -> Self {
        Self {
            size,
            packets: Vec::new(),
            reader: Reader::default(),
            gone: 0,
            start: 0,
            shown: 0,
            full: 0,
            payload: 0,
            parts: Vec::new(),
        }
    }

    fn push(&mut self, packet: &Packet) {
        let datagram = edges::datagram(packet);
        self.packets.push(Seen::new(packet, datagram.as_ref()));
        self.reader.push(datagram.as_ref());
        self.close(false);
    }

    /// The first packet that the open part has no room for.
    fn limit(&mut self) -> Option<usize> {
        while let Some(p) = self.packets.get(self.full) {
            let payload = self.payload.saturating_add(p.payload);
            let count = (self.full - self.start) as u64;
            if count > 0 && (count >= self.size.packets || payload > self.size.payload_bytes) {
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
        let times = || shown.iter().filter_map(|p| p.time);
        let owned = &self.packets[self.start..end];
        let (start, unverified) = match start {
            None => (J::Null, J::Null),
            Some(Ok(start)) => (start.to_string().into(), J::Null),
            Some(Err(reason)) => (J::Null, reason.into()),
        };
        let last = (self.gone + end) as u64;
        self.reader
            .requests
            .close(last, last + (shown_to - end) as u64);
        self.parts.push(vec![
            ("first", J::int(self.gone + self.start + 1)),
            ("last", J::int(self.gone + end)),
            (
                "payload_bytes",
                J::int(owned.iter().map(|p| p.payload).sum::<u64>()),
            ),
            ("first_timestamp_ns", J::opt_int(times().min())),
            ("last_timestamp_ns", J::opt_int(times().max())),
            (
                "packets_without_timestamp",
                J::int(shown.iter().filter(|p| p.time.is_none()).count()),
            ),
            ("start", start),
            ("start_unverified", unverified),
        ]);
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

    fn document(mut self, session: &str) -> J {
        self.close(true);
        if self.start < self.packets.len() {
            self.row(self.packets.len());
        }
        let continuity = self.reader.continuity.as_mut();
        let later = continuity.filter(|c| c.has_roles()).map(|continuity| {
            continuity.finish();
            self.reader.requests.finish(continuity.events())
        });
        let mut later = later.into_iter().flatten();
        let parts = self.parts.into_iter().map(|mut row| {
            let next = later.next().unwrap_or(Later::Unknown("role_unknown"));
            let (later, unverified) = match next {
                Later::Known(all) => (Later::text(&all).into(), J::Null),
                Later::Unknown(reason) => (J::Null, reason.into()),
            };
            row.push(("later", later));
            row.push(("later_unverified", unverified));
            J::object(row)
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
    if size.packets == 0 || limits.max_packets == 0 {
        return Err(bad("part_packets"));
    }
    let mut dividers: Vec<_> = sessions.ids.iter().map(|_| Divider::new(size)).collect();
    // The files of one member are open at a time, however many a rotation has.
    for mut part in sessions.members {
        let member = part.member.number;
        let mut index = part.member.range_index(limits)?;
        for (session, divider) in dividers.iter_mut().enumerate() {
            let frames = |position, count| part.frames(session, position, count);
            each_packet(store, member, &mut index, limits, frames, |p| {
                divider.push(p)
            })?;
        }
    }
    let mut left = limits.max_document_bytes;
    let mut docs = Vec::new();
    for (divider, id) in dividers.into_iter().zip(&sessions.ids) {
        let doc = divider.document(id);
        left -= 1 + doc.encoded_len_bounded(left.saturating_sub(1))?;
        docs.push(doc);
    }
    Ok(docs)
}
