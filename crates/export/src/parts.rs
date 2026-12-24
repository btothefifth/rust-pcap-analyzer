//! Divide a long session into parts small enough to replay. Each part owns a
//! run of the session's packets and shares a few more with its neighbors.
use crate::{
    bad,
    edges::{self, Seen, LOOK, MARGIN},
    retrieval::each_packet,
    selection::Sessions,
    source::Store,
    Limits,
};
use pcap_evidence_core::{json::Json as J, Result};

const SCHEMA: &str = "pcap-evidence.session-parts.v1";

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

/// Divides packets as they come. It holds those of one part and its surroundings.
struct Divider {
    size: Size,
    packets: Vec<Seen>,
    /// The packets of the session before `packets`.
    gone: usize,
    // Places in `packets`: the part that is open, what it shows, and how far it is full.
    start: usize,
    shown: usize,
    full: usize,
    payload: u64,
    parts: Vec<J>,
}

impl Divider {
    fn new(size: Size) -> Self {
        Self {
            size,
            packets: Vec::new(),
            gone: 0,
            start: 0,
            shown: 0,
            full: 0,
            payload: 0,
            parts: Vec::new(),
        }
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
        let shown = &self.packets[self.shown..edges::shown_to(&self.packets, end)];
        let times = || shown.iter().filter_map(|p| p.time);
        let owned = &self.packets[self.start..end];
        self.parts.push(J::object([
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
        ]));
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
        J::object([
            ("schema", SCHEMA.into()),
            ("verification", "record_verified".into()),
            ("session", session.into()),
            ("packets", J::int(self.gone + self.packets.len())),
            ("margin_packets", J::int(MARGIN)),
            ("parts", J::Array(self.parts)),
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
                divider.packets.push(Seen::new(p));
                divider.close(false);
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
