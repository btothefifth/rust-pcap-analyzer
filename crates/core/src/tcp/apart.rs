//! What the numbers of a connection say of its two directions, if each was recorded on a port of
//! its own. Somebody said that the two halves belong together. Every packet tells how far its
//! sender had come in both directions, so the halves can show it, or show that it is not so.
use super::assembler::sequence_delta;
use super::generation::Input;
use crate::provenance::PacketId;
use std::collections::BTreeSet;

/// How far a side had come in both directions, from the first captured number of each.
type State = [i64; 2];

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Apart {
    /// One side acknowledged what the other one cannot have sent by then.
    pub numbers_disagree: bool,
    /// One side acknowledged something before it was sent, by more than the clocks may differ.
    pub clocks_disagree: bool,
    /// Whether one side went on exactly where the other one had stopped.
    pub shown: bool,
    /// For the packets with payload, in frame order, whether the two halves are shown to belong
    /// together around them if it is a request, and if it is a response.
    around: Vec<(u64, [bool; 2])>,
}

/// A packet that carries new bytes.
struct Sent {
    start: i64,
    end: i64,
    acknowledged: Option<i64>,
    when: Option<i128>,
}

/// What the packets show of one direction. The offsets are those where the two sides met: one had
/// got everything of the other one and went on from there.
struct Stream {
    met: BTreeSet<i64>,
    /// What the other side acknowledged although no packet ends there.
    parts: BTreeSet<i64>,
    /// Up to where it acknowledged the stream.
    most: Option<i64>,
}

impl Stream {
    /// Whether the sides met before these bytes and after them, and fit each other in between.
    fn fits(&self, start: i64, end: i64) -> bool {
        let before = self.met.range(..=start).next_back();
        let after = self.met.range(end..).next();
        let around = before.zip(after);
        around.is_some_and(|(from, to)| self.parts.range(from..=to).next().is_none())
    }

    /// The same for bytes after which the other side sent nothing more. If it did, it has to
    /// have got them.
    fn fits_last(&self, start: i64) -> bool {
        let last = self.met.last();
        last.is_some_and(|last| *last <= start && self.most.is_none_or(|most| most <= *last))
    }
}

/// The last of the packets that sent something of the first `offset` bytes.
fn latest(sent: &[Sent], offset: i64) -> Option<&Sent> {
    sent[..sent.partition_point(|packet| packet.start < offset)].last()
}

impl Apart {
    pub fn contradicted(&self) -> bool {
        self.numbers_disagree || self.clocks_disagree
    }

    /// Whether the numbers show that a response and its request are of one connection. A wrong
    /// line can have any two halves, and numbers that only do not contradict each other.
    pub fn pair(&self, request: &[PacketId], response: &[PacketId]) -> bool {
        let around = |packet: &PacketId| {
            let at = self.around.binary_search_by_key(&packet.frame, |row| row.0);
            at.map_or([false; 2], |at| self.around[at].1)
        };
        let last = request.iter().max_by_key(|packet| packet.frame);
        last.is_some_and(|packet| around(packet)[0])
            && !response.is_empty()
            && response.iter().all(|packet| around(packet)[1])
    }

    pub(super) fn of(inputs: &[Input], max_span: i64, tolerance_ns: u64) -> Self {
        let mut found = Self::default();
        let first = |direction| {
            let mut own = inputs.iter().filter(|input| input.direction == direction);
            Some(own.find(|input| !input.segment.rst())?.segment.sequence)
        };
        let (Some(a), Some(b)) = (first(0), first(1)) else {
            return found;
        };
        let base = [a, b];
        // Where the stream begins, if the capture has its first packet.
        let mut begins: [Option<i64>; 2] = [None; 2];
        // Up to where a direction was sent.
        let mut front: [Option<i64>; 2] = [None; 2];
        let mut sent = [Vec::new(), Vec::new()];
        let mut acknowledged = [Vec::new(), Vec::new()];
        // What each side had, before it sent bytes or without any, and after it sent some.
        let (mut before, mut after) = ([vec![], vec![]], [vec![], vec![]]);
        let mut packets = Vec::new();
        for input in inputs.iter().filter(|input| !input.segment.rst()) {
            let (own, peer, segment) = (input.direction, 1 - input.direction, &input.segment);
            // The tracker keeps no packet that lies further from the others of its side.
            let Ok(start) = sequence_delta(segment.sequence, base[own]) else {
                found.numbers_disagree = true;
                continue;
            };
            let length = u64::from(segment.syn()) + u64::from(segment.fin());
            let end = start + (segment.payload.len() as u64 + length) as i64;
            let got = segment.ack().then_some(segment.acknowledgement);
            let got = match got.map(|number| sequence_delta(number, base[peer])) {
                None => None,
                Some(Ok(offset)) if offset.abs() <= max_span => Some(offset),
                Some(_) => {
                    found.numbers_disagree = true;
                    continue;
                }
            };
            if segment.syn() {
                begins[own] = Some(start + 1);
            }
            let state = |mine: i64, theirs: i64| -> State {
                std::array::from_fn(|direction| if direction == own { mine } else { theirs })
            };
            if let Some(got) = got {
                before[own].push(state(start, got));
                acknowledged[own].push((got, input.when));
                if end > start {
                    after[own].push(state(end, got));
                }
            }
            if !segment.payload.is_empty() {
                packets.extend(input.packets.iter().map(|p| (p.frame, own, start, end)));
            }
            // A single byte can be one that was sent long ago, which only asks whether the
            // other side is there. After a loss nobody knows whether bytes were sent before.
            let new = match front[own] {
                None => end > start + 1 || segment.syn(),
                Some(front) => start <= front && front < end,
            };
            if new {
                sent[own].push(Sent {
                    start: front[own].map_or(start, |front| front.max(start)),
                    end,
                    acknowledged: got,
                    when: input.when,
                });
            }
            if new || front[own].is_some_and(|front| front < end) {
                front[own] = Some(end);
            }
        }
        for own in 0..2 {
            let peer = 1 - own;
            let too_low = |&(got, _): &(i64, _)| begins[peer].is_some_and(|first| got < first);
            // Of two packets that each acknowledge the other, none can be the first one.
            let each_other = |packet: &Sent| {
                let other = packet.acknowledged.and_then(|got| latest(&sent[peer], got));
                let got = other.and_then(|other| other.acknowledged);
                got.is_some_and(|got| got > packet.start)
            };
            found.numbers_disagree |=
                acknowledged[own].iter().any(too_low) || sent[own].iter().any(each_other);
            found.clocks_disagree |= acknowledged[own].iter().any(|&(got, when)| {
                let other = latest(&sent[peer], got).and_then(|other| other.when);
                let early = other.zip(when).map(|(sent, got)| sent - got);
                early.is_some_and(|early| early > i128::from(tolerance_ns))
            });
        }
        // One side had stopped exactly where the other one went on.
        let mut met: BTreeSet<State> = BTreeSet::new();
        for own in 0..2 {
            let there: BTreeSet<State> = before[1 - own].iter().copied().collect();
            met.extend(after[own].iter().filter(|state| there.contains(*state)));
        }
        found.shown = !met.is_empty();
        let streams = [0, 1].map(|own: usize| {
            let peer = 1 - own;
            // Nobody gets a part of a packet, unless the recorder made one of several.
            let parts = acknowledged[peer].iter().filter_map(|&(got, _)| {
                let packet = latest(&sent[own], got)?;
                (got < packet.end).then_some(got)
            });
            Stream {
                met: met.iter().map(|state| state[own]).collect(),
                parts: parts.collect(),
                most: acknowledged[peer].iter().map(|&(got, _)| got).max(),
            }
        });
        found
            .around
            .extend(packets.into_iter().map(|(frame, own, start, end)| {
                let stream = &streams[own];
                (
                    frame,
                    [
                        stream.fits(end, end),
                        stream.fits(start, end) || stream.fits_last(start),
                    ],
                )
            }));
        found.around.sort_unstable_by_key(|row| row.0);
        found.around.dedup_by_key(|row| row.0);
        found
    }
}
