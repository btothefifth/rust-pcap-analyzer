//! Which packets of its session a part owns, and which more it shows.
use super::*;
use crate::{
    edges::{self, Seen, LOOK},
    retrieval::{Plan, Usage},
    source::Store,
};
use pcap_evidence::engine::Start;
use std::ops::Range;

/// One part of a long session: its packets `first` to `last`, counted from 1.
/// An export adds at least 32 packets on either side, so that an exchange across
/// an edge is whole in one of the two parts. It looks a little further for a place
/// where both directions are at rest, so that nothing seems lost at the edge.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Part {
    pub first: u64,
    pub last: u64,
    /// What [`crate::parts::session_parts`] found in the packets before those it shows. An
    /// export cannot check it without reading them all, and only passes it on.
    pub start: Option<Start>,
    /// What it found in the packets after them, for the reader of the export.
    pub later: Option<String>,
}

/// A packet by member and frame, in capture order.
pub(crate) type At = (u32, u64);

/// What lies between two packets of the session. Without one, what precedes or
/// follows the session belongs here as well.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Between {
    first: Option<At>,
    last: Option<At>,
}

impl Between {
    pub(super) fn holds(&self, member: u32, frame: u64) -> bool {
        let at = (member, frame);
        self.first.is_none_or(|first| at > first) && self.last.is_none_or(|last| at <= last)
    }
}

/// The part and enough packets around it to choose its edges.
#[derive(Debug)]
pub(crate) struct Window {
    part: Part,
    wanted: Range<u64>,
    /// How many packets of the session the scan has passed.
    pub(super) passed: u64,
    /// The members of the first packet to read and of the one after the last, unless the
    /// session starts or ends before that.
    pub(super) members: (Option<u32>, Option<u32>),
    ends: Option<[(At, u64); 2]>,
}

impl Window {
    pub(super) fn new(part: Part) -> Result<Self> {
        if part.first == 0 || part.first > part.last {
            return Err(bad("export_part"));
        }
        let look = LOOK as u64;
        Ok(Self {
            wanted: (part.first - 1).saturating_sub(look)..part.last.saturating_add(look),
            part,
            passed: 0,
            members: (None, None),
            ends: None,
        })
    }

    /// Start the scan after some packets of the session, if the part needs none of them.
    pub(super) fn skip(&mut self, before: u64) -> bool {
        self.passed = before;
        before <= self.wanted.start
    }

    /// Whether the part starts so late that it does not need the first packet of the session.
    pub(super) fn later(&self) -> bool {
        self.wanted.start > 0
    }

    /// Whether the first packet to read is still to come.
    pub(super) fn ahead(&self) -> bool {
        self.passed <= self.wanted.start
    }

    /// Which of the next `count` packets to read, as offsets among them.
    pub(super) fn next(&mut self, member: u32, count: u64) -> Range<u64> {
        let here = self.passed..self.passed.saturating_add(count);
        if self.later() && here.contains(&self.wanted.start) {
            self.members.0 = Some(member);
        }
        if here.contains(&self.wanted.end) {
            self.members.1 = Some(member);
        }
        let at = |n: u64| n.saturating_sub(self.passed).min(count);
        at(self.wanted.start)..at(self.wanted.end)
    }

    /// `across` counts the frames of all members.
    pub(super) fn visit(&mut self, at: At, across: u64) {
        let here = (at, across);
        self.ends = Some([self.ends.map_or(here, |[first, _]| first), here]);
    }

    /// After the scan: what was read, and the frames across all members it lies between.
    pub(super) fn between(&self) -> Result<(Between, [Option<u64>; 2])> {
        let Some([first, last]) = self.ends.filter(|_| self.part.last <= self.passed) else {
            return Err(bad("export_part"));
        };
        let first = self.later().then_some(first);
        let last = (self.wanted.end < self.passed).then_some(last);
        let between = Between {
            first: first.map(|(at, _)| at),
            last: last.map(|(at, _)| at),
        };
        Ok((between, [first, last].map(|end| end.map(|(_, n)| n))))
    }
}

/// The packets a part owns within the whole session.
#[derive(Clone, Debug)]
pub(crate) struct Owned {
    pub part: Part,
    /// Whether the session goes on after the packets shown.
    pub continues: bool,
    pub first: At,
    pub last: At,
    /// The last packet that the previous part shows, and the first that the next shows.
    pub previous: Option<At>,
    pub next: Option<At>,
}

impl Selection {
    /// Read the packets around the edges of a part, and leave out those it does not
    /// show. `None` for a selection of whole sessions.
    pub(crate) fn settled(
        &self,
        store: &impl Store,
        limits: &Limits,
    ) -> Result<Option<(Self, Owned)>> {
        let Some(window) = &self.window else {
            return Ok(None);
        };
        let packets: Vec<At> = self
            .members
            .iter()
            .flat_map(|m| m.frames.keys().map(|&frame| (m.number, frame)))
            .collect();
        let start = (window.part.first - 1 - window.wanted.start) as usize;
        let end = (window.part.last - window.wanted.start) as usize;
        let seen = self.around(&packets, [start, end], store, limits)?;
        let shown = edges::shown_from(&seen, start)..edges::shown_to(&seen, end);
        if window.part.start.is_some() && window.wanted.start + shown.start as u64 == 0 {
            // It shows the start of the session itself.
            return Err(bad("export_part"));
        }
        let at = |i: usize| packets.get(i).copied().ok_or_else(|| bad("export_part"));
        let owned = Owned {
            part: window.part.clone(),
            continues: window.wanted.start + (shown.end as u64) < window.passed,
            first: at(start)?,
            last: at(end - 1)?,
            previous: match start {
                0 => None,
                _ => Some(at(edges::shown_to(&seen, start) - 1)?),
            },
            next: match window.part.last < window.passed {
                true => Some(at(edges::shown_from(&seen, end))?),
                false => None,
            },
        };
        let ends = [at(shown.start)?, at(shown.end - 1)?];
        let last = window.wanted.start + shown.end as u64;
        let between = Between {
            first: (window.wanted.start + shown.start as u64 > 0).then_some(ends[0]),
            last: (last < window.passed).then_some(ends[1]),
        };
        let kept = |all: &[Boundary]| {
            all.iter()
                .filter(|b| between.holds(b.member, b.frame))
                .cloned()
                .collect()
        };
        let members = self
            .members
            .iter()
            .map(|m| m.only(ends[0]..=ends[1], &between))
            .filter(|m| !m.frames.is_empty() || !m.fragments.is_empty())
            .collect();
        let selection = Self {
            members,
            sessions: self.sessions.clone(),
            pins: self.pins.clone(),
            boundaries: kept(&self.boundaries),
            excluded: kept(&self.excluded),
            window: None,
            ports: self.ports.clone(),
        };
        Ok(Some((selection, owned)))
    }

    /// The packets next to each place. Those further away stay unread.
    fn around(
        &self,
        packets: &[At],
        places: [usize; 2],
        store: &impl Store,
        limits: &Limits,
    ) -> Result<Vec<Seen>> {
        let mut seen = vec![Seen::UNREAD; packets.len()];
        let near = |i: &usize| places.iter().any(|place| place.abs_diff(*i) <= LOOK);
        let mut first = 0;
        for member in &self.members {
            let all = first..first + member.frames.len();
            first = all.end;
            let wanted: Vec<_> = all.filter(near).collect();
            if wanted.is_empty() {
                continue;
            }
            let open = member.range.borrow().is_some();
            let mut index = member.range_index(limits)?;
            let frames = wanted.iter().map(|&i| packets[i].1);
            let used = &mut Usage::default();
            let plan = Plan::build(store, member.number, &mut index, frames, limits, used)?;
            for (i, packet) in wanted.iter().zip(plan.fetch(store)?) {
                seen[*i] = Seen::new(&packet, edges::datagram(&packet).as_ref(), &self.ports);
            }
            // The export reads through the same verified index. Any other is closed, since a
            // rotation can have more files than a process may open.
            if open {
                member.range.replace(Some(index));
            }
        }
        Ok(seen)
    }
}

impl Member {
    fn only(&self, shown: std::ops::RangeInclusive<At>, between: &Between) -> Self {
        let frames = self.frames.iter();
        let frames = frames.filter(|(&frame, _)| shown.contains(&(self.number, frame)));
        let fragments = self.fragments.iter();
        let fragments = fragments.filter(|(&frame, _)| between.holds(self.number, frame));
        Self {
            number: self.number,
            directory: self.directory.clone(),
            object: self.object.clone(),
            source_sha256: self.source_sha256,
            range_sha256: self.range_sha256,
            range: self.range.take().into(),
            frames: frames.map(|(&n, choice)| (n, choice.clone())).collect(),
            logical: self.logical.clone(),
            header: self.header.clone(),
            fragments: fragments.map(|(&n, ids)| (n, ids.clone())).collect(),
            scopes: self.scopes.clone(),
        }
    }
}
