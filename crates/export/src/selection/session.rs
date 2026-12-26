//! Where the packets of some sessions lie, without holding them.
use super::{
    scan::{packets, rows},
    *,
};
use crate::retrieval::frame_numbers;
use std::ops::{Range, RangeInclusive};

pub struct Sessions {
    pub(crate) ids: Vec<String>,
    /// The members that were looked at. Not all of them have packets of the sessions.
    pub(crate) range: RangeInclusive<u32>,
    pub(crate) members: Vec<Frames>,
    pub(crate) ports: Ports,
}

/// The frame numbers of the sessions in one member, read as they are needed.
pub(crate) struct Frames {
    pub member: Member,
    /// Open while this member is read. A rotation can have more files than a process may
    /// have open.
    file: Option<File>,
    packets: u64,
    /// The place of each session in that file, and its packets in earlier members.
    ranges: BTreeMap<usize, (Range<u64>, u64)>,
}

impl Frames {
    /// How many packets the session has before this member, and how many in it.
    pub(crate) fn places(&self, session: usize) -> (u64, u64) {
        let known = self.ranges.get(&session);
        known.map_or((0, 0), |(range, before)| (*before, range.end - range.start))
    }

    /// Up to `count` frames of the session in this member, from a position in its list.
    pub(crate) fn frames(
        &mut self,
        session: usize,
        position: u64,
        count: usize,
    ) -> Result<Vec<u64>> {
        let Some((range, _)) = self.ranges.get(&session) else {
            return Ok(Vec::new());
        };
        let first = range.start + position;
        let count = (range.end - first).min(count as u64) as usize;
        let file = match &mut self.file {
            Some(file) => file,
            none => none.insert(File::open(self.member.directory.join(SESSION_FRAMES))?),
        };
        let frames = frame_numbers(file, first, count)?;
        if frames.iter().any(|&n| n == 0 || n > self.packets) {
            return Err(bad("export_frame"));
        }
        Ok(frames)
    }
}

impl Sessions {
    /// In a network where the devices have these ports.
    pub fn on(self, ports: Ports) -> Self {
        Self { ports, ..self }
    }

    pub fn members(&self) -> impl Iterator<Item = &Member> {
        self.members.iter().map(|frames| &frames.member)
    }

    pub fn single(dir: &Path, ids: &[String], limits: &Limits) -> Result<Self> {
        Self::locate(vec![Input::single(dir, limits)?.0], ids, limits)
    }

    pub fn chain(
        chain: &Chain,
        revision: u64,
        cursor_sequence: Option<u64>,
        members: Option<Members>,
        ids: &[String],
        limits: &Limits,
    ) -> Result<Self> {
        let view = chain.pin(revision, cursor_sequence)?;
        let budget = &mut Budget::new(limits);
        let inputs = Input::chain(&view, chain.declaration(), members, budget)?;
        Self::locate(inputs, ids, limits)
    }

    fn locate(inputs: Vec<Input>, ids: &[String], limits: &Limits) -> Result<Self> {
        let wanted: BTreeMap<&str, usize> =
            ids.iter().enumerate().map(|(i, id)| (&**id, i)).collect();
        if wanted.len() != ids.len() || !ids.iter().all(|id| hex::is_digest(id)) {
            return Err(bad("export_sessions"));
        }
        let numbers = || inputs.iter().map(|input| input.member.number);
        let range = numbers().min().unwrap_or(0)..=numbers().max().unwrap_or(0);
        let mut missing: BTreeSet<_> = wanted.values().copied().collect();
        let mut members = Vec::new();
        for input in inputs {
            if input.boundary == Some("chain_gap") {
                continue;
            }
            let mut ranges = BTreeMap::new();
            let directory = input.member.directory.clone();
            rows(
                &directory.join(SESSIONS),
                limits.max_document_bytes,
                |_, row| {
                    if let Some(&i) = wanted.get(&*row.string("identity")?) {
                        let start = decimal(row, "frames.offset")?;
                        let count = decimal(row, "frames.count")?;
                        let end = start.checked_add(count);
                        let end = end.ok_or_else(|| bad("export_frames"))?;
                        let before = packets(row)?.checked_sub(count);
                        let before = before.ok_or_else(|| bad("export_session_packets"))?;
                        ranges.insert(i, (start..end, before));
                        missing.remove(&i);
                    }
                    Ok(())
                },
            )?;
            if !ranges.is_empty() {
                members.push(Frames {
                    member: input.member,
                    file: None,
                    packets: input.count,
                    ranges,
                });
            }
        }
        if !missing.is_empty() || ids.is_empty() {
            return Err(bad("export_session_missing"));
        }
        Ok(Self {
            ids: ids.into(),
            range,
            members,
            ports: Ports::default(),
        })
    }
}
