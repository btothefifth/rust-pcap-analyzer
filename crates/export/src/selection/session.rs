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
    /// Those that end where something is missing, in one of the members.
    pub(crate) severed: BTreeSet<usize>,
    /// Those on a line that two ports recorded.
    pub(crate) joined: BTreeSet<usize>,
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
    /// The packets that can belong to a session, but also to another one.
    pub cuts: BTreeMap<usize, Vec<u64>>,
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
        let (mut severed, mut joined) = (BTreeSet::new(), BTreeSet::new());
        for input in inputs {
            let gap = input.boundary == Some("chain_gap");
            let mut ranges = BTreeMap::new();
            let mut ambiguous = false;
            let directory = input.member.directory.clone();
            rows(
                &directory.join(SESSIONS),
                limits.max_document_bytes,
                |_, row| {
                    if let Some(&i) = wanted.get(&*row.string("identity")?) {
                        missing.remove(&i);
                        let interface: u32 = row
                            .raw("scope.interface")?
                            .parse()
                            .map_err(|_| bad("export_scope"))?;
                        let header = input.member.header.as_ref();
                        if header.is_some_and(|h| h.lines.iter().any(|line| line.id == interface)) {
                            joined.insert(i);
                        }
                        if gap
                            || matches!(
                                &*row.string("end.reason")?,
                                "ledger_cut" | "chain_boundary"
                            )
                        {
                            severed.insert(i);
                        }
                        if gap {
                            return Ok(());
                        }
                        ambiguous |= decimal(row, "ambiguous_frames")? > 0;
                        let start = decimal(row, "frames.offset")?;
                        let count = decimal(row, "frames.count")?;
                        let end = start.checked_add(count);
                        let end = end.ok_or_else(|| bad("export_frames"))?;
                        let before = packets(row)?.checked_sub(count);
                        let before = before.ok_or_else(|| bad("export_session_packets"))?;
                        ranges.insert(i, (start..end, before));
                    }
                    Ok(())
                },
            )?;
            let mut cuts = BTreeMap::<_, Vec<_>>::new();
            if ambiguous {
                rows(
                    &directory.join(UNASSIGNED),
                    limits.max_document_bytes,
                    |_, row| {
                        if row.string("reason")? != "ambiguous_tcp_generation" {
                            return Ok(());
                        }
                        for n in 0..row.array_len("candidate_sessions")? {
                            let id = row.string(&format!("candidate_sessions.{n}"))?;
                            if let Some(&i) = wanted.get(&*id) {
                                cuts.entry(i).or_default().push(decimal(row, "frame")?);
                            }
                        }
                        Ok(())
                    },
                )?;
            }
            cuts.values_mut().for_each(|frames| frames.sort_unstable());
            if !ranges.is_empty() {
                members.push(Frames {
                    member: input.member,
                    file: None,
                    packets: input.count,
                    ranges,
                    cuts,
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
            severed,
            joined,
            ports: Ports::default(),
        })
    }
}
