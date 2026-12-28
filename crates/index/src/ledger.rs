//! The session ledger: fixed-size state per open session, the TCP tracker's
//! generation decisions over it, and the idle rule for every other transport.
//!
//! A tuple (protocol, scope and endpoint pair) holds its sessions oldest
//! first. A TCP tuple's sessions are its generations, decided by
//! [`pcap_evidence_core::tcp::decide`] over header-only
//! [`GenerationState`]s, so they follow the same rules as the stream and
//! history engines. Any other tuple holds one session at a time.
//!
//! Idle sweeps retire whole tuples, but not one whose latest TCP connection is open and has
//! data or both SYNs: silence does not end it. It goes only when there is no room for it. In
//! tracker mode all TCP generations stay available for ownership decisions if the packet
//! clock later regresses. The generation classifier applies its idle rule at each arrival.
mod checkpoint;

use crate::build::scope_key;
use crate::community_id::{community_id, icmp_ports, Ports};
use crate::config::{IndexConfig, LedgerFull, TcpPolicy};
use crate::probe::ProbeState;
use pcap_evidence_core::tcp::{
    decide, Decision, FlowKey, GenerationState, Moment, OwnershipRules, SequenceWindow,
};
use pcap_evidence_core::wire::{Endpoint, Scope, TcpSegment};
use pcap_evidence_core::{Error, ErrorCode, Result};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Why a session left the ledger.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum End {
    IdleTime,
    IdleFrames,
    /// There was no room, and this connection was silent for long or [`LedgerFull::Cut`]
    /// was asked for; the frame that needed room.
    LedgerCut {
        frame: u64,
    },
    CaptureEnd,
    /// A segment at a rotation. The session remains in the ledger.
    MemberEnd,
    /// An explicit break in a chain, such as a missing member.
    ChainBoundary,
}

impl End {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::IdleTime => "idle_time",
            Self::IdleFrames => "idle_frames",
            Self::LedgerCut { .. } => "ledger_cut",
            Self::CaptureEnd => "capture_end",
            Self::MemberEnd => "member_end",
            Self::ChainBoundary => "chain_boundary",
        }
    }
}

/// One session. Its local key is its birth frame: the frame that started
/// it, unique within the capture or chain.
#[derive(Clone, Debug)]
pub struct Session {
    pub birth_frame: u64,
    pub protocol: u8,
    /// The scope and endpoint pair, ordered by sender for one-way ICMP,
    /// otherwise canonical (`a` <= `b`).
    pub key: FlowKey,
    /// The direction of the unit that started the session: 0 from `a`.
    pub initiator: usize,
    pub community_id: String,
    /// Packets and transport payload bytes per direction.
    pub packets: [u64; 2],
    pub bytes: [u64; 2],
    /// The earliest and latest timestamps of its packets, fragments included.
    pub first_ns: Option<i128>,
    pub last_ns: Option<i128>,
    pub packets_without_timestamp: u64,
    /// Its first and last packet frames. A unit's packets can precede the
    /// frame that decided it, so the first frame can precede the birth frame.
    pub first_frame: u64,
    pub last_frame: u64,
    /// Packets that this session and at least one other could each own, left
    /// unassigned and naming every candidate.
    pub ambiguous_frames: u64,
    pub(crate) ambiguous_in_member: bool,
    /// The earliest frame of those packets. A fragment of an ambiguous unit
    /// can precede the session's own first frame.
    pub ambiguous_first_frame: Option<u64>,
    pub tcp: Option<GenerationState>,
    pub(crate) probe: ProbeState,
    /// A SYN arrived after data or a FIN in its direction.
    pub late_syn_after_data: bool,
    provisional_starts: [Option<Starts>; 2],
    /// The first stream extent in this member started beyond the carried
    /// frontier in at least one direction.
    pub rotation_gap: bool,
    rotation_pending: [bool; 2],
    /// The session that a ledger cut or chain boundary ended on this tuple.
    pub predecessor: Option<u64>,
    pub end: End,
}

/// Extremes of pre-SYN extent starts in wrapping order. The fixed window
/// keeps every start within a span of one anchor. Two spans are strictly
/// less than half a turn, so both the order and a late SYN check are exact.
#[derive(Clone, Copy, Debug)]
struct Starts {
    earliest: u32,
    latest: u32,
}

impl Starts {
    fn record(range: &mut Option<Self>, seq: u32) {
        let ends = range.get_or_insert(Self {
            earliest: seq,
            latest: seq,
        });
        if (seq.wrapping_sub(ends.earliest) as i32) < 0 {
            ends.earliest = seq;
        } else if (seq.wrapping_sub(ends.latest) as i32) > 0 {
            ends.latest = seq;
        }
    }

    fn fits(self, origin: u32, span: i64) -> bool {
        [self.earliest, self.latest]
            .into_iter()
            .all(|seq| i64::from(seq.wrapping_sub(origin)) <= span)
    }
}

/// Where a transport unit went.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// The session, by birth frame.
    Assigned(u64),
    Unassigned(&'static str),
    /// Unassigned: more than one TCP generation could own it. The candidate
    /// sessions, by birth frame, and the scope key they share.
    Ambiguous {
        births: Vec<u64>,
        scope_key: Vec<u8>,
    },
}

/// A transport unit as the ledger reads it.
pub struct Unit {
    /// The frame and time that decided the unit: the packet that completed it.
    pub frame: u64,
    pub time: Option<i128>,
    /// Contributing packets, and how many of them had no timestamp.
    pub packets: u64,
    pub untimed: u64,
    /// The first and last frames, and the earliest and latest timestamps, of
    /// its packets.
    pub first_frame: u64,
    pub last_frame: u64,
    pub first_ns: Option<i128>,
    pub last_ns: Option<i128>,
    pub payload_bytes: u64,
}

struct Tuple {
    protocol: u8,
    key: FlowKey,
    /// Birth frames, oldest first.
    sessions: Vec<u64>,
    last_frame: u64,
    last_ns: Option<i128>,
    /// The clock was set back after its last packet. Only the very next segment by the numbers of
    /// TCP shows that its connection goes on.
    set_back: bool,
}

impl Tuple {
    fn interface(&self) -> Interface {
        (self.key.scope.section, self.key.scope.interface)
    }
    /// The tracker keeps its generations.
    fn ends_idle(&self, frontier: bool) -> bool {
        self.protocol != 6 || frontier
    }
}

/// Section and interface. Each interface can have a clock of its own.
pub type Interface = (u32, u32);

/// Connections of one tuple that are followed at the same time.
const MOST_ON_A_TUPLE: usize = 64;

/// How many connections stay open that were silent for long. Each costs about 350 bytes in the
/// checkpoint of every file.
const MAX_SILENT: usize = 16_384;

/// How long a tuple was silent.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Pause {
    Short,
    Long,
    /// It was long by the packets of others. The packet or its tuple has no time.
    Untimed,
}

/// How many packets have to agree on the time.
pub(crate) const AGREE: usize = 64;

/// The times of the last packets, at most [`AGREE`]. Some of them can be wrong, or those of another
/// computer. So the earliest one counts: nobody needs what was long before all of them.
#[derive(Default)]
struct Clock {
    times: VecDeque<i128>,
    /// How many packets came.
    packets: u64,
}

impl Clock {
    fn add(&mut self, now: i128) {
        if self.times.len() == AGREE {
            self.times.pop_front();
        }
        self.times.push_back(now);
        self.packets += 1;
    }

    fn now(&self) -> Option<i128> {
        let all = self.times.iter().min().copied();
        all.filter(|_| self.times.len() == AGREE)
    }

    /// The time where no more packets come. There can be few of them, so more than half are enough,
    /// but never one alone.
    fn at_end(&self) -> Option<i128> {
        let enough = self.times.len() / 2 + 1;
        let last = self.times.iter().rev().take(enough).min().copied();
        last.filter(|_| self.times.len() > 1)
    }
}

/// The last session of a tuple that a cut ended.
struct Cut {
    birth: u64,
    /// Its place among the cuts.
    order: u64,
}

pub struct Ledger {
    rules: OwnershipRules,
    idle_frames: u64,
    max_sessions: usize,
    max_provisional_fins: usize,
    max_probe_bytes: usize,
    full: LedgerFull,
    seed: u16,
    ids: BTreeMap<(u8, FlowKey), u64>,
    /// By the birth of the first session that each had when the member began, or its first one.
    tuples: BTreeMap<u64, Tuple>,
    sessions: BTreeMap<u64, Session>,
    /// Tuples by their last frame, for a full ledger.
    by_frame: BTreeSet<(u64, u64)>,
    /// The same tuples for the idle rule: those with a time by the last one on their interface,
    /// and the others by their last frame.
    by_time: BTreeSet<(Interface, i128, u64)>,
    untimed: BTreeSet<(u64, u64)>,
    /// Those of the tuples that the idle rule found silent but not ended, by their last frame, and
    /// those that wait for their next packet after the clock was set back.
    silent: BTreeSet<(u64, u64)>,
    max_silent: usize,
    /// The frame of the packet that is read now.
    frame: u64,
    clocks: BTreeMap<Interface, Clock>,
    /// That of all interfaces.
    clock: Clock,
    /// The last session a cut ended per tuple, oldest cut first, at most
    /// `max_sessions` of them.
    cut: BTreeMap<(u8, FlowKey), Cut>,
    cut_order: BTreeMap<u64, (u8, FlowKey)>,
    /// TCP segments recorded so far: the ordinal of the next one.
    ordinal: usize,
    /// Sessions that left the ledger and are not yet taken.
    ended: Vec<Session>,
    pub peak_sessions: usize,
    pub cuts: u64,
    /// Cut tuples whose last session was forgotten to keep `cut` bounded: a
    /// later session on such a tuple names no predecessor though it had one.
    pub forgotten_predecessors: u64,
}

impl Ledger {
    pub fn new(c: &IndexConfig) -> Self {
        Self {
            rules: OwnershipRules {
                idle_ns: c.idle_timeout_ns,
                max_stream_span: c.max_stream_span as i64,
                window: match c.tcp_policy {
                    TcpPolicy::Frontier => SequenceWindow::Frontier,
                    TcpPolicy::Tracker => SequenceWindow::Anchor,
                },
            },
            idle_frames: c.idle_frames,
            max_sessions: c.max_sessions,
            max_provisional_fins: c.max_tcp_provisional_fins,
            max_probe_bytes: c.max_probe_bytes,
            full: c.ledger_full,
            seed: c.community_id_seed,
            ids: BTreeMap::new(),
            tuples: BTreeMap::new(),
            sessions: BTreeMap::new(),
            by_frame: BTreeSet::new(),
            by_time: BTreeSet::new(),
            untimed: BTreeSet::new(),
            silent: BTreeSet::new(),
            max_silent: MAX_SILENT,
            frame: 0,
            clocks: BTreeMap::new(),
            clock: Clock::default(),
            cut: BTreeMap::new(),
            cut_order: BTreeMap::new(),
            ordinal: 0,
            ended: Vec::new(),
            peak_sessions: 0,
            cuts: 0,
            forgotten_predecessors: 0,
        }
    }

    pub fn open_sessions(&self) -> usize {
        self.sessions.len()
    }

    pub(crate) fn sessions(&self) -> impl Iterator<Item = &Session> {
        self.sessions.values()
    }

    /// Birth identities still needed to resolve sessions and links later.
    pub(crate) fn live_births(&self) -> BTreeSet<u64> {
        self.sessions()
            .flat_map(|s| std::iter::once(s.birth_frame).chain(s.predecessor))
            .chain(self.cut.values().map(|cut| cut.birth))
            .collect()
    }

    /// Start a new member after packets up to the time `before`. An ACK alone does not settle
    /// the question of continuity. Each direction waits for its own first stream extent.
    pub(crate) fn mark_rotation(&mut self, before: Option<i128>) {
        // Audit passes the ledger directly between members. Its receipt
        // counters must start afresh just as they do on checkpoint resume.
        self.cuts = 0;
        self.forgotten_predecessors = 0;
        self.peak_sessions = self.sessions.len();
        self.clocks.clear();
        self.clock = Clock::default();
        self.name_tuples();
        self.set_aside(before);
        for session in self.sessions.values_mut() {
            if let Some(state) = &session.tcp {
                // A direction first seen in the new member has no prior
                // sequence to compare, even if its SYN precedes the data.
                let origins = state.syn_observed();
                let extents = state.extent_observed();
                session.rotation_pending = std::array::from_fn(|i| origins[i] || extents[i]);
            }
            session.rotation_gap = false;
            session.ambiguous_in_member = false;
        }
    }

    /// Name each tuple by the first session that it still has, and tell its last frame by those. A
    /// checkpoint knows no others, and the order of the tuples decides which link is forgotten.
    fn name_tuples(&mut self) {
        self.by_frame.clear();
        for mut tuple in std::mem::take(&mut self.tuples).into_values() {
            let Some(&id) = tuple.sessions.first() else {
                continue;
            };
            let left = tuple.sessions.iter().filter_map(|b| self.sessions.get(b));
            tuple.last_frame = left.map(|s| s.last_frame).max().unwrap_or(tuple.last_frame);
            if tuple.ends_idle(self.rules.window == SequenceWindow::Frontier) {
                self.by_frame.insert((tuple.last_frame, id));
            }
            self.ids.insert((tuple.protocol, tuple.key.clone()), id);
            self.tuples.insert(id, tuple);
        }
    }

    /// Tell anew which connections were silent for long at the time `before`. A checkpoint does
    /// not say it, and a member must be the same with one or without.
    fn set_aside(&mut self, before: Option<i128>) {
        self.silent.clear();
        self.by_time.clear();
        self.untimed.clear();
        for (&id, tuple) in &self.tuples {
            if !tuple.ends_idle(self.rules.window == SequenceWindow::Frontier) {
                continue;
            }
            let frame = tuple.last_frame;
            let pause = before.zip(tuple.last_ns).map(|(now, last)| now - last);
            let long = pause.is_some_and(|p| p > self.rules.idle_ns);
            if tuple.set_back || long && self.endures(tuple) {
                self.silent.insert((frame, id));
            } else {
                match tuple.last_ns {
                    Some(last) => self.by_time.insert((tuple.interface(), last, id)),
                    None => self.untimed.insert((frame, id)),
                };
            }
        }
    }

    /// Sessions that left the ledger since the last call.
    pub fn take_ended(&mut self) -> Vec<Session> {
        std::mem::take(&mut self.ended)
    }

    /// End every tuple that is idle at this packet. Frames say nothing about how long a tuple was
    /// silent: a busy capture has very many of them in a second. So they only count for a tuple
    /// without a time.
    ///
    /// The packets of others show the time on the clock of their interface, if enough of them
    /// agree. A tuple's own next packet needs no other (`pause`).
    pub fn sweep(&mut self, frame: u64, interface: Interface, now: Option<i128>) -> Result<()> {
        self.frame = frame;
        while let Some(&(last, id)) = self.untimed.first() {
            if frame.saturating_sub(last) <= self.idle_frames {
                break;
            }
            self.retire(id, End::IdleFrames)?;
        }
        let Some(now) = now else {
            return Ok(());
        };
        self.clock.add(now);
        let clock = self.clocks.entry(interface).or_default();
        clock.add(now);
        // There is no hurry, and this takes a moment.
        let due = clock.packets % AGREE as u64 == 0;
        let now = clock.now().filter(|_| due);
        now.map_or(Ok(()), |now| self.sweep_until(interface, now))
    }

    /// The same at the end of a file.
    pub(crate) fn sweep_all(&mut self) -> Result<()> {
        for (interface, clock) in std::mem::take(&mut self.clocks) {
            let now = clock.at_end();
            now.map_or(Ok(()), |now| self.sweep_until(interface, now))?;
        }
        Ok(())
    }

    /// End the tuples on interfaces without any more packets as well. The clock of others need not
    /// be theirs, so this is only for a full ledger.
    fn sweep_silent(&mut self) -> Result<()> {
        let Some(now) = self.clock.now() else {
            return Ok(());
        };
        let mut next = self.by_time.first().map(|first| first.0);
        while let Some(interface) = next {
            self.sweep_until(interface, now)?;
            let after = (interface, i128::MAX, u64::MAX);
            next = self.by_time.range(after..).next().map(|first| first.0);
        }
        Ok(())
    }

    fn sweep_until(&mut self, interface: Interface, now: i128) -> Result<()> {
        let idle_ns = self.rules.idle_ns;
        let idle = |&(_, last, _): &(Interface, i128, u64)| now.saturating_sub(last) > idle_ns;
        // No packet comes any more on an interface of an earlier section.
        while let Some(&(_, _, id)) = self
            .by_time
            .first()
            .filter(|t| t.0 .0 < interface.0 && idle(t))
        {
            self.retire(id, End::IdleTime)?;
        }
        let ours = (interface, i128::MIN, 0)..=(interface, i128::MAX, u64::MAX);
        while let Some(&(_, _, id)) = self.by_time.range(ours.clone()).next().filter(|t| idle(t)) {
            self.retire(id, End::IdleTime)?;
        }
        Ok(())
    }

    /// The latest session of a tuple that is more than an opening SYN, if one is.
    fn latest(&self, tuple: &Tuple) -> Option<u64> {
        let opening = |birth: &u64| {
            let state = self.sessions.get(birth).and_then(|s| s.tcp.as_ref());
            state.is_some_and(GenerationState::opening)
        };
        let mut sessions = tuple.sessions.iter().rev().copied();
        sessions
            .find(|birth| !opening(birth))
            .or_else(|| tuple.sessions.last().copied())
    }
    /// Whether a session of a tuple can go on after any silence.
    fn endures(&self, tuple: &Tuple) -> bool {
        let sessions = tuple.sessions.iter().rev();
        let mut states = sessions.filter_map(|b| self.sessions.get(b)?.tcp.as_ref());
        // One that had data or ended leaves no other before it that goes on.
        let found = states.find(|state| state.endures() || state.settled());
        found.is_some_and(GenerationState::endures)
    }

    /// A tuple was silent for long: end it, or set it aside if it can go on.
    fn retire(&mut self, id: u64, end: End) -> Result<()> {
        let tuple = self.tuples.get(&id).ok_or_else(|| invariant("tuple"))?;
        if !self.endures(tuple) {
            return self.end_tuple(id, end);
        }
        let last = tuple.last_frame;
        self.unlist(id)?;
        self.silent.insert((last, id));
        while self.silent.len() > self.max_silent {
            self.cut_silent(self.frame)?;
        }
        Ok(())
    }

    /// End the connection that was silent longest. The next one on its tuple names it.
    fn cut_silent(&mut self, frame: u64) -> Result<bool> {
        let Some(&(_, id)) = self.silent.first() else {
            return Ok(false);
        };
        self.cuts += 1;
        self.end_tuple(id, End::LedgerCut { frame })?;
        Ok(true)
    }

    /// Take a tuple out of the lists of the idle rule.
    fn unlist(&mut self, id: u64) -> Result<()> {
        let tuple = self.tuples.get(&id).ok_or_else(|| invariant("tuple"))?;
        self.silent.remove(&(tuple.last_frame, id));
        match tuple.last_ns {
            Some(last) => self.by_time.remove(&(tuple.interface(), last, id)),
            None => self.untimed.remove(&(tuple.last_frame, id)),
        };
        Ok(())
    }

    /// The tuple of a unit, and whether that was silent for long. If it cannot go on, it has
    /// ended and the unit begins another. Without both times the packets of others tell it.
    fn pause(&mut self, ident: &(u8, FlowKey), time: Option<i128>) -> Result<Option<(u64, Pause)>> {
        let Some(&id) = self.ids.get(ident) else {
            return Ok(None);
        };
        let tuple = self.tuples.get(&id).ok_or_else(|| invariant("tuple"))?;
        let ends = tuple.ends_idle(self.rules.window == SequenceWindow::Frontier);
        let times = time.zip(tuple.last_ns);
        let pause = match times {
            Some((now, last)) if now.saturating_sub(last) > self.rules.idle_ns => Pause::Long,
            None if self.silent.contains(&(tuple.last_frame, id)) => Pause::Untimed,
            _ => Pause::Short,
        };
        if pause == Pause::Long && ends && !self.endures(tuple) {
            self.end_tuple(id, End::IdleTime)?;
            return Ok(None);
        }
        Ok(Some((id, if ends { pause } else { Pause::Short })))
    }

    /// End the connections of a tuple that were silent for long and cannot go on: a later one
    /// had data or ended, or they never came about. `this` one has the packet that is read now.
    fn end_superseded(&mut self, id: u64, this: u64, now: Moment) -> Result<()> {
        let tuple = self.tuples.get(&id).ok_or_else(|| invariant("tuple"))?;
        if !tuple.ends_idle(self.rules.window == SequenceWindow::Frontier) {
            return Ok(());
        }
        let state = |birth: &u64| self.sessions.get(birth).and_then(|s| s.tcp.as_ref());
        let settled = |birth: &u64| state(birth).is_some_and(GenerationState::settled);
        let last = tuple.sessions.iter().rposition(settled).unwrap_or(0);
        let over = |&(at, &birth): &(usize, &u64)| {
            birth != this
                && state(&birth).is_some_and(|state| {
                    !now.active(state, self.rules.idle_ns) && (at < last || !state.endures())
                })
        };
        let sessions = tuple.sessions.iter().enumerate();
        let ended: Vec<u64> = sessions.filter(over).map(|(_, &birth)| birth).collect();
        self.end_some(id, &ended, End::IdleTime)
    }

    /// Keep no more than [`MOST_ON_A_TUPLE`] connections of a tuple. Each packet is compared with
    /// all of them. The oldest attempt that nobody answered goes first.
    fn end_oldest(&mut self, id: u64, frame: u64) -> Result<()> {
        let tuple = self.tuples.get(&id).ok_or_else(|| invariant("tuple"))?;
        let frontier = self.rules.window == SequenceWindow::Frontier;
        if tuple.sessions.len() <= MOST_ON_A_TUPLE || !tuple.ends_idle(frontier) {
            return Ok(());
        }
        let state = |birth: &u64| self.sessions.get(birth).and_then(|s| s.tcp.as_ref());
        let earlier = &tuple.sessions[..MOST_ON_A_TUPLE];
        let attempt = |birth: &&u64| state(birth).is_some_and(GenerationState::opening);
        let oldest = *earlier.iter().find(attempt).unwrap_or(&earlier[0]);
        self.cuts += 1;
        self.end_some(id, &[oldest], End::LedgerCut { frame })
    }

    /// End some of the connections of a tuple, but not all.
    fn end_some(&mut self, id: u64, ended: &[u64], end: End) -> Result<()> {
        if ended.is_empty() {
            return Ok(());
        }
        self.unlist(id)?;
        let tuple = self.tuples.get_mut(&id).ok_or_else(|| invariant("tuple"))?;
        tuple.sessions.retain(|birth| !ended.contains(birth));
        // Those that stay can all be without a time. After the clock was set back the latest one
        // of a session is not the time where it goes on, but that of its state is.
        let left = tuple.sessions.iter().filter_map(|b| self.sessions.get(b));
        tuple.last_ns = left.filter_map(|s| s.tcp.as_ref()?.last_ns()).max();
        let (interface, frame, last_ns) = (tuple.interface(), tuple.last_frame, tuple.last_ns);
        self.list(id, interface, frame, last_ns);
        ended.iter().try_for_each(|&b| self.end_session(b, end))
    }

    /// End every session left, at the end of the capture.
    pub fn finish(&mut self) -> Result<()> {
        self.sweep_all()?;
        self.end_all(End::CaptureEnd)
    }

    pub(crate) fn boundary(&mut self) -> Result<()> {
        self.end_all(End::ChainBoundary)
    }

    /// The clock was set back before this frame, so no time says how long anything was silent. A
    /// TCP connection can still show by its numbers that it goes on ([`Self::rejoin`]).
    pub(crate) fn set_back(&mut self, frame: u64) -> Result<()> {
        self.frame = frame;
        let frontier = self.rules.window == SequenceWindow::Frontier;
        let ids: Vec<u64> = self.tuples.keys().copied().collect();
        for id in ids {
            let tuple = self.tuples.get(&id).ok_or_else(|| invariant("tuple"))?;
            let latest = self.latest(tuple).filter(|birth| {
                let state = self.sessions.get(birth).and_then(|s| s.tcp.as_ref());
                frontier && state.is_some_and(GenerationState::endures)
            });
            let Some(latest) = latest else {
                self.end_tuple(id, End::ChainBoundary)?;
                continue;
            };
            let others = tuple.sessions.iter().copied();
            let others: Vec<u64> = others.filter(|&birth| birth != latest).collect();
            self.end_some(id, &others, End::ChainBoundary)?;
            self.unlist(id)?;
            let tuple = self.tuples.get_mut(&id).ok_or_else(|| invariant("tuple"))?;
            tuple.set_back = true;
            self.silent.insert((tuple.last_frame, id));
        }
        while self.silent.len() > self.max_silent {
            self.cut_silent(frame)?;
        }
        Ok(())
    }

    /// The first segment of a tuple after the clock was set back. Its connection goes on if this
    /// is exactly the next one. Anything else can be of another connection, or from a file in the
    /// wrong place, and then it ended where the clock was set back.
    fn rejoin(
        &mut self,
        ident: &(u8, FlowKey),
        direction: usize,
        segment: &TcpSegment,
        time: Option<i128>,
    ) -> Result<()> {
        let id = self.ids.get(ident).copied();
        let Some((id, tuple)) = id.and_then(|id| Some((id, self.tuples.get(&id)?))) else {
            return Ok(());
        };
        if !tuple.set_back {
            return Ok(());
        }
        let latest = tuple.sessions.last().copied();
        let session = latest.and_then(|birth| self.sessions.get_mut(&birth));
        let state = session.and_then(|s| s.tcp.as_mut());
        let state = state.ok_or_else(|| invariant("tcp_generation"))?;
        if !state.next_exactly(direction, segment) {
            return self.end_tuple(id, End::ChainBoundary);
        }
        state.set_clock_back(time);
        self.unlist(id)?;
        let tuple = self.tuples.get_mut(&id).ok_or_else(|| invariant("tuple"))?;
        (tuple.set_back, tuple.last_ns) = (false, time);
        let (interface, frame) = (tuple.interface(), tuple.last_frame);
        self.list(id, interface, frame, time);
        Ok(())
    }

    fn end_all(&mut self, end: End) -> Result<()> {
        let ids: Vec<u64> = self.tuples.keys().copied().collect();
        for id in ids {
            self.end_tuple(id, end)?;
        }
        Ok(())
    }

    fn end_tuple(&mut self, id: u64, end: End) -> Result<()> {
        self.unlist(id)?;
        let tuple = self.tuples.remove(&id).ok_or_else(|| invariant("tuple"))?;
        let latest = self.latest(&tuple);
        self.by_frame.remove(&(tuple.last_frame, id));
        let ident = (tuple.protocol, tuple.key);
        self.ids.remove(&ident);
        if let (End::LedgerCut { .. } | End::ChainBoundary, Some(latest)) = (end, latest) {
            self.remember(ident, latest);
            if self.cut.len() > self.max_sessions {
                if let Some((_, oldest)) = self.cut_order.pop_first() {
                    self.cut.remove(&oldest);
                    self.forgotten_predecessors += 1;
                }
            }
        }
        tuple
            .sessions
            .into_iter()
            .try_for_each(|b| self.end_session(b, end))
    }

    fn end_session(&mut self, birth: u64, end: End) -> Result<()> {
        let ended = self.sessions.remove(&birth);
        let mut session = ended.ok_or_else(|| invariant("session"))?;
        session.end = end;
        self.ended.push(session);
        Ok(())
    }

    /// Remember the last session that a cut ended on `ident`, if it knows of none.
    fn remember(&mut self, ident: (u8, FlowKey), birth: u64) -> bool {
        let last = self.cut_order.last_key_value();
        let order = last.map_or(0, |(order, _)| order + 1);
        let known = self.cut.insert(ident.clone(), Cut { birth, order });
        self.cut_order.insert(order, ident);
        known.is_none()
    }

    /// Take the last session a cut ended on `ident`, out of both the map and
    /// the order that bounds it.
    fn recall(&mut self, ident: &(u8, FlowKey)) -> Option<u64> {
        let Cut { birth, order } = self.cut.remove(ident)?;
        self.cut_order.remove(&order);
        Some(birth)
    }

    /// Room for one more session. What was silent for long goes first, then under
    /// [`LedgerFull::Cut`] the tuple seen least recently. Their sessions are marked cut.
    fn room(&mut self, frame: u64) -> Result<()> {
        if self.sessions.len() < self.max_sessions {
            return Ok(());
        }
        self.sweep_silent()?;
        if self.sessions.len() < self.max_sessions {
            return Ok(());
        }
        if self.cut_silent(frame)? {
            return Ok(());
        }
        if self.full == LedgerFull::Fail {
            return Err(Error::new(
                ErrorCode::LimitExceeded,
                frame,
                "index_sessions",
                "the session ledger is full; raise --max-sessions or choose --ledger-full cut",
            ));
        }
        let &(_, id) = self
            .by_frame
            .first()
            .ok_or_else(|| invariant("ledger_order"))?;
        self.cuts += 1;
        self.end_tuple(id, End::LedgerCut { frame })
    }

    fn touch(&mut self, id: u64, frame: u64, time: Option<i128>) -> Result<()> {
        let frontier = self.rules.window == SequenceWindow::Frontier;
        self.unlist(id)?;
        let tuple = self.tuples.get_mut(&id).ok_or_else(|| invariant("tuple"))?;
        self.by_frame.remove(&(tuple.last_frame, id));
        tuple.last_frame = tuple.last_frame.max(frame);
        tuple.last_ns = match (tuple.last_ns, time) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        if tuple.ends_idle(frontier) {
            let (interface, frame, last_ns) = (tuple.interface(), tuple.last_frame, tuple.last_ns);
            self.by_frame.insert((frame, id));
            self.list(id, interface, frame, last_ns);
        }
        Ok(())
    }

    /// Put a tuple in the lists of the idle rule.
    fn list(&mut self, id: u64, interface: Interface, last_frame: u64, last_ns: Option<i128>) {
        match last_ns {
            Some(last) => self.by_time.insert((interface, last, id)),
            None => self.untimed.insert((last_frame, id)),
        };
    }

    /// Start a session on the tuple `ident` (creating the tuple if needed).
    #[allow(clippy::too_many_arguments)]
    fn create(
        &mut self,
        ident: (u8, FlowKey),
        direction: usize,
        unit: &Unit,
        community: String,
        tcp: Option<GenerationState>,
    ) -> Result<u64> {
        // The tuple's own cut is recalled before making room, so making room
        // can neither forget it nor count it forgotten, and again after,
        // since making room may cut this very tuple.
        let earlier = self.recall(&ident);
        self.room(unit.frame)?;
        let predecessor = self.recall(&ident).or(earlier);
        if self.sessions.contains_key(&unit.frame) {
            return Err(invariant("birth_frame"));
        }
        let birth = unit.frame;
        let id = self.add_birth(&ident, birth)?;
        self.sessions.insert(
            birth,
            Session {
                birth_frame: birth,
                protocol: ident.0,
                key: ident.1,
                initiator: direction,
                community_id: community,
                packets: [0; 2],
                bytes: [0; 2],
                first_ns: None,
                last_ns: None,
                packets_without_timestamp: 0,
                first_frame: unit.first_frame,
                last_frame: unit.last_frame,
                ambiguous_frames: 0,
                ambiguous_in_member: false,
                ambiguous_first_frame: None,
                tcp,
                late_syn_after_data: false,
                provisional_starts: [None; 2],
                rotation_pending: [false; 2],
                rotation_gap: false,
                probe: ProbeState::default(),
                predecessor,
                end: End::CaptureEnd,
            },
        );
        self.peak_sessions = self.peak_sessions.max(self.sessions.len());
        Ok(id)
    }

    fn add_birth(&mut self, ident: &(u8, FlowKey), birth: u64) -> Result<u64> {
        let id = match self.ids.get(ident) {
            Some(&id) => id,
            None => {
                self.ids.insert(ident.clone(), birth);
                self.tuples.insert(
                    birth,
                    Tuple {
                        protocol: ident.0,
                        key: ident.1.clone(),
                        sessions: Vec::new(),
                        last_frame: birth,
                        last_ns: None,
                        set_back: false,
                    },
                );
                birth
            }
        };
        self.tuples
            .get_mut(&id)
            .ok_or_else(|| invariant("tuple"))?
            .sessions
            .push(birth);
        Ok(id)
    }

    fn count(&mut self, birth: u64, direction: usize, unit: &Unit) -> Result<()> {
        let s = self
            .sessions
            .get_mut(&birth)
            .ok_or_else(|| invariant("session"))?;
        s.packets[direction] = s.packets[direction]
            .checked_add(unit.packets)
            .ok_or_else(|| Error::limit("index_packets"))?;
        s.bytes[direction] = s.bytes[direction]
            .checked_add(unit.payload_bytes)
            .ok_or_else(|| Error::limit("index_payload_bytes"))?;
        s.packets_without_timestamp = s
            .packets_without_timestamp
            .checked_add(unit.untimed)
            .ok_or_else(|| Error::limit("index_packets"))?;
        s.first_frame = s.first_frame.min(unit.first_frame);
        s.last_frame = s.last_frame.max(unit.last_frame);
        if let Some(first) = unit.first_ns {
            s.first_ns = Some(s.first_ns.map_or(first, |t| t.min(first)));
        }
        if let Some(last) = unit.last_ns {
            s.last_ns = Some(s.last_ns.map_or(last, |t| t.max(last)));
        }
        Ok(())
    }

    /// A TCP segment: the tracker's decision over the tuple's generations.
    pub fn tcp(&mut self, scope: Scope, segment: &TcpSegment, unit: &Unit) -> Result<Outcome> {
        let (key, direction) = FlowKey::new(scope, segment.source, segment.destination);
        let ident = (6u8, key);
        self.rejoin(&ident, direction, segment, unit.time)?;
        let (id, pause) = self.pause(&ident, unit.time)?.unzip();
        let mut progress = pause.is_some_and(|pause| pause != Pause::Short);
        let now = Moment {
            time: unit.time,
            silent: pause == Some(Pause::Untimed),
        };
        let generations: Vec<u64> = id
            .and_then(|id| self.tuples.get(&id))
            .map_or_else(Vec::new, |t| t.sessions.clone());
        let decision = {
            let states = generations
                .iter()
                .map(|birth| {
                    self.sessions
                        .get(birth)
                        .and_then(|s| s.tcp.as_ref())
                        .ok_or_else(|| invariant("tcp_generation"))
                })
                .collect::<Result<Vec<_>>>()?;
            decide(
                states.len(),
                |g| states[g],
                self.rules,
                self.ordinal,
                now,
                segment,
                direction,
            )?
        };
        let (birth, id) = match decision {
            Decision::Existing(g) => {
                let id = id.ok_or_else(|| invariant("tuple"))?;
                (generations[g], id)
            }
            Decision::New { midstream } => {
                progress = true;
                let community = community_id(
                    self.seed,
                    segment.source.address,
                    segment.destination.address,
                    6,
                    Ports::Transport(segment.source.port, segment.destination.port),
                );
                let state = GenerationState::new(midstream);
                let id = self.create(ident, direction, unit, community, Some(state))?;
                self.end_oldest(id, unit.frame)?;
                (unit.frame, id)
            }
            Decision::Ambiguous(candidates) => {
                let mut births = Vec::with_capacity(candidates.len());
                for g in candidates {
                    let birth = generations[g];
                    let s = self
                        .sessions
                        .get_mut(&birth)
                        .ok_or_else(|| invariant("session"))?;
                    s.ambiguous_in_member = true;
                    s.ambiguous_frames = s
                        .ambiguous_frames
                        .checked_add(unit.packets)
                        .ok_or_else(|| Error::limit("index_packets"))?;
                    s.ambiguous_first_frame = Some(
                        s.ambiguous_first_frame
                            .map_or(unit.first_frame, |f| f.min(unit.first_frame)),
                    );
                    births.push(birth);
                }
                return Ok(Outcome::Ambiguous {
                    births,
                    scope_key: scope_key(6, &ident.1)?,
                });
            }
            Decision::Unassigned(reason) => return Ok(Outcome::Unassigned(reason)),
        };
        let ordinal = self.ordinal;
        let session = self
            .sessions
            .get_mut(&birth)
            .ok_or_else(|| invariant("session"))?;
        let state = session
            .tcp
            .as_mut()
            .ok_or_else(|| invariant("tcp_generation"))?;
        if !state.syn_observed()[direction] {
            let range = &mut session.provisional_starts[direction];
            if segment.syn() {
                if range
                    .is_some_and(|r| !r.fits(segment.data_sequence(), self.rules.max_stream_span))
                {
                    return Err(Error::new(
                        ErrorCode::SequenceAmbiguous,
                        unit.frame,
                        "index_tcp_late_syn_displacement",
                        "a late SYN would displace an earlier assigned payload or FIN",
                    ));
                }
                *range = None;
                session.late_syn_after_data |= state.extent_observed()[direction];
            } else if self.rules.window == SequenceWindow::Anchor
                && segment.contributes_stream_extent()
            {
                Starts::record(range, segment.data_sequence());
            }
        }
        if session.rotation_pending[direction] && segment.contributes_stream_extent() {
            session.rotation_pending[direction] = false;
            session.rotation_gap |= state.starts_beyond_frontier(direction, segment);
        }
        let settled = state.settled();
        state.record(
            direction,
            segment,
            unit.time,
            ordinal,
            self.rules.max_stream_span,
        );
        progress |= state.settled() != settled;
        if state.provisional_fins() > self.max_provisional_fins {
            return Err(Error::new(
                ErrorCode::LimitExceeded,
                unit.frame,
                "index_tcp_provisional_fins",
                "a TCP generation recorded more distinct FIN positions before its SYN than \
                 --tcp-provisional-fins allows",
            ));
        }
        session.probe.tcp(direction, segment, self.max_probe_bytes);
        self.ordinal = self
            .ordinal
            .checked_add(1)
            .ok_or_else(|| Error::limit("index_tcp_ordinal"))?;
        self.count(birth, direction, unit)?;
        self.touch(id, unit.frame, unit.time)?;
        if progress {
            self.end_superseded(id, birth, now)?;
        }
        Ok(Outcome::Assigned(birth))
    }

    pub(crate) fn udp(
        &mut self,
        scope: Scope,
        udp: &pcap_evidence_core::wire::UdpDatagram,
        unit: &Unit,
    ) -> Result<Outcome> {
        let ports = Ports::Transport(udp.source.port, udp.destination.port);
        let outcome = self.other(17, scope, udp.source, udp.destination, ports, unit)?;
        if let Outcome::Assigned(birth) = outcome {
            let s = self
                .sessions
                .get_mut(&birth)
                .ok_or_else(|| invariant("session"))?;
            let direction = usize::from(udp.source != s.key.a);
            s.probe.udp(
                direction,
                udp.source.port,
                udp.destination.port,
                udp.payload.data(),
                self.max_probe_bytes,
            );
        }
        Ok(outcome)
    }

    /// A unit of any other transport: the tuple's open session, or a new one.
    pub fn other(
        &mut self,
        protocol: u8,
        scope: Scope,
        source: Endpoint,
        destination: Endpoint,
        ports: Ports,
        unit: &Unit,
    ) -> Result<Outcome> {
        let (key, direction) = match ports {
            Ports::Icmp { kind, code } if icmp_ports(protocol, kind, code).2 => (
                FlowKey {
                    scope,
                    a: source,
                    b: destination,
                },
                0,
            ),
            _ => FlowKey::new(scope, source, destination),
        };
        let ident = (protocol, key);
        let existing = self
            .pause(&ident, unit.time)?
            .and_then(|(id, _)| Some((id, *self.tuples.get(&id)?.sessions.last()?)));
        let (id, birth) = match existing {
            Some(found) => found,
            None => {
                let community = community_id(
                    self.seed,
                    source.address,
                    destination.address,
                    protocol,
                    ports,
                );
                let id = self.create(ident, direction, unit, community, None)?;
                (id, unit.frame)
            }
        };
        self.count(birth, direction, unit)?;
        self.touch(id, unit.frame, unit.time)?;
        Ok(Outcome::Assigned(birth))
    }
}

fn invariant(field: &'static str) -> Error {
    Error::new(ErrorCode::Invariant, 0, field, "session ledger invariant")
}
