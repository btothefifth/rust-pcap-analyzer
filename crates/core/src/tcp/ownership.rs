//! Which generation of a tuple may own a TCP segment.
//!
//! The search is shared by every driver that keeps TCP generations: an opening
//! SYN repeats an open generation's SYN, completes a simultaneous open, is the
//! one that a captured SYN-ACK answered, or starts a new generation; any other segment with no earlier generation starts
//! one midstream; otherwise every existing generation is classified and the
//! policy reads the resulting [`Survey`]. An [`OwnershipPolicy`] says what each
//! generation holds, where a segment would sit in it, and how a survey resolves.
//! [`crate::tcp::TcpTracker`] resolves to at most one owner; the disk history
//! keeps every placement as an alternative.
use crate::wire::TcpSegment;
use crate::Result;

/// The header fields that decide ownership, read once from the TCP header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Control {
    /// 0 when the segment travels from the lower endpoint of its tuple.
    pub direction: usize,
    pub sequence: u32,
    pub acknowledgement: u32,
    pub flags: u8,
}

impl Control {
    pub fn of(segment: &TcpSegment, direction: usize) -> Self {
        Self {
            direction,
            sequence: segment.sequence,
            acknowledgement: segment.acknowledgement,
            flags: segment.flags,
        }
    }
    pub fn syn(&self) -> bool {
        self.flags & 0x02 != 0
    }
    pub fn ack(&self) -> bool {
        self.flags & 0x10 != 0
    }
    pub fn fin(&self) -> bool {
        self.flags & 0x01 != 0
    }
    pub fn rst(&self) -> bool {
        self.flags & 0x04 != 0
    }
    /// The sequence number of the first payload byte: a SYN consumes one.
    pub fn data_sequence(&self) -> u32 {
        self.sequence.wrapping_add(u32::from(self.syn()))
    }
    /// A SYN without ACK: the first segment of a handshake.
    pub fn opening(&self) -> bool {
        self.syn() && !self.ack()
    }
    /// The direction the segment's peer sends in.
    pub fn peer(&self) -> usize {
        1 - self.direction
    }
}

/// What one existing generation holds, as far as the shared search needs it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Handshake {
    /// The observed SYN sequence number per direction.
    pub syn: [Option<u32>; 2],
    /// The generation began without an observed opening SYN.
    pub midstream: bool,
    /// The generation may still take a segment: no close was observed and,
    /// under a policy with an idle horizon, it has not expired.
    pub open: bool,
    /// Nothing beyond the handshake has been placed in the generation yet.
    pub quiet: bool,
    /// Where the stream of a direction starts whose own SYN was not observed, if the
    /// peer's SYN-ACK or the first segment says so. None under a policy that takes no
    /// opening SYN after its answer.
    pub start: [Option<u32>; 2],
}

impl Handshake {
    /// The latest generation can take an opening SYN as its missing peer SYN.
    fn accepts_simultaneous_open(&self, direction: usize) -> bool {
        self.open
            && self.quiet
            && !self.midstream
            && self.syn[direction].is_none()
            && self.syn[1 - direction].is_some()
    }
    /// The capture can hold the answer to an opening SYN before that SYN, for example if
    /// it merges two taps.
    fn answers(&self, segment: &Control) -> bool {
        self.open
            && self.syn[segment.direction].is_none()
            && self.syn[segment.peer()].is_some()
            && self.start[segment.direction] == Some(segment.data_sequence())
    }
}

/// How an existing generation relates to a segment that does not open a handshake.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Class {
    /// Beyond the policy's idle horizon.
    Expired,
    /// Not a possible owner.
    Excluded,
    /// The segment's SYN or acknowledgement belongs to another handshake.
    /// `open` reports whether this contradicts a generation still open.
    ConflictingSyn { open: bool },
    /// A possible owner that is open; its placements were appended.
    Open,
    /// A possible owner whose close was observed; its placements were
    /// appended. `final_ack` marks the exact final ACK of a two-sided teardown.
    Closed { final_ack: bool },
}

/// One placement of the segment in one generation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Candidate<P> {
    /// Index of the generation in the tuple's history, oldest first.
    pub generation: usize,
    /// The generation was classified [`Class::Closed`].
    pub closed: bool,
    pub placement: P,
}

/// Every existing generation classified for one segment.
#[derive(Clone, Debug)]
pub struct Survey<P> {
    /// Placements in generation order.
    pub candidates: Vec<Candidate<P>>,
    /// Closed generations whose teardown this segment acknowledges exactly.
    pub final_ack: Vec<usize>,
    /// A generation still open was contradicted by the segment's handshake fields.
    pub conflicting_syn: bool,
    /// Every generation is beyond the idle horizon.
    pub all_expired: bool,
}

/// The policy's decision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Owner<P> {
    /// These placements in existing generations, in generation order. A
    /// policy that keeps alternatives may return none or several.
    Existing(Vec<Candidate<P>>),
    /// Start a generation.
    New { midstream: bool },
    /// No owner, for this reason.
    Unassigned(&'static str),
}

/// Which rule produced an [`Owner`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Basis {
    /// An opening SYN repeats the SYN of every returned open generation.
    RepeatedSyn,
    /// An opening SYN supplies the latest generation's missing peer SYN.
    SimultaneousOpen,
    /// The latest generation starts with the answer to this opening SYN.
    AnsweredSyn,
    /// An opening SYN starts a generation.
    ObservedSyn,
    /// The tuple has no generation and the segment does not open one.
    MissingInitialSyn,
    /// The policy resolved a [`Survey`].
    Survey,
}

/// What a driver's generations are and how it reads a survey.
pub trait OwnershipPolicy {
    /// Where a segment sits in a generation.
    type Placement;
    /// The number of generations the tuple has, oldest first.
    fn generations(&self) -> usize;
    fn handshake(&self, generation: usize) -> Handshake;
    /// Where an opening SYN sits in a generation that already holds it.
    fn origin(&self) -> Self::Placement;
    /// Classify an existing generation for a segment that does not open a
    /// handshake, appending every placement of a possible owner.
    fn classify(
        &self,
        generation: usize,
        segment: &Control,
        placements: &mut Vec<Self::Placement>,
    ) -> Result<Class>;
    fn resolve(&self, survey: Survey<Self::Placement>, segment: &Control)
        -> Owner<Self::Placement>;
}

/// The owner of `segment` among the policy's generations, and the rule that chose it.
pub fn owner<P: OwnershipPolicy + ?Sized>(
    policy: &P,
    segment: &Control,
) -> Result<(Owner<P::Placement>, Basis)> {
    let count = policy.generations();
    let direction = segment.direction;
    if segment.opening() {
        let repeated: Vec<_> = (0..count)
            .filter(|&i| {
                let h = policy.handshake(i);
                h.open && h.syn[direction] == Some(segment.sequence)
            })
            .map(|generation| Candidate {
                generation,
                closed: false,
                placement: policy.origin(),
            })
            .collect();
        if !repeated.is_empty() {
            return Ok((Owner::Existing(repeated), Basis::RepeatedSyn));
        }
        if let Some(generation) = count.checked_sub(1) {
            let latest = policy.handshake(generation);
            let basis = if latest.accepts_simultaneous_open(direction) {
                Some(Basis::SimultaneousOpen)
            } else {
                latest.answers(segment).then_some(Basis::AnsweredSyn)
            };
            if let Some(basis) = basis {
                let candidate = Candidate {
                    generation,
                    closed: false,
                    placement: policy.origin(),
                };
                return Ok((Owner::Existing(vec![candidate]), basis));
            }
        }
        return Ok((Owner::New { midstream: false }, Basis::ObservedSyn));
    }
    if count == 0 {
        return Ok((Owner::New { midstream: true }, Basis::MissingInitialSyn));
    }
    let mut survey = Survey {
        candidates: Vec::new(),
        final_ack: Vec::new(),
        conflicting_syn: false,
        all_expired: true,
    };
    let mut placements = Vec::new();
    for generation in 0..count {
        placements.clear();
        let class = policy.classify(generation, segment, &mut placements)?;
        survey.all_expired &= class == Class::Expired;
        let closed = match class {
            Class::Expired | Class::Excluded => continue,
            Class::ConflictingSyn { open } => {
                survey.conflicting_syn |= open;
                continue;
            }
            Class::Open => false,
            Class::Closed { final_ack } => {
                if final_ack {
                    survey.final_ack.push(generation);
                }
                true
            }
        };
        survey
            .candidates
            .extend(placements.drain(..).map(|placement| Candidate {
                generation,
                closed,
                placement,
            }));
    }
    Ok((policy.resolve(survey, segment), Basis::Survey))
}
