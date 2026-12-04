//! IP reassembly with the TCP loss witnesses it implies.
//!
//! One [`Reassembly`] owns a fragment reassembler and its cache of prefix
//! verdicts. Each admission returns the outcome together with the
//! [`ReassemblyEvent`]s a TCP tracker must apply. The classifier decides how a
//! prefix is read: [`DirectTcp`] reads the datagram's own transport header and
//! [`TunnelledTcp`] walks tunnels first. Each also carries the witness rules of
//! the driver it was extracted from; see [`WitnessRules`].
use crate::fragment::{FragmentNotice, FragmentOutcome, FragmentReassembler, NoInspection};
use crate::layers::{self, HeaderUse, PrefixHeader, TcpWitness};
use crate::provenance::PacketId;
use crate::tcp::{HeaderDisposition, TcpTracker};
use crate::wire::{self, ChecksumPolicy, Datagram, Scope, TcpHeader};
use crate::{ErrorCode, Limits, Result};

pub use crate::fragment::{Mode, PrefixInspector, ReassemblyStats};

/// The classification of a fragment set's contiguous prefix.
#[derive(Clone)]
pub enum PrefixVerdict {
    /// A TCP header whose extent may still be owed to reassembly.
    Pending(PrefixHeader),
    /// A structurally sound TCP header that fails checksum policy.
    Rejected(PrefixHeader),
    Unidentified,
}

impl PrefixVerdict {
    pub fn observation(&self) -> Option<(&PrefixHeader, HeaderDisposition)> {
        match self {
            Self::Pending(h) => Some((h, HeaderDisposition::AwaitingReassembly)),
            Self::Rejected(h) => Some((h, HeaderDisposition::RejectedPrefix)),
            Self::Unidentified => None,
        }
    }

    /// Whether later bytes can withdraw what this verdict told the tracker.
    pub fn reversible(&self) -> bool {
        match self {
            Self::Rejected(_) => true,
            Self::Pending(h) => h.witness.header.payload_len == Some(0),
            Self::Unidentified => false,
        }
    }

    /// The event that withdraws this verdict from `packets` once their set is disputed.
    pub fn retraction(&self, packets: &[PacketId]) -> Option<ReassemblyEvent> {
        let (header, _) = self.observation()?;
        self.reversible().then(|| ReassemblyEvent::Invalidate {
            scope: header.witness.scope.clone(),
            header: header.witness.header,
            packets: packets.to_vec(),
        })
    }
}

/// A change a reassembly admission makes to TCP loss attribution.
pub enum ReassemblyEvent {
    /// A header seen in one packet whose payload may be owed to reassembly.
    Observe {
        witness: TcpWitness,
        disposition: HeaderDisposition,
    },
    /// Re-mark the pending extents of `packets` after their prefix was reclassified.
    Refine {
        scope: Scope,
        header: TcpHeader,
        packets: Vec<PacketId>,
        rejected: bool,
    },
    /// Return the pending extents of `packets` to possible payload.
    Invalidate {
        scope: Scope,
        header: TcpHeader,
        packets: Vec<PacketId>,
    },
    /// Release the provisional witnesses held for `packets`.
    Resolve {
        scope: Scope,
        header: TcpHeader,
        packets: Vec<PacketId>,
    },
}

impl ReassemblyEvent {
    pub fn apply(self, tracker: &mut TcpTracker, time: Option<i128>) -> Result<()> {
        match self {
            Self::Observe {
                witness,
                disposition,
            } => tracker.observe_header(
                witness.scope,
                witness.packet,
                time,
                witness.header,
                disposition,
            )?,
            Self::Refine {
                scope,
                header,
                packets,
                rejected,
            } => tracker.set_reassembly_prefix_rejected(&scope, header, &packets, rejected),
            Self::Invalidate {
                scope,
                header,
                packets,
            } => tracker.invalidate_reassembly_extent(&scope, header, &packets),
            Self::Resolve {
                scope,
                header,
                packets,
            } => {
                tracker.resolve_reassembly(scope, header, &packets);
            }
        }
        Ok(())
    }
}

/// Where the witness rules of the two drivers differ. Each field names the
/// behaviour of the snapshot engine when true and of the streaming engine when
/// false; neither is preferred here.
#[derive(Clone, Copy, Debug)]
pub struct WitnessRules {
    /// An arriving offset-zero fragment witnesses a header only when its own
    /// bytes identify one, and it remains the witness of a cached verdict.
    /// Otherwise a cached verdict picks the witness by header position.
    pub arrival_needs_own_header: bool,
    /// The arrival's witness survives an inspection of the set's prefix that
    /// identifies no header.
    pub arrival_outlives_unidentified_prefix: bool,
    /// Completing a set releases the witnesses of a prefix rejected earlier.
    pub completion_resolves_rejection: bool,
}

/// Reads TCP identity from a datagram or a fragment set's prefix.
pub trait TcpPrefixClassifier {
    /// Classify `prefix`. `complete` marks a prefix that ends the datagram;
    /// `previous` is the set's last retained verdict. Returns the next prefix
    /// length worth inspecting, or None once more bytes cannot change the verdict.
    fn classify(
        &self,
        prefix: &Datagram,
        complete: bool,
        previous: Option<&PrefixVerdict>,
    ) -> (Option<usize>, PrefixVerdict);
    /// The header in the agreed prefix of a disputed set, for loss attribution only.
    fn agreed(&self, prefix: &Datagram) -> Result<Option<TcpWitness>>;
    /// Whether the set keeps `verdict` for reuse and for its later admissions.
    fn retains(&self, verdict: &PrefixVerdict) -> bool;
    fn rules(&self) -> WitnessRules;
}

/// The snapshot classification: the datagram's own TCP header, no tunnels. Only
/// reversible verdicts are retained.
#[derive(Clone, Copy)]
pub struct DirectTcp {
    pub policy: ChecksumPolicy,
}

impl TcpPrefixClassifier for DirectTcp {
    fn classify(
        &self,
        prefix: &Datagram,
        _: bool,
        _: Option<&PrefixVerdict>,
    ) -> (Option<usize>, PrefixVerdict) {
        match wire::inspect_tcp_header(prefix) {
            Ok(Some(observation)) => {
                let header = PrefixHeader::direct(prefix, &observation);
                let verdict = if observation.pending_extent(self.policy).is_some() {
                    PrefixVerdict::Pending(header)
                } else {
                    PrefixVerdict::Rejected(header)
                };
                (None, verdict)
            }
            Ok(None) => (None, PrefixVerdict::Unidentified),
            Err(e) => (
                (e.code == ErrorCode::Truncated).then(|| prefix.payload.len() + 1),
                PrefixVerdict::Unidentified,
            ),
        }
    }

    fn agreed(&self, prefix: &Datagram) -> Result<Option<TcpWitness>> {
        Ok(
            wire::inspect_tcp_header(prefix)?.map(|observation| TcpWitness {
                scope: prefix.scope.clone(),
                header: observation.header,
                packet: observation.packet,
            }),
        )
    }

    fn retains(&self, verdict: &PrefixVerdict) -> bool {
        verdict.reversible()
    }

    fn rules(&self) -> WitnessRules {
        WitnessRules {
            arrival_needs_own_header: true,
            arrival_outlives_unidentified_prefix: true,
            completion_resolves_rejection: true,
        }
    }
}

/// The streaming classification: walk at most `max_depth` tunnels to a TCP
/// header. Every verdict is retained.
#[derive(Clone, Copy)]
pub struct TunnelledTcp {
    pub policy: ChecksumPolicy,
    pub max_depth: usize,
}

impl TcpPrefixClassifier for TunnelledTcp {
    fn classify(
        &self,
        prefix: &Datagram,
        complete: bool,
        previous: Option<&PrefixVerdict>,
    ) -> (Option<usize>, PrefixVerdict) {
        let purpose = if complete {
            HeaderUse::Loss(self.policy)
        } else {
            HeaderUse::Pending(self.policy)
        };
        let (next, verdict) = self.walk(prefix, purpose);
        // A settled prefix that no longer identifies a header keeps the
        // earlier identity, now as rejected evidence.
        if next.is_none() && matches!(verdict, PrefixVerdict::Unidentified) {
            if let Some((earlier, _)) = previous.and_then(PrefixVerdict::observation) {
                return (next, PrefixVerdict::Rejected(earlier.clone()));
            }
        }
        (next, verdict)
    }

    fn agreed(&self, prefix: &Datagram) -> Result<Option<TcpWitness>> {
        Ok(layers::agreed_tcp_header(prefix, self.max_depth)?.map(|h| h.witness))
    }

    fn retains(&self, _: &PrefixVerdict) -> bool {
        true
    }

    fn rules(&self) -> WitnessRules {
        WitnessRules {
            arrival_needs_own_header: false,
            arrival_outlives_unidentified_prefix: false,
            completion_resolves_rejection: false,
        }
    }
}

impl TunnelledTcp {
    /// Classify without regard to an earlier verdict.
    pub fn walk(&self, datagram: &Datagram, purpose: HeaderUse) -> (Option<usize>, PrefixVerdict) {
        let mut next = None;
        match layers::inspect_scheduled_tcp_path(datagram, self.max_depth, purpose, &mut next) {
            Ok(Some(header)) => return (next, PrefixVerdict::Pending(header)),
            Err(e) if e.code == ErrorCode::Truncated => {
                return (
                    Some(datagram.payload.len() + 1),
                    PrefixVerdict::Unidentified,
                )
            }
            _ => {}
        }
        // Recheck structural bounds before retaining an identity rejected by
        // checksum policy. A permissive walk is only for retiring existing evidence.
        match layers::agreed_tcp_header(datagram, self.max_depth) {
            Ok(Some(header)) => (None, PrefixVerdict::Rejected(header)),
            Err(e) if e.code == ErrorCode::Truncated => (
                Some(datagram.payload.len() + 1),
                PrefixVerdict::Unidentified,
            ),
            _ => (None, PrefixVerdict::Unidentified),
        }
    }
}

/// The result of one admission. Apply `retraction`, then `events`, in order.
pub struct Push {
    /// Withdraws the verdict of a set that became disputed.
    pub retraction: Option<ReassemblyEvent>,
    pub outcome: Result<FragmentOutcome>,
    pub events: Vec<ReassemblyEvent>,
}

impl Push {
    /// Apply everything to one tracker. A failed admission applies nothing.
    pub fn apply(self, tracker: &mut TcpTracker, time: Option<i128>) -> Result<FragmentOutcome> {
        let outcome = self.outcome?;
        for event in self.retraction.into_iter().chain(self.events) {
            event.apply(tracker, time)?;
        }
        Ok(outcome)
    }
}

/// A fragment set that expired or was abandoned, with the rejected header its
/// prefix last carried.
pub struct Retired {
    pub notice: FragmentNotice,
    pub rejected: Option<PrefixHeader>,
}

impl Retired {
    /// The event that releases the rejected header's witnesses, if any.
    pub fn resolution(&self) -> Option<ReassemblyEvent> {
        let header = self.rejected.as_ref()?;
        Some(ReassemblyEvent::Resolve {
            scope: header.witness.scope.clone(),
            header: header.witness.header,
            packets: self.notice.packets.clone(),
        })
    }
}

fn retired(notice: FragmentNotice, verdict: Option<PrefixVerdict>) -> Retired {
    Retired {
        notice,
        rejected: match verdict {
            Some(PrefixVerdict::Rejected(header)) => Some(header),
            _ => None,
        },
    }
}

/// IP reassembly for one tunnel context, with its prefix verdicts.
pub struct Reassembly {
    sets: FragmentReassembler<PrefixVerdict>,
}

impl Reassembly {
    pub fn new(limits: Limits) -> Self {
        Self {
            sets: FragmentReassembler::with_prefix_cache(limits),
        }
    }

    pub fn stats(&self) -> ReassemblyStats {
        self.sets.stats()
    }

    /// The last verdict retained for `datagram`'s fragment set.
    pub fn prefix_verdict(&self, datagram: &Datagram) -> Option<&PrefixVerdict> {
        self.sets.last_prefix_verdict(datagram)
    }

    pub fn expire(&mut self, frame: u64) -> Vec<Retired> {
        self.sets.expire_with(frame, retired)
    }

    pub fn finish(self) -> Vec<Retired> {
        self.sets.finish_with(retired)
    }

    /// Admit one datagram without classifying prefixes or enclosing
    /// contributors ([`Mode::Replay`], the v1 history journal ordering). A
    /// set admitted this way must not be pushed with a classifier.
    pub fn replay(&mut self, datagram: Datagram, frame: u64) -> Result<FragmentOutcome> {
        self.sets
            .admit(datagram, frame, &[], Mode::Replay, &mut NoInspection)
            .outcome
    }

    /// Admit one datagram. A classifier must be used for a set's whole life.
    pub fn push(
        &mut self,
        datagram: Datagram,
        frame: u64,
        ancestors: &[PacketId],
        classifier: &dyn TcpPrefixClassifier,
    ) -> Push {
        if datagram.fragment.is_none() {
            // An unfragmented datagram is delivered without inspection.
            let pushed =
                self.sets
                    .admit(datagram, frame, ancestors, Mode::Replay, &mut NoInspection);
            return Push {
                retraction: None,
                outcome: pushed.outcome,
                events: Vec::new(),
            };
        }
        let rules = classifier.rules();
        let previous = self.sets.last_prefix_verdict(&datagram).cloned();
        let arrival = self.arrival(&datagram, classifier, rules);
        let mut inspection = Inspection {
            classifier,
            rules,
            previous: previous.as_ref(),
            arrival,
            resolved: None,
            refine: Vec::new(),
            agreed: None,
        };
        let pushed = self
            .sets
            .admit(datagram, frame, ancestors, Mode::Observing, &mut inspection);
        let quarantined = pushed.disputed.is_some();
        let retraction = pushed
            .disputed
            .and_then(|d| d.retracted?.retraction(&d.packets));
        let events = match &pushed.outcome {
            Ok(FragmentOutcome::Complete(_, packets)) => {
                match (rules.completion_resolves_rejection, &previous) {
                    (true, Some(PrefixVerdict::Rejected(earlier))) => {
                        vec![ReassemblyEvent::Resolve {
                            scope: earlier.witness.scope.clone(),
                            header: earlier.witness.header,
                            packets: packets.clone(),
                        }]
                    }
                    _ => Vec::new(),
                }
            }
            Ok(FragmentOutcome::Pending) => inspection.conclude(quarantined, true),
            Ok(FragmentOutcome::Rejected(_)) | Err(_) => inspection.conclude(quarantined, false),
        };
        Push {
            retraction,
            outcome: pushed.outcome,
            events,
        }
    }

    /// The header an offset-zero fragment witnesses before its set is inspected.
    fn arrival(
        &self,
        datagram: &Datagram,
        classifier: &dyn TcpPrefixClassifier,
        rules: WitnessRules,
    ) -> Option<(TcpWitness, HeaderDisposition)> {
        let first = datagram.fragment.as_ref().is_some_and(|f| f.offset == 0);
        if !first {
            return None;
        }
        let cached = self.sets.cached_prefix(datagram);
        if rules.arrival_needs_own_header {
            // The arriving packet keeps its own identity even when identical
            // bytes inherit the set's earlier checksum or length decision.
            let (_, own) = classifier.classify(datagram, false, None);
            let packet = own.observation()?.0.witness.packet;
            let (header, disposition) = cached.unwrap_or(&own).observation()?;
            return Some((
                TcpWitness {
                    packet,
                    ..header.witness.clone()
                },
                disposition,
            ));
        }
        let classified;
        let verdict = match cached {
            Some(cached) => cached,
            None => {
                classified = classifier.classify(datagram, false, None).1;
                &classified
            }
        };
        let (header, disposition) = verdict.observation()?;
        Some((header.witness_for(datagram), disposition))
    }
}

/// Collects the witnesses of one admission while the reassembler inspects it.
struct Inspection<'a> {
    classifier: &'a dyn TcpPrefixClassifier,
    rules: WitnessRules,
    previous: Option<&'a PrefixVerdict>,
    arrival: Option<(TcpWitness, HeaderDisposition)>,
    resolved: Option<(Scope, TcpHeader, Vec<PacketId>)>,
    refine: Vec<PacketId>,
    agreed: Option<TcpWitness>,
}

impl PrefixInspector<PrefixVerdict> for Inspection<'_> {
    fn inspect(
        &mut self,
        prefix: &Datagram,
        contributors: &[PacketId],
    ) -> (Option<usize>, Option<PrefixVerdict>) {
        let complete =
            prefix.fragment.is_none() && prefix.payload.len() == prefix.declared_payload_len;
        let (next, verdict) = self.classifier.classify(prefix, complete, self.previous);
        let arriving = match verdict.observation() {
            Some(_) => self.arrival.take(),
            None if self.rules.arrival_outlives_unidentified_prefix => None,
            None => self.arrival.take(),
        }
        .map(|(witness, _)| witness.packet);
        if let Some((candidate, current)) = verdict.observation() {
            let TcpWitness {
                scope,
                header,
                packet,
            } = &candidate.witness;
            if complete {
                // Complete prefixes reach the inspector only on capacity refusal.
                self.resolved = Some((scope.clone(), *header, contributors.to_vec()));
                if current != HeaderDisposition::RejectedPrefix {
                    self.arrival = Some((candidate.witness.clone(), HeaderDisposition::Omitted));
                }
            } else {
                let was_rejected = matches!(self.previous, Some(PrefixVerdict::Rejected(_)));
                if verdict.reversible() || was_rejected {
                    self.refine.extend_from_slice(contributors);
                }
                self.arrival = Some((
                    TcpWitness {
                        scope: scope.clone(),
                        header: *header,
                        packet: arriving.unwrap_or(*packet),
                    },
                    current,
                ));
            }
        }
        let retained = self.classifier.retains(&verdict).then_some(verdict);
        (next, retained)
    }

    fn inspect_disputed(&mut self, agreed: &Datagram, _: &[PacketId]) -> Option<usize> {
        match self.classifier.agreed(agreed) {
            Ok(witness) => {
                self.agreed = witness;
                None
            }
            Err(e) => (e.code == ErrorCode::Truncated).then(|| agreed.payload.len() + 1),
        }
    }
}

impl Inspection<'_> {
    /// The events of an admission that did not complete its set. `retained`
    /// is false when the arrival was refused or rejected.
    fn conclude(self, quarantined: bool, retained: bool) -> Vec<ReassemblyEvent> {
        let mut events = Vec::new();
        if let Some((scope, header, packets)) = self.resolved {
            events.push(ReassemblyEvent::Resolve {
                scope,
                header,
                packets,
            });
        }
        let observed = self.arrival.or_else(|| {
            self.agreed
                .map(|witness| (witness, HeaderDisposition::AwaitingReassembly))
        });
        let Some((mut witness, mut disposition)) = observed else {
            return events;
        };
        if quarantined {
            // The header still identifies possible owners. The disputed
            // outer bytes cannot establish the inner payload length.
            witness.header.payload_len = None;
            disposition = HeaderDisposition::AwaitingReassembly;
        } else if !retained && disposition == HeaderDisposition::RejectedPrefix {
            events.push(ReassemblyEvent::Resolve {
                scope: witness.scope,
                header: witness.header,
                packets: self.refine,
            });
            return events;
        }
        if !self.refine.is_empty() {
            events.push(ReassemblyEvent::Refine {
                scope: witness.scope.clone(),
                header: witness.header,
                packets: self.refine,
                rejected: disposition == HeaderDisposition::RejectedPrefix,
            });
        }
        events.push(ReassemblyEvent::Observe {
            witness,
            disposition,
        });
        events
    }
}
