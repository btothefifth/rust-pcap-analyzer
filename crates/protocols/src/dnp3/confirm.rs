//! Fragment-level candidate identifiers, deliberately separate from transactions.
//!
//! The one DNP3 confirmation correlator: the snapshot engine calls it over a
//! capture's applications, the stream engine over the DNP3 applications of one
//! analysis window. A driver states what it knows about each application's
//! context ([`ConfirmationInput::ambiguous`], [`ConfirmationInput::boundary_verified`]);
//! the rules are the same for both.
use super::workflow::{fragment_witness, FragmentWitness};
use crate::{Correlator, Error, ErrorCode, Limits, Result};
use std::collections::BTreeMap;

/// [`confirmation_candidates`] under the given limits.
#[derive(Clone, Copy, Debug)]
pub struct Confirmations<'l> {
    pub limits: &'l Limits,
    /// Correlation work the caller already spent on these inputs (binding each
    /// application to its flow); it counts against `max_correlation_checks`.
    pub spent: usize,
}

impl Correlator for Confirmations<'_> {
    type Input<'a> = ConfirmationInput<'a>;
    type Output = Vec<Dnp3ConfirmationCandidate>;
    fn correlate(&self, inputs: &[ConfirmationInput<'_>]) -> Result<Self::Output> {
        confirmation_candidates_after(inputs, self.limits, self.spent)
    }
}

/// One application observation offered to confirmation correlation. `dnp3` is
/// `None` for an application that is not a decoded DNP3 stream; it still counts
/// against the work budget and keeps its index in [`FragmentRef::application`].
#[derive(Clone, Copy, Debug)]
pub struct ConfirmationInput<'a> {
    pub flow: usize,
    /// Caller-established capture direction (0 or 1); anything else is invalid.
    pub direction: usize,
    /// The protocol label the caller assigned to this application.
    pub protocol: &'a str,
    pub dnp3: Option<&'a crate::dnp3::Dnp3Result>,
    /// The caller found the bytes open to more than one interpretation (competing
    /// protocol selections, gaps, conflicts, anomalies or reconstruction errors on
    /// the flow). A group with any such fragment is ambiguous; such a target is
    /// excluded.
    pub ambiguous: bool,
    /// The caller verified the application's start boundary (a SYN anchor and no
    /// gap, conflict or reconstruction error). A target without it is excluded,
    /// and a group whose confirmation lacks it is ambiguous.
    pub boundary_verified: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct FragmentRef {
    pub application: usize,
    pub fragment: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Dnp3ConfirmationFragment {
    pub reference: FragmentRef,
    /// Caller-established capture direction (0 or 1), not an inferred DNP3 role.
    pub direction: usize,
    pub witness: FragmentWitness,
    /// [`ConfirmationInput::ambiguous`] of the fragment's application.
    pub ambiguous: bool,
    /// [`ConfirmationInput::boundary_verified`] of the fragment's application.
    pub boundary_verified: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Dnp3ExcludedConfirmationTarget {
    pub fragment: Dnp3ConfirmationFragment,
    pub reason: &'static str,
}

/// One identifier group. Multiple confirms/targets are alternatives, NOT edges
/// choosing one partner. Unclassified rows contain references but no trusted
/// witness values; original fragment/link evidence remains in the analysis.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Dnp3ConfirmationCandidate {
    pub flow: usize,
    pub confirms: Vec<Dnp3ConfirmationFragment>,
    pub targets: Vec<Dnp3ConfirmationFragment>,
    pub excluded_targets: Vec<Dnp3ExcludedConfirmationTarget>,
    pub unclassified_fragments: Vec<FragmentRef>,
    pub verdict: ConfirmationVerdict,
    pub error: Option<Error>,
}

/// The outcome for one confirmation group, or for one fragment that could not
/// be verified. [`Self::status`] and [`Self::reason`] are its one output
/// vocabulary, which both engines render.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfirmationVerdict {
    /// Exactly one confirm and one eligible target, without alternatives.
    Candidate,
    /// One verified confirm and no eligible target.
    Unmatched,
    Ambiguous(ConfirmationAmbiguity),
    /// A fragment whose witness could not be verified; the field label names
    /// the check that failed.
    Unverified(&'static str),
}

/// Why a confirmation group is ambiguous.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfirmationAmbiguity {
    /// A confirm or a response came from an ambiguous context.
    StreamContext,
    /// A fragment of the flow could not be verified and its capture is unknown.
    UnverifiedFragmentCaptureUnknown,
    /// A fragment of the flow could not be verified.
    UnverifiedFragment,
    /// Several confirms share the identifiers.
    DuplicateConfirmation,
    /// The confirm's start boundary was not verified.
    UnverifiedBoundary,
    /// Several responses, or excluded alternatives, share the identifiers.
    DuplicateResponse,
}

impl ConfirmationVerdict {
    pub fn status(self) -> crate::EvidenceStatus {
        self.vocabulary().0
    }
    pub fn reason(self) -> &'static str {
        self.vocabulary().1
    }
    /// The one table from confirmation verdict to status and reason.
    fn vocabulary(self) -> (crate::EvidenceStatus, &'static str) {
        use crate::EvidenceStatus::{Ambiguous, Candidate, Incomplete, Unsupported};
        use ConfirmationAmbiguity as A;
        match self {
            Self::Candidate => (
                Candidate,
                "unique_verified_fragment_identifiers_not_receipt_or_causality",
            ),
            Self::Unmatched => (
                Incomplete,
                "no_verified_response_fragment_matches_all_confirmation_fields",
            ),
            Self::Ambiguous(A::StreamContext) => (Ambiguous, "ambiguous_stream_context"),
            Self::Ambiguous(A::UnverifiedFragmentCaptureUnknown) => (
                Ambiguous,
                "unverified_fragment_capture_scope_unknown_in_same_flow",
            ),
            Self::Ambiguous(A::UnverifiedFragment) => {
                (Ambiguous, "unverified_fragment_identifier_in_same_flow")
            }
            Self::Ambiguous(A::DuplicateConfirmation) => {
                (Ambiguous, "duplicate_or_reused_confirmation_identifier")
            }
            Self::Ambiguous(A::UnverifiedBoundary) => (Ambiguous, "unverified_stream_boundary"),
            Self::Ambiguous(A::DuplicateResponse) => {
                (Ambiguous, "duplicate_or_reused_response_identifier")
            }
            Self::Unverified(field) => (Unsupported, field),
        }
    }
}

#[derive(Default)]
struct Group {
    confirms: Vec<Dnp3ConfirmationFragment>,
    responses: Vec<Dnp3ConfirmationFragment>,
}
// Capture, flow, confirmer's individual source/destination, sequence, UNS.
type Key = ([u8; 32], usize, u16, u16, u8, bool);

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
enum InvalidScope {
    Capture([u8; 32], usize),
    UnknownCapture(usize),
}

// Invalid identifiers cannot choose a bucket, but coherent source provenance can
// still limit their suppression to one capture. Mixed or absent provenance is an
// explicit unknown scope and conservatively blocks this numeric flow.
fn invalid_scope(
    result: &crate::dnp3::Dnp3Result,
    fragment: &crate::dnp3::ApplicationFragment,
    flow: usize,
    work: &mut usize,
    limits: &Limits,
) -> Result<InvalidScope> {
    charge(work, fragment.raw().spans().len(), limits)?;
    let Some(capture) = fragment.raw().capture_scope() else {
        return Ok(InvalidScope::UnknownCapture(flow));
    };
    for &index in fragment.frames() {
        charge(work, 1, limits)?;
        let Some(frame) = result.frames().get(index) else {
            return Ok(InvalidScope::UnknownCapture(flow));
        };
        charge(work, frame.raw().spans().len(), limits)?;
        if frame.raw().capture_scope() != Some(capture) {
            return Ok(InvalidScope::UnknownCapture(flow));
        }
    }
    Ok(InvalidScope::Capture(capture, flow))
}

fn charge(work: &mut usize, amount: usize, limits: &Limits) -> Result<()> {
    *work = work
        .checked_add(amount)
        .filter(|n| *n <= limits.max_correlation_checks)
        .ok_or_else(|| Error::limit("dnp3_confirmation_correlation_work"))?;
    Ok(())
}

/// Bounded, non-secure confirmation candidates within caller-established flows.
/// Verifies fragments independently of complete-message membership. A target
/// must request confirmation and match reversed individual addresses, opposite
/// capture directions AND link DIRs, fragment sequence and UNS namespace.
///
/// A target from an ambiguous context or without a verified start boundary is
/// excluded; a group with any ambiguous fragment, or whose confirmation lacks a
/// verified boundary, is ambiguous.
///
/// No timestamp, ordering, port, FCB/FCV or endpoint-state heuristic selects a
/// partner. Identifier reuse anywhere in this query remains ambiguous. Invalid
/// or unsupported fragments conservatively block positive candidates in their
/// capture/flow scope because their true identifier cannot safely be assigned a
/// bucket. Unknown capture scope explicitly blocks this numeric flow.
/// Work/retention/output growth is bounded by existing correlation/message limits;
/// exhaustion returns Err, never a silently truncated or partially successful list.
pub fn confirmation_candidates(
    applications: &[ConfirmationInput<'_>],
    limits: &Limits,
) -> Result<Vec<Dnp3ConfirmationCandidate>> {
    confirmation_candidates_after(applications, limits, 0)
}

/// [`confirmation_candidates`] after `spent` units of correlation work.
fn confirmation_candidates_after(
    applications: &[ConfirmationInput<'_>],
    limits: &Limits,
    spent: usize,
) -> Result<Vec<Dnp3ConfirmationCandidate>> {
    let mut groups: BTreeMap<Key, Group> = BTreeMap::new();
    let mut invalid: BTreeMap<InvalidScope, Vec<FragmentRef>> = BTreeMap::new();
    let mut output = Vec::new();
    let mut work = 0usize;
    charge(&mut work, spent, limits)?;
    let mut fragments = 0usize;
    for (ai, application) in applications.iter().enumerate() {
        charge(&mut work, 1, limits)?;
        let Some(result) = application.dnp3 else {
            continue;
        };
        for (fi, fragment) in result.fragments().iter().enumerate() {
            charge(&mut work, 1, limits)?;
            fragments = fragments
                .checked_add(1)
                .filter(|n| *n <= limits.max_protocol_messages)
                .ok_or_else(|| Error::limit("dnp3_confirmation_fragments"))?;
            // Check every fragment before filtering by role, so an unsupported
            // header still blocks its scope. Unsupported contexts fail closed.
            let reference = FragmentRef {
                application: ai,
                fragment: fi,
            };
            let verified = if application.direction <= 1 && application.protocol == "dnp3" {
                fragment_witness(result, fi, limits, &mut work)
            } else {
                Err(Error::new(
                    ErrorCode::Invariant,
                    0,
                    "dnp3_confirmation_application_scope_invalid",
                    "protocol or captured direction disagrees with the supplied DNP3 scope",
                ))
            };
            let witness = match verified {
                Ok(witness) => witness,
                Err(error) if error.code == ErrorCode::LimitExceeded => return Err(error),
                Err(error) => {
                    let scope =
                        invalid_scope(result, fragment, application.flow, &mut work, limits)?;
                    invalid.entry(scope).or_default().push(reference);
                    output.push(Dnp3ConfirmationCandidate {
                        flow: application.flow,
                        confirms: Vec::new(),
                        targets: Vec::new(),
                        excluded_targets: Vec::new(),
                        unclassified_fragments: vec![reference],
                        verdict: ConfirmationVerdict::Unverified(error.field),
                        error: Some(error),
                    });
                    continue;
                }
            };
            if !matches!(witness.header().function(), 0 | 0x81 | 0x82) {
                continue;
            }
            let confirm = witness.header().function() == 0;
            let (source, destination) = if confirm {
                (witness.source(), witness.destination())
            } else {
                (witness.destination(), witness.source())
            };
            let key = (
                witness.packets()[0].capture, // a witness has packets, all of one capture
                application.flow,
                source,
                destination,
                witness.header().sequence(),
                witness.header().unsolicited(),
            );
            let group = groups.entry(key).or_default();
            let observed = Dnp3ConfirmationFragment {
                reference,
                direction: application.direction,
                witness,
                ambiguous: application.ambiguous,
                boundary_verified: application.boundary_verified,
            };
            if confirm {
                group.confirms.push(observed);
            } else {
                group.responses.push(observed);
            }
        }
    }
    for ((capture, flow, _, _, _, _), group) in groups {
        if group.confirms.is_empty() {
            continue;
        }
        charge(&mut work, group.confirms.len(), limits)?;
        let mut targets = Vec::new();
        let mut excluded_targets = Vec::new();
        for response in group.responses {
            charge(&mut work, 1, limits)?;
            let mut opposite_capture = false;
            let mut opposite_link = false;
            let mut jointly_opposite = false;
            for confirm in &group.confirms {
                charge(&mut work, 1, limits)?;
                let capture = confirm.direction != response.direction;
                let link = confirm.witness.link_direction() != response.witness.link_direction();
                opposite_capture |= capture;
                opposite_link |= link;
                jointly_opposite |= capture && link;
            }
            let reason = if !response.witness.header().confirm_requested() {
                Some("target_does_not_request_confirmation")
            } else if response.ambiguous {
                Some("ambiguous_stream_context")
            } else if !response.boundary_verified {
                Some("unverified_stream_boundary")
            } else if !opposite_capture {
                Some("captured_application_directions_not_opposite")
            } else if !opposite_link {
                Some("link_dir_not_opposite")
            } else if !jointly_opposite {
                Some("direction_evidence_not_jointly_compatible")
            } else {
                None
            };
            if let Some(reason) = reason {
                excluded_targets.push(Dnp3ExcludedConfirmationTarget {
                    fragment: response,
                    reason,
                });
            } else {
                targets.push(response);
            }
        }
        let mut unclassified_fragments = Vec::new();
        let unknown_scope = InvalidScope::UnknownCapture(flow);
        for scope in [InvalidScope::Capture(capture, flow), unknown_scope] {
            if let Some(refs) = invalid.get(&scope) {
                charge(&mut work, refs.len(), limits)?;
                unclassified_fragments.extend_from_slice(refs);
            }
        }
        // An ambiguous response is never a target, only an excluded one.
        let ambiguous = group.confirms.iter().any(|f| f.ambiguous)
            || excluded_targets.iter().any(|t| t.fragment.ambiguous);
        let verdict = if ambiguous {
            ConfirmationVerdict::Ambiguous(ConfirmationAmbiguity::StreamContext)
        } else if invalid.contains_key(&unknown_scope) {
            ConfirmationVerdict::Ambiguous(ConfirmationAmbiguity::UnverifiedFragmentCaptureUnknown)
        } else if !unclassified_fragments.is_empty() {
            ConfirmationVerdict::Ambiguous(ConfirmationAmbiguity::UnverifiedFragment)
        } else if group.confirms.len() > 1 {
            ConfirmationVerdict::Ambiguous(ConfirmationAmbiguity::DuplicateConfirmation)
        } else if !group.confirms.iter().all(|f| f.boundary_verified) {
            // A confirmation without a verified boundary is neither matched
            // nor unmatched.
            ConfirmationVerdict::Ambiguous(ConfirmationAmbiguity::UnverifiedBoundary)
        } else if targets.is_empty() {
            ConfirmationVerdict::Unmatched
        } else if targets.len() > 1 || !excluded_targets.is_empty() {
            ConfirmationVerdict::Ambiguous(ConfirmationAmbiguity::DuplicateResponse)
        } else {
            ConfirmationVerdict::Candidate
        };
        output.push(Dnp3ConfirmationCandidate {
            flow,
            confirms: group.confirms,
            targets,
            excluded_targets,
            unclassified_fragments,
            verdict,
            error: None,
        });
    }
    Ok(output)
}
