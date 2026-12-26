//! The one request/response transaction correlator.
//!
//! The snapshot engine calls [`correlate`] over the messages of a whole capture,
//! the stream engine over the messages of one closing analysis window. Each
//! protocol supplies its rules as a [`Pairing`]: the identity key of a message,
//! its side, whether it can enter pairing at all, the summary that decides
//! whether a unique request and response agree, and the evidence that competes
//! with a group. A driver states what it knows about each message's context
//! ([`Context`]); the rules are the same for every driver.
//!
//! The result is a typed [`Verdict`] per transaction. [`Verdict::status`] and
//! [`Verdict::reason`] are its one output vocabulary, which both engines
//! render. A candidate is an identifier relation inside one flow, never proof
//! of receipt, causality or an attack.
use crate::{Error, Limits, Result};
use pcap_evidence_core::status::EvidenceStatus;
use std::collections::{BTreeMap, BTreeSet};

/// Which list of a transaction a message belongs to.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Side {
    Request,
    Response,
}

/// Why a message is a transaction of its own instead of entering pairing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Single {
    /// The message is not complete (application fragments are missing).
    Incomplete,
    /// The message does not decode completely, so its identifiers may not
    /// describe it.
    MessageIncomplete,
    /// The message's direction or identifiers could not be verified; the field
    /// names the check that failed.
    Unverified(&'static str),
    /// The captured function explicitly suppresses a response.
    NoResponseExpected,
    /// An unsolicited response needs no request.
    Unsolicited,
    /// A confirmation; confirmations are correlated separately.
    Confirmation,
    /// A message the protocol's pairing rules leave out of correlation; the
    /// reason is the protocol's name for its role.
    Uncorrelated(&'static str),
    /// A function or message class outside the request/response model.
    UnsupportedFunctionOrRole,
    /// The flow lost or rejected transport bytes, and this protocol does not
    /// pair across such a flow.
    TransportDiscontinuity,
    /// The message's bytes are not bound to one capture.
    CaptureScopeInvalid,
    /// Invalid or unsupported PDU shape, or no endpoint role.
    UnpairableShapeOrRole,
    /// The driver found the message open to more than one interpretation.
    AmbiguousContext,
}

impl Single {
    /// Whether a message kept out of pairing for this reason could still be
    /// the missing side of a group with its key: it was observed with that
    /// role, but its bytes, direction or context could not be relied on.
    /// Messages the protocol itself takes out of the request/response model
    /// (no response expected, unsolicited, confirmations, unsupported or
    /// unpairable shapes) cannot.
    pub fn could_be_the_counterpart(self) -> bool {
        matches!(
            self,
            Self::Incomplete
                | Self::MessageIncomplete
                | Self::Unverified(_)
                | Self::TransportDiscontinuity
                | Self::CaptureScopeInvalid
                | Self::AmbiguousContext
        )
    }
}

/// Why a group of messages under one key is ambiguous.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ambiguity {
    /// Unpairable observations of the same key compete with the group.
    CompetingObservation,
    /// Several requests or responses share the key.
    IdentifierReuse,
    /// The unique request and response travelled in the same capture direction.
    DirectionsNotOpposite,
}

/// The outcome for one transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
    /// A unique request and response with matching identifiers that agree.
    Pair,
    /// As [`Verdict::Pair`], but a message's start boundary was not verified.
    PairUnverifiedBoundary,
    /// A request and the response captured next, where several exchanges share
    /// the identifiers. It rests on the order of messages, not on a unique
    /// identifier.
    PairByOrder,
    /// As [`Verdict::PairByOrder`], but the start of the connection was not
    /// seen, the capture lacks bytes of it, or another request or response with
    /// these identifiers has no partner. A device that is one answer behind
    /// looks the same.
    PairByOrderUnverifiedBoundary,
    /// A unique request and response whose summaries disagree.
    Inconsistent,
    Ambiguous(Ambiguity),
    /// Requests without a response.
    Unanswered,
    /// Responses without a request.
    Orphan,
    /// Requests without a response, or responses without a request, on a flow
    /// that lost or rejected transport bytes: the missing side (the [`Side`])
    /// may lie in the lost bytes, so its absence is not an observation.
    MissingInTransportLoss(Side),
    /// One message that does not enter pairing.
    Single(Single),
}

impl Verdict {
    /// Whether the transaction is one request with its response.
    pub fn is_pair(self) -> bool {
        matches!(
            self,
            Self::Pair
                | Self::PairUnverifiedBoundary
                | Self::PairByOrder
                | Self::PairByOrderUnverifiedBoundary
        )
    }
    /// The verdict's status, from the one status vocabulary.
    pub fn status(self) -> EvidenceStatus {
        self.vocabulary().0
    }
    /// The verdict's reason: one name per verdict, the same for every engine
    /// and protocol. A [`Single::Unverified`] reason is the failed check's
    /// field label.
    pub fn reason(self) -> &'static str {
        self.vocabulary().1
    }
    /// The one table from verdict to status and reason.
    fn vocabulary(self) -> (EvidenceStatus, &'static str) {
        use EvidenceStatus::{Ambiguous, Candidate, Incomplete, Observed, Rejected, Unsupported};
        match self {
            Self::Pair => (Candidate, "matching_identifiers_not_causality"),
            Self::PairUnverifiedBoundary => (Candidate, "candidate_unverified_boundary"),
            Self::PairByOrder => (Candidate, "matched_by_order"),
            Self::PairByOrderUnverifiedBoundary => {
                (Candidate, "matched_by_order_unverified_boundary")
            }
            Self::Inconsistent => (Rejected, "inconsistent_response"),
            Self::Ambiguous(Ambiguity::CompetingObservation) => {
                (Ambiguous, "competing_observation")
            }
            Self::Ambiguous(Ambiguity::IdentifierReuse) => (Ambiguous, "identifier_reuse"),
            Self::Ambiguous(Ambiguity::DirectionsNotOpposite) => (
                Ambiguous,
                "request_response_capture_directions_not_opposite",
            ),
            Self::Unanswered => (Incomplete, "response_not_observed"),
            Self::Orphan => (Incomplete, "request_not_observed"),
            Self::MissingInTransportLoss(Side::Response) => {
                (Incomplete, "response_may_lie_in_transport_loss")
            }
            Self::MissingInTransportLoss(Side::Request) => {
                (Incomplete, "request_may_lie_in_transport_loss")
            }
            Self::Single(single) => match single {
                Single::Incomplete => (Incomplete, "application_fragments_missing"),
                Single::MessageIncomplete => (Incomplete, "message_incomplete"),
                Single::Uncorrelated(reason) => (Observed, reason),
                Single::Unverified(field) => (Unsupported, field),
                Single::NoResponseExpected => {
                    (Observed, "captured_function_explicitly_suppresses_response")
                }
                Single::Unsolicited => (Observed, "no_request_required"),
                Single::Confirmation => (
                    Observed,
                    "fragment_confirmation_observed_pairing_not_implemented",
                ),
                Single::UnsupportedFunctionOrRole => {
                    (Unsupported, "function_or_role_not_supported")
                }
                Single::TransportDiscontinuity => (Incomplete, "transport_discontinuity"),
                Single::CaptureScopeInvalid => (Unsupported, "transaction_capture_scope_invalid"),
                Single::UnpairableShapeOrRole => (
                    Unsupported,
                    "invalid_or_unsupported_pdu_shape_or_endpoint_role",
                ),
                Single::AmbiguousContext => (Ambiguous, "ambiguous_stream_context"),
            },
        }
    }
}

/// What the driver knows about one message's context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Context {
    /// The driver's flow (one TCP generation, in one window for the stream
    /// engine). Messages pair only within a flow.
    pub flow: usize,
    /// Capture direction, 0 or 1; anything else is unknown.
    pub direction: usize,
    /// The driver found the bytes open to more than one interpretation.
    pub ambiguous: bool,
    /// The packet times of the flow reverse or are missing, so the order of
    /// packets in the capture may not be the order they were sent in.
    pub order_uncertain: bool,
    /// How much of the other direction's stream the sender had when it sent the
    /// message: the lowest offset that one of its packets acknowledged. It could not
    /// answer anything after that, whatever the order of the capture says.
    pub acknowledged: Option<i64>,
    /// How many bytes the capture lacks of what the sender had sent before the message,
    /// and of what it had got by then. `None` when that is not known, or when a loss of
    /// the flow has no place.
    pub missing: Option<[u64; 2]>,
    /// The flow lost or rejected transport bytes (a gap, a rejected overlap,
    /// uncertain payload or a reconstruction error).
    pub transport_loss: bool,
    /// The start boundary of the message's direction was verified (a SYN
    /// anchor and no gap, conflict or reconstruction error).
    pub boundary_verified: bool,
}

/// What a protocol makes of one message.
#[derive(Clone, Debug)]
pub struct Admission<K, S> {
    /// The message's identity key, also for a message that does not pair.
    pub key: K,
    /// `None` when the message's role is unknown; such a message never pairs.
    pub side: Option<Side>,
    pub admitted: std::result::Result<Admitted<S>, Single>,
    /// The capture the message's bytes are bound to, when one is known. A
    /// message kept out of pairing competes only with groups of that capture,
    /// or with every capture's when its capture is unknown.
    pub capture: Option<[u8; 32]>,
    /// Whether the message, kept out of pairing, competes under its key with
    /// that key's group. `false` when its role puts it in another identifier
    /// space (a DNP3 unsolicited response or confirmation), or when the
    /// protocol records its competition otherwise (a Modbus message with a
    /// capture competes through its observed prefix, [`Pairing::competing`]).
    pub counterpart: bool,
}

/// A message that can enter pairing.
#[derive(Clone, Debug)]
pub struct Admitted<S> {
    /// The capture the message's bytes are bound to; messages pair only
    /// within one capture.
    pub capture: [u8; 32],
    pub summary: S,
    /// Whether a pair with this message has a verified start boundary.
    pub boundary_verified: bool,
}

/// What a [`Budget`] has spent, to carry one allowance across budgets that
/// differ only in their protocol limits or competitor accounting.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Spent {
    messages: usize,
    work: usize,
}

/// Correlation budgets: messages against `max_protocol_messages`, work and
/// competing references against `max_correlation_checks`. One budget may be
/// shared by several [`correlate`] calls over one analysis.
#[derive(Debug)]
pub struct Budget<'l> {
    limits: &'l Limits,
    messages: usize,
    work: usize,
    competitors_are_messages: bool,
}
impl<'l> Budget<'l> {
    /// A budget that counts each competing observation as a message, for a
    /// decoder that bounds its messages and issues together under
    /// `max_protocol_messages` (the snapshot engine).
    pub fn new(limits: &'l Limits) -> Self {
        Self {
            limits,
            messages: 0,
            work: 0,
            competitors_are_messages: true,
        }
    }
    /// A budget that charges each competing observation as one unit of work,
    /// for a decoder that bounds only its messages under
    /// `max_protocol_messages` and reports the units past that allowance as
    /// issues (the streaming engine's per-window allowance).
    pub fn competitors_as_work(limits: &'l Limits) -> Self {
        Self {
            competitors_are_messages: false,
            ..Self::new(limits)
        }
    }
    /// Counts one competing observation.
    fn competitor(&mut self) -> Result<()> {
        if self.competitors_are_messages {
            self.message()
        } else {
            self.charge(1, "correlation_checks")
        }
    }
    pub fn limits(&self) -> &'l Limits {
        self.limits
    }
    /// This budget, having already spent `spent`.
    pub fn with_spent(mut self, spent: Spent) -> Self {
        self.messages = spent.messages;
        self.work = spent.work;
        self
    }
    /// What this budget has spent.
    pub fn spent(&self) -> Spent {
        Spent {
            messages: self.messages,
            work: self.work,
        }
    }
    /// Counts one observation (a message or a competing observation).
    pub fn message(&mut self) -> Result<()> {
        self.messages = self
            .messages
            .checked_add(1)
            .filter(|n| *n <= self.limits.max_protocol_messages)
            .ok_or_else(|| Error::limit("correlation_messages"))?;
        Ok(())
    }
    /// The work spent so far, for protocol checks that charge it themselves.
    pub fn work(&mut self) -> &mut usize {
        &mut self.work
    }
    /// Charges `amount` work, failing with `field` past the limit.
    pub fn charge(&mut self, amount: usize, field: &'static str) -> Result<()> {
        self.work = self
            .work
            .checked_add(amount)
            .filter(|n| *n <= self.limits.max_correlation_checks)
            .ok_or_else(|| Error::limit(field))?;
        Ok(())
    }
}

/// Unpairable observations of one flow by key prefix, each with a witness.
pub struct Evidence<W>(BTreeMap<String, Vec<W>>);
impl<W> Default for Evidence<W> {
    fn default() -> Self {
        Self(BTreeMap::new())
    }
}
impl<W: Copy> Evidence<W> {
    pub fn record(&mut self, prefix: String, witness: W) {
        self.0.entry(prefix).or_default().push(witness);
    }
    /// The witnesses recorded under exactly `prefix`.
    pub fn get(&self, prefix: &str) -> &[W] {
        self.0.get(prefix).map_or(&[], Vec::as_slice)
    }
}

/// An unpairable observation that is not a message (an incomplete unit, a
/// failed decode) and competes with the groups of its flow.
#[derive(Clone, Debug)]
pub struct Competitor<W> {
    pub flow: usize,
    /// The capture the observation's bytes are bound to.
    pub capture: [u8; 32],
    pub prefix: String,
    /// `None` competes with every group of the flow without a reference.
    pub witness: Option<W>,
}

/// Where a message lies in the capture and in its direction's stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Place {
    /// Its first packet.
    pub first: u64,
    /// Its last packet.
    pub last: u64,
    /// The offset of its first byte in the stream.
    pub start: i64,
    /// The offset in the stream after its last byte.
    pub end: i64,
}

/// What a protocol's identifiers mean to [`correlate`].
pub trait Pairing {
    /// One message as the driver holds it.
    type Message<'m>;
    /// The identity of a transaction within a flow and capture; groups are
    /// reported in its order.
    type Key: Ord + Clone;
    /// What decides whether a unique request and response agree.
    type Summary;
    /// Classifies one message, charging its checks to `budget`.
    fn admit(
        &self,
        message: &Self::Message<'_>,
        context: &Context,
        budget: &mut Budget<'_>,
    ) -> Result<Admission<Self::Key, Self::Summary>>;
    /// Whether a unique request and response agree.
    fn compatible(&self, request: &Self::Summary, response: &Self::Summary) -> bool;
    /// Whether several requests or responses under one key are ambiguous
    /// before a missing partner is reported.
    fn reuse_is_ambiguous(&self) -> bool {
        false
    }
    /// Where a message lies, for a protocol whose exchanges under one key can be
    /// told apart by their order in the capture.
    fn place(&self, _message: &Self::Message<'_>) -> Option<Place> {
        None
    }
    /// What a client chooses of a key: the same for all keys with one identifier.
    fn identifier(&self, key: &Self::Key) -> Self::Key {
        key.clone()
    }
    /// The least and the most bytes a message can have.
    fn sizes(&self, _side: Side) -> (u64, u64) {
        (1, u64::MAX)
    }
    /// The size that a message of one side gives its partner, if it tells.
    fn partner_size(&self, _side: Side, _summary: &Self::Summary) -> Option<u64> {
        None
    }
    /// Whether transport loss on the flow keeps this protocol's messages out of
    /// pairing.
    fn loss_blocks_pairing(&self) -> bool {
        false
    }
    /// The capture and competing-evidence prefix of a message that does not
    /// pair, if the protocol keeps such evidence.
    fn competing_prefix(&self, _message: &Self::Message<'_>) -> Option<([u8; 32], String)> {
        None
    }
    /// The recorded observations that compete with the group of `key`, which
    /// has `requests` requests and `responses`, charging every reference to
    /// `remaining`.
    fn competing<W: Copy>(
        &self,
        _evidence: &Evidence<W>,
        _key: &Self::Key,
        _requests: usize,
        _responses: &[&Self::Summary],
        _remaining: &mut usize,
    ) -> Result<Vec<W>> {
        Ok(Vec::new())
    }
}

/// One message offered to [`correlate`]; `reference` is the driver's name for it.
pub struct Input<'m, P: Pairing + ?Sized, R> {
    pub context: Context,
    pub message: P::Message<'m>,
    pub reference: R,
}

/// One transaction: a group of messages under one key, or a single message.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Transaction<K, R, W> {
    pub flow: usize,
    pub key: K,
    pub requests: Vec<R>,
    pub responses: Vec<R>,
    /// A single message whose role is unknown: neither a request nor a
    /// response.
    pub unclassified: Vec<R>,
    /// Competing observations that made the group ambiguous.
    pub competing: Vec<W>,
    pub verdict: Verdict,
}

struct Member<'a, S, R> {
    side: Side,
    direction: usize,
    summary: S,
    boundary_verified: bool,
    transport_loss: bool,
    order_uncertain: bool,
    /// Where the message lies, `None` when the protocol does not say.
    place: Option<Place>,
    /// [`Context::acknowledged`]
    acknowledged: Option<i64>,
    /// [`Context::missing`]
    missing: Option<[u64; 2]>,
    reference: &'a R,
}
impl<S, R> Member<'_, S, R> {
    /// Whether this response cannot answer `request`, because it was sent before the
    /// request arrived: it does not acknowledge the request. `None` when that is not
    /// known.
    fn precedes(&self, request: &Self) -> Option<bool> {
        Some(self.acknowledged? < request.place?.end)
    }
    /// The message as [`answers`] looks at it. `None` when that is not known of it.
    fn seen<'m, K, T>(&self, key: &'m K, summary: Option<&'m T>) -> Option<Seen<'m, K, T>> {
        let place = self.place?;
        let mut reached = [place.end, self.acknowledged?];
        let mut missing = self.missing.filter(|_| !self.order_uncertain)?;
        // The stream of the requests comes first.
        if self.side == Side::Response {
            reached.reverse();
            missing.reverse();
        }
        Some(Seen {
            key,
            side: self.side,
            direction: self.direction,
            summary,
            reached,
            size: place.end.abs_diff(place.start),
            missing,
            boundary_verified: self.boundary_verified,
        })
    }
    /// Whether the capture lacks something that was sent before the message, or can lack it.
    /// A loss with a known place says nothing about the messages before it.
    fn after_loss(&self) -> bool {
        self.missing
            .map_or(self.transport_loss, |missing| missing != [0; 2])
    }
    /// Whether the capture has everything that was sent between this request and `response`.
    fn nothing_missing_until(&self, response: &Self) -> bool {
        match (self.missing, response.missing) {
            // Each begins with its own direction.
            (Some([a, b]), Some([c, d])) => (a, b) == (d, c),
            _ => !self.after_loss() && !response.after_loss(),
        }
    }
    /// Whether this response was captured before `request`.
    fn captured_before(&self, request: &Self) -> bool {
        let places = self.place.zip(request.place);
        places.is_some_and(|(response, request)| response.first < request.last)
    }
}

/// The messages of each capture, flow and key that can pair.
type Groups<'a, K, S, R> = BTreeMap<([u8; 32], usize, K), Vec<Member<'a, S, R>>>;

/// The messages of each flow with loss that cannot pair, with their keys. A message without a
/// known role is `None`.
type Unpaired<'a, K, R> = BTreeMap<usize, Vec<(K, Option<Member<'a, (), R>>)>>;

/// Correlates `inputs` under `pairing`. Single-message transactions come first,
/// in input order, then the (capture, flow, key) groups in that order. A group
/// is one transaction, or one per exchange when only the order of its messages
/// tells them apart (`exchanges`). A single message the protocol keeps as
/// competing evidence is recorded with the witness `witness(reference)`.
/// Exhausting `budget` returns an error, never a partial list.
pub fn correlate<P: Pairing, R: Clone, W: Copy>(
    pairing: &P,
    inputs: &[Input<'_, P, R>],
    competitors: &[Competitor<W>],
    witness: impl Fn(&R) -> W,
    budget: &mut Budget<'_>,
) -> Result<Vec<Transaction<P::Key, R, W>>> {
    type KeptOut<K, W> = BTreeMap<(usize, K), Vec<(Option<[u8; 32]>, Side, W)>>;
    let mut evidence: BTreeMap<([u8; 32], usize), Evidence<W>> = BTreeMap::new();
    let mut blocked = BTreeSet::new();
    for competitor in competitors {
        match competitor.witness {
            Some(witness) => {
                budget.competitor()?;
                evidence
                    .entry((competitor.capture, competitor.flow))
                    .or_default()
                    .record(competitor.prefix.clone(), witness);
            }
            None => {
                blocked.insert((competitor.capture, competitor.flow));
            }
        }
    }
    let mut groups: Groups<'_, P::Key, P::Summary, R> = BTreeMap::new();
    // Messages with a known role and key that were kept out of pairing, per
    // (flow, key), with their capture when known: a group with a member they
    // could answer has no support for an absence or for a unique pair.
    let mut held: KeptOut<P::Key, W> = BTreeMap::new();
    let mut unpaired = Unpaired::default();
    let mut output = Vec::new();
    for input in inputs {
        budget.message()?;
        let context = &input.context;
        let admission = pairing.admit(&input.message, context, budget)?;
        let single = if pairing.loss_blocks_pairing() && context.transport_loss {
            Err(Single::TransportDiscontinuity)
        } else if context.ambiguous {
            admission.admitted.and(Err(Single::AmbiguousContext))
        } else {
            admission.admitted
        };
        let place = pairing.place(&input.message);
        match (single, admission.side) {
            (Ok(admitted), Some(side)) => groups
                .entry((admitted.capture, context.flow, admission.key))
                .or_default()
                .push(Member {
                    side,
                    direction: context.direction,
                    summary: admitted.summary,
                    boundary_verified: admitted.boundary_verified,
                    transport_loss: context.transport_loss,
                    order_uncertain: context.order_uncertain,
                    place,
                    acknowledged: context.acknowledged,
                    missing: context.missing,
                    reference: &input.reference,
                }),
            // A message whose role is unknown never pairs.
            (single, side) => {
                if context.transport_loss {
                    let member = side.map(|side| Member {
                        side,
                        direction: context.direction,
                        summary: (),
                        // It is not known here whether this one begins the connection.
                        boundary_verified: context.boundary_verified,
                        transport_loss: true,
                        order_uncertain: context.order_uncertain || context.ambiguous,
                        place,
                        acknowledged: context.acknowledged,
                        missing: context.missing,
                        reference: &input.reference,
                    });
                    let known = (admission.key.clone(), member);
                    unpaired.entry(context.flow).or_default().push(known);
                }
                let reason = single.err().unwrap_or(Single::UnpairableShapeOrRole);
                if let (Some(side), true) = (
                    side,
                    admission.counterpart && reason.could_be_the_counterpart(),
                ) {
                    held.entry((context.flow, admission.key.clone()))
                        .or_default()
                        .push((admission.capture, side, witness(&input.reference)));
                }
                if let Some((capture, prefix)) = pairing.competing_prefix(&input.message) {
                    evidence
                        .entry((capture, context.flow))
                        .or_default()
                        .record(prefix, witness(&input.reference));
                }
                let mut lists = [Vec::new(), Vec::new(), Vec::new()];
                lists[match side {
                    Some(Side::Request) => 0,
                    Some(Side::Response) => 1,
                    None => 2,
                }]
                .push(input.reference.clone());
                let [requests, responses, unclassified] = lists;
                output.push(Transaction {
                    flow: context.flow,
                    key: admission.key,
                    requests,
                    responses,
                    unclassified,
                    competing: Vec::new(),
                    verdict: Verdict::Single(reason),
                });
            }
        }
    }
    let mut remaining = budget
        .limits
        .max_correlation_checks
        .saturating_sub(budget.work);
    let empty = Evidence::default();
    let orders = orders(pairing, &groups, &unpaired);
    for ((capture, flow, key), group) in groups {
        let requests: Vec<_> = group.iter().filter(|m| m.side == Side::Request).collect();
        let responses: Vec<_> = group.iter().filter(|m| m.side == Side::Response).collect();
        let summaries: Vec<_> = responses.iter().map(|m| &m.summary).collect();
        let mut competing = pairing.competing(
            evidence.get(&(capture, flow)).unwrap_or(&empty),
            &key,
            requests.len(),
            &summaries,
            &mut remaining,
        )?;
        // A kept-out message of one side competes with a group that has a
        // member of the other side: it could be that member's counterpart,
        // so the group's absence verdict or its unique pair is unsupported.
        if let Some(kept_out) = held.get(&(flow, key.clone())) {
            for (held_capture, side, witness) in kept_out {
                remaining = remaining
                    .checked_sub(1)
                    .ok_or_else(|| Error::limit("correlation_checks"))?;
                let answers = match side {
                    Side::Request => !responses.is_empty(),
                    Side::Response => !requests.is_empty(),
                };
                if answers && held_capture.is_none_or(|c| c == capture) {
                    competing.push(*witness);
                }
            }
        }
        let contested = !competing.is_empty() || blocked.contains(&(capture, flow));
        let reused = requests.len() > 1 || responses.len() > 1;
        let divided = if contested {
            // Each piece could belong to all of the competing evidence.
            let pieces = in_order(&group).map(|all| cut(&all).collect::<Vec<_>>());
            let pieces = pieces.filter(|pieces| pieces.len() > 1);
            let copies = pieces.as_ref().map_or(0, |pieces| pieces.len() - 1);
            remaining = copies
                .checked_mul(competing.len())
                .and_then(|work| remaining.checked_sub(work))
                .ok_or_else(|| Error::limit("correlation_checks"))?;
            pieces
        } else if reused {
            let order = orders.get(&(capture, flow));
            order
                .and_then(|order| by_answer(&group, order.answers.as_ref()?))
                .or_else(|| exchanges(pairing, &group, order.is_some_and(|order| order.late)))
        } else {
            answered_earlier(&requests, &responses).or_else(|| {
                orders
                    .get(&(capture, flow))?
                    .separate(&requests, &responses)
            })
        };
        if let Some(exchanges) = divided {
            for exchange in exchanges {
                let [requests, responses] = exchange.sides;
                let verdict = match verdict(pairing, &requests, &responses, contested) {
                    verdict if contested => verdict,
                    _ if exchange.partners == Partners::Unknown => {
                        Verdict::Ambiguous(Ambiguity::IdentifierReuse)
                    }
                    Verdict::Pair if exchange.partners == Partners::Known => Verdict::PairByOrder,
                    Verdict::Pair | Verdict::PairUnverifiedBoundary => {
                        Verdict::PairByOrderUnverifiedBoundary
                    }
                    other => other,
                };
                output.push(Transaction {
                    flow,
                    key: key.clone(),
                    requests: requests.iter().map(|m| m.reference.clone()).collect(),
                    responses: responses.iter().map(|m| m.reference.clone()).collect(),
                    unclassified: Vec::new(),
                    competing: competing.clone(),
                    verdict,
                });
            }
            continue;
        }
        let verdict = verdict(pairing, &requests, &responses, contested);
        output.push(Transaction {
            flow,
            key,
            requests: requests.iter().map(|m| m.reference.clone()).collect(),
            responses: responses.iter().map(|m| m.reference.clone()).collect(),
            unclassified: Vec::new(),
            competing,
            verdict,
        });
    }
    budget.work = budget.limits.max_correlation_checks - remaining;
    Ok(output)
}

/// What the order of messages says about those of an [`Exchange`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Partners {
    /// They belong together, and to no other message.
    Known,
    /// The response follows the request, but it could answer an earlier one.
    Possible,
    /// Which response answers which request is not known, even if there is one of each. The
    /// partner can also be in another such exchange.
    Unknown,
}

/// Messages which belong together as far as the capture tells.
struct Exchange<'g, 'a, S, R> {
    /// The requests, then the responses.
    sides: [Vec<&'g Member<'a, S, R>>; 2],
    partners: Partners,
}
impl<S, R> Default for Exchange<'_, '_, S, R> {
    fn default() -> Self {
        Self::of(&[], Partners::Known)
    }
}
impl<'g, 'a, S, R> Exchange<'g, 'a, S, R> {
    fn of(members: &[&'g Member<'a, S, R>], partners: Partners) -> Self {
        let mut sides = [Vec::new(), Vec::new()];
        for member in members {
            sides[member.side as usize].push(*member);
        }
        Self { sides, partners }
    }
}

/// Separates a response from the only request with its key when it was sent before
/// that request arrived. The response answers an earlier request then, which the
/// capture does not hold. Where the response does not tell, its place in a capture
/// that may lack a message does: one that did not see the start of the connection, or
/// lost bytes of it.
fn answered_earlier<'g, 'a, S, R>(
    requests: &[&'g Member<'a, S, R>],
    responses: &[&'g Member<'a, S, R>],
) -> Option<Vec<Exchange<'g, 'a, S, R>>> {
    let ([request], [response]) = (requests, responses) else {
        return None;
    };
    let whole = |m: &Member<'_, S, R>| m.boundary_verified && !m.transport_loss;
    let earlier = response.precedes(request).unwrap_or_else(|| {
        !(whole(request) && whole(response)) && response.captured_before(request)
    });
    earlier.then(|| apart(request, response))
}
/// A request and a response that are not of one exchange.
fn apart<'g, 'a, S, R>(
    request: &'g Member<'a, S, R>,
    response: &'g Member<'a, S, R>,
) -> Vec<Exchange<'g, 'a, S, R>> {
    [response, request]
        .map(|one| Exchange::of(&[one], Partners::Known))
        .into()
}

/// The request which each response answers, by the ends of both in their streams.
type Answers = BTreeMap<i64, i64>;

/// A message of a flow that lost bytes, whether it can pair or not.
struct Seen<'a, K, S> {
    key: &'a K,
    side: Side,
    direction: usize,
    /// `None` for a message that was kept out of pairing.
    summary: Option<&'a S>,
    /// Where the message ends in the stream of the requests and in that of the responses:
    /// its own end in one, and what its sender had got in the other.
    reached: [i64; 2],
    size: u64,
    /// [`Context::missing`], of the requests and of the responses.
    missing: [u64; 2],
    boundary_verified: bool,
}

/// How many messages some missing bytes can be.
enum Counts {
    /// Any of these, in their order.
    These(Vec<i128>),
    /// Any number from the first to the second.
    Between(i128, i128),
}
impl Counts {
    fn holds(&self, n: i128) -> bool {
        match self {
            Self::These(list) => list.binary_search(&n).is_ok(),
            Self::Between(least, most) => (*least..=*most).contains(&n),
        }
    }
    fn ends(&self) -> (i128, i128) {
        match self {
            Self::These(list) => (list[0], list[list.len() - 1]),
            Self::Between(least, most) => (*least, *most),
        }
    }
    /// Whether there can be `more` requests than responses.
    fn differ(requests: &Self, responses: &Self, more: i128) -> bool {
        match (requests, responses) {
            (Self::These(list), _) => list.iter().any(|n| responses.holds(n - more)),
            (_, Self::These(list)) => list.iter().any(|n| requests.holds(n + more)),
            (Self::Between(a, b), Self::Between(c, d)) => a - more <= *d && *c <= b - more,
        }
    }
}

/// How many messages of the given sizes can have so many bytes together. For each number of
/// bytes, the bit `n` says that `n` messages can.
struct Sums {
    sizes: BTreeSet<u64>,
    counts: Vec<[u64; 4]>,
}
impl Sums {
    /// Up to this many messages are counted one by one, and this many sizes are tried. So a
    /// flow takes little work for each of its messages.
    const MOST: u64 = 255;
    const SIZES: usize = 64;
    fn new(sizes: BTreeSet<u64>) -> Self {
        let counts = vec![[1, 0, 0, 0]];
        Self { sizes, counts }
    }
    fn of(&mut self, bytes: usize) -> Vec<i128> {
        while self.counts.len() <= bytes {
            let mut found = [0; 4];
            for size in &self.sizes {
                let rest = (self.counts.len() as u64).checked_sub(*size);
                let mut carry = 0;
                for (to, from) in found
                    .iter_mut()
                    .zip(rest.map_or([0; 4], |n| self.counts[n as usize]))
                {
                    *to |= (from << 1) | carry;
                    carry = from >> 63;
                }
            }
            self.counts.push(found);
        }
        let counts = self.counts[bytes];
        let holds = |n: &i128| (counts[*n as usize / 64] >> (n % 64)) & 1 == 1;
        (0..=i128::from(Self::MOST)).filter(holds).collect()
    }
}

/// How many messages of one side the bytes between captured messages can be.
struct Sizes {
    least: u64,
    most: u64,
    /// The sizes known from the capture, and then also the smallest.
    known: [Sums; 2],
}
impl Sizes {
    fn new(limits: (u64, u64), mut known: BTreeSet<u64>) -> Self {
        if known.len() > Sums::SIZES {
            known.clear();
        }
        let mut all = known.clone();
        all.insert(limits.0);
        Self {
            least: limits.0.max(1),
            most: limits.1.max(1),
            known: [known, all].map(Sums::new),
        }
    }
    fn count(&mut self, bytes: u64) -> Counts {
        if bytes <= Sums::MOST * self.least {
            for known in &mut self.known {
                let list = known.of(bytes as usize);
                if !list.is_empty() {
                    return Counts::These(list);
                }
            }
        }
        // Too many to count, or one of them has a size that the capture does not show.
        let (least, most) = (bytes.div_ceil(self.most), bytes / self.least);
        Counts::Between(least.into(), most.into())
    }
}

/// Which request each response of a flow answers, if everything that the capture holds
/// of it agrees with a client that waits for each response before its next request,
/// whatever their keys are. Counting is not enough here, since any number of messages
/// can be missing with the bytes. But requests and responses of such a client alternate,
/// and the bytes between two messages that no other message has must be what this takes:
/// as many responses as requests between a request and a response or the other way round,
/// one more between two requests, and one less between two responses. A response answers
/// the request before it if nothing lies between them.
///
/// A message that was sent before its sender had got the one before it contradicts this,
/// and so does a response that does not fit its request. There are no answers then, because
/// each response could be one answer late. The second result says whether that holds for
/// those before the first contradiction too, if the capture does not show the start: a
/// response does not fit, or comes although no request can be open. A request without a
/// response is no such sign.
fn answers<P: Pairing>(
    pairing: &P,
    mut messages: Vec<Seen<'_, P::Key, P::Summary>>,
) -> (Option<Answers>, bool) {
    let mut known = [BTreeSet::new(), BTreeSet::new()];
    for m in &messages {
        let [own, other] = [m.side as usize, 1 - m.side as usize];
        known[own].insert(m.size);
        known[other].extend(m.summary.and_then(|s| pairing.partner_size(m.side, s)));
    }
    let [requests, responses] = known;
    let mut requests = Sizes::new(pairing.sizes(Side::Request), requests);
    let mut responses = Sizes::new(pairing.sizes(Side::Response), responses);
    messages.sort_by_key(|m| (m.reached[0], m.side, m.reached[1]));
    let mut answers = Some(Answers::new());
    let mut directions = [None; 2];
    // How many requests have no response yet, at least and at most.
    let mut open = (0, 0);
    let mut last: Option<Seen<'_, P::Key, P::Summary>> = None;
    for message in messages {
        let side = message.side as usize;
        if *directions[side].get_or_insert(message.direction) != message.direction {
            return (None, true);
        }
        // The bytes since the last message, without those of this one.
        let mut lost = message.missing;
        if let Some(last) = &last {
            for (i, lost) in lost.iter_mut().enumerate() {
                let own = if i == side { message.size as i64 } else { 0 };
                let bytes = message.reached[i].saturating_sub(last.reached[i]);
                *lost = u64::try_from(bytes.saturating_sub(own)).unwrap_or_else(|_| {
                    // The two were under way at the same time.
                    answers = None;
                    0
                });
            }
        }
        let request = last.as_ref().filter(|m| m.side == Side::Request);
        if let (Some(answers), Some(request), Side::Response, [0, 0]) =
            (&mut answers, request, message.side, lost)
        {
            let agree = match (request.summary, message.summary) {
                (Some(request), Some(response)) => pairing.compatible(request, response),
                _ => true,
            };
            if request.key != message.key || request.direction == message.direction || !agree {
                return (None, true);
            }
            answers.insert(message.reached[1], request.reached[0]);
        }
        let asked = requests.count(lost[0]);
        let answered = responses.count(lost[1]);
        // The request to the first response can have come before the capture did.
        let before = last.is_none() && !message.boundary_verified && lost == [0, 0];
        // Without a request that waits for its response, there is one before each response.
        let wanted = i128::from(message.side == Side::Response && !before);
        let waits = answers.is_some();
        if waits && !Counts::differ(&asked, &answered, wanted - open.0) {
            answers = None;
        }
        let ((a, b), (c, d)) = (asked.ends(), answered.ends());
        let (least, most) = (open.0 + a - d, open.1 + b - c);
        if answers.is_none() && (most < wanted || waits && least < wanted) {
            return (None, true);
        }
        let after = i128::from(message.side == Side::Request);
        open = if answers.is_some() {
            (after, after)
        } else {
            let one = 2 * after - 1;
            ((least + one).max(after), (most + one).max(after))
        };
        last = Some(message);
    }
    (answers, false)
}

/// What the messages of a flow that lost bytes tell about their order.
struct Order {
    answers: Option<Answers>,
    /// The responses may have been one answer late from the start.
    late: bool,
    /// Several requests or responses have one identifier.
    reused: bool,
}
impl Order {
    /// Separates the only request and the only response with a key if they are of different
    /// exchanges, or can be. A client that uses its identifiers again can have sent another
    /// such request, which the capture lacks, after the first got no response.
    fn separate<'g, 'a, S, R>(
        &self,
        requests: &[&'g Member<'a, S, R>],
        responses: &[&'g Member<'a, S, R>],
    ) -> Option<Vec<Exchange<'g, 'a, S, R>>> {
        let ([request], [response]) = (requests, responses) else {
            return None;
        };
        if !self.reused {
            return None;
        }
        if let Some(answers) = &self.answers {
            let answered = answers.get(&response.place?.end) == Some(&request.place?.end);
            return (!answered).then(|| apart(request, response));
        }
        let hidden = match (request.missing, response.missing) {
            (Some([before, _]), Some([_, by_then])) => by_then > before,
            // It had got more than this request. That can be another one.
            _ => response.acknowledged != Some(request.place?.end),
        };
        hidden.then(|| vec![Exchange::of(&[*request, *response], Partners::Unknown)])
    }
}

/// [`Order`] of every flow that lost bytes.
fn orders<P: Pairing, R>(
    pairing: &P,
    groups: &Groups<'_, P::Key, P::Summary, R>,
    unpaired: &Unpaired<'_, P::Key, R>,
) -> BTreeMap<([u8; 32], usize), Order> {
    let mut flows: BTreeMap<_, (Vec<_>, BTreeMap<_, [usize; 2]>)> = BTreeMap::new();
    for ((capture, flow, key), group) in groups {
        // Every message of a flow says whether the flow lost bytes.
        if group.iter().any(|m| m.transport_loss) {
            let (messages, used) = flows.entry((*capture, *flow)).or_default();
            messages.extend(group.iter().map(|m| m.seen(key, Some(&m.summary))));
            let used = used.entry(pairing.identifier(key)).or_default();
            for m in group {
                used[m.side as usize] += 1;
            }
        }
    }
    type Used<K> = BTreeMap<K, [usize; 2]>;
    let order = |((capture, flow), (mut messages, used)): (_, (Vec<_>, Used<P::Key>))| {
        let others = unpaired.get(&flow).into_iter().flatten();
        messages.extend(others.map(|(key, m)| m.as_ref()?.seen(key, None)));
        let messages: Option<Vec<_>> = messages.into_iter().collect();
        let told = messages.map(|messages| answers(pairing, messages));
        let (answers, late) = told.unwrap_or((None, true));
        let order = Order {
            answers,
            late,
            reused: used.values().flatten().any(|n| *n > 1),
        };
        ((capture, flow), order)
    };
    flows.into_iter().map(order).collect()
}

/// Splits a group by the request that each response answers.
fn by_answer<'g, 'a, S, R>(
    group: &'g [Member<'a, S, R>],
    answers: &Answers,
) -> Option<Vec<Exchange<'g, 'a, S, R>>> {
    let mut exchanges: BTreeMap<_, Exchange<'g, 'a, S, R>> = BTreeMap::new();
    for member in group {
        let end = member.place?.end;
        let at = match member.side {
            Side::Request => (end, None),
            Side::Response => match answers.get(&end) {
                Some(request) => (*request, None),
                None => (member.acknowledged?, Some(end)),
            },
        };
        let exchange = exchanges.entry(at).or_default();
        exchange.sides[member.side as usize].push(member);
    }
    Some(exchanges.into_values().collect())
}

/// The place of a message among those of a group: how much its sender had of the requests, or
/// had sent of them, with the request before the responses to it.
type Position = (i64, Side, i64);

/// Messages in the order of their places.
type Run<'g, 'a, S, R> = Vec<(Position, &'g Member<'a, S, R>)>;

/// The messages of a group in the order in which they were sent. Requests follow each other
/// as in their stream. A response comes after every request that it acknowledges and before
/// all others, or without that number after every request captured before it. `None` when the
/// protocol does not say where a message lies.
fn in_order<'g, 'a, S, R>(group: &'g [Member<'a, S, R>]) -> Option<Run<'g, 'a, S, R>> {
    // Per last packet of a request, the end of the latest request captured by then.
    let mut captured = BTreeMap::new();
    for request in group.iter().filter(|m| m.side == Side::Request) {
        let place = request.place?;
        let end = captured.entry(place.last).or_insert(place.end);
        *end = place.end.max(*end);
    }
    let mut latest = i64::MIN;
    for end in captured.values_mut() {
        latest = latest.max(*end);
        *end = latest;
    }
    let captured = |before: u64| {
        let earlier = captured.range(..before).next_back();
        earlier.map_or(i64::MIN, |(_, end)| *end)
    };
    let mut ordered = group
        .iter()
        .map(|m| {
            let place = m.place?;
            let position = match (m.side, m.acknowledged) {
                (Side::Request, _) => place.end,
                (Side::Response, Some(to)) => to,
                (Side::Response, None) => captured(place.first),
            };
            Some(((position, m.side, place.end), m))
        })
        .collect::<Option<Vec<_>>>()?;
    ordered.sort_by_key(|(position, _)| *position);
    Some(ordered)
}

/// Splits a group with a reused key by the order of its messages.
///
/// An exchange starts with a request while no earlier one is open, and ends when
/// every request in it has its response. So a request and the next response form an
/// exchange of their own only if everything before them was answered. Requests that
/// overlap stay together.
///
/// That ends at a request which never gets a response, and at the first byte that the
/// capture lacks. What comes then can have [`possible`] pairs. After a response too many all
/// exchanges are only possible, because each response could be the second one to the request
/// before.
///
/// There are none at all if a response does not fit its request, since all of them could be one
/// answer late, or if the order is not known. If `late` says so of the flow ([`answers`]),
/// the start of the connection must have been seen, and only what comes before the loss counts.
///
/// `None` when the protocol does not say where a message lies.
fn exchanges<'g, 'a, P: Pairing, R>(
    pairing: &P,
    group: &'g [Member<'a, P::Summary, R>],
    late: bool,
) -> Option<Vec<Exchange<'g, 'a, P::Summary, R>>> {
    let ordered = in_order(group)?;
    let reading = Reading::new(pairing, &ordered, late);
    let mut output = Vec::new();
    for exchange in reading.closed {
        match exchange.as_slice() {
            [(_, request), (_, response)] if request.side != response.side => {
                output.push(Exchange::of(&[request, response], reading.partners));
            }
            [(_, response)] if !response.boundary_verified => {
                output.push(Exchange::of(&[response], Partners::Known));
            }
            overlapping => output.extend(cut(overlapping)),
        }
    }
    let rest = &reading.rest;
    let pairs = reading.pairs.then(|| possible(pairing, rest)).flatten();
    output.extend(pairs.unwrap_or_else(|| cut(rest).collect()));
    Some(output)
}

/// What the order of the messages of a group says.
struct Reading<'g, 'a, S, R> {
    /// The exchanges that are complete before a loss and before a request without a response.
    closed: Vec<Run<'g, 'a, S, R>>,
    /// Whether the two messages of such an exchange belong together.
    partners: Partners,
    /// All other messages.
    rest: Run<'g, 'a, S, R>,
    /// Some of the others can be a [`possible`] pair.
    pairs: bool,
}
impl<'g, 'a, S, R> Reading<'g, 'a, S, R> {
    fn new<P: Pairing<Summary = S>>(
        pairing: &P,
        ordered: &[(Position, &'g Member<'a, S, R>)],
        late: bool,
    ) -> Self {
        let unknown = || Self {
            closed: Vec::new(),
            partners: Partners::Unknown,
            rest: ordered.to_vec(),
            pairs: false,
        };
        let (mut rest, before): (Run<'g, 'a, S, R>, Run<'g, 'a, S, R>) =
            ordered.iter().copied().partition(|(_, m)| m.after_loss());
        if ordered.iter().any(|(_, m)| m.order_uncertain)
            || late && before.iter().any(|(_, m)| !m.boundary_verified)
        {
            return unknown();
        }
        let mut directions = [None; 2];
        let mut open = 0usize;
        let mut partners = Partners::Known;
        let mut closed: Vec<Run<'g, 'a, S, R>> = Vec::new();
        for (position, member) in before {
            let side = member.side as usize;
            if *directions[side].get_or_insert(member.direction) != member.direction {
                return unknown();
            }
            let first = directions[Side::Request as usize].is_none();
            match member.side {
                Side::Request if open == 0 => closed.push(Vec::new()),
                Side::Request => {}
                Side::Response if open > 0 => open -= 1,
                // Its request came before the capture did.
                Side::Response if first && !member.boundary_verified => closed.push(Vec::new()),
                Side::Response if late => return unknown(),
                Side::Response => {
                    partners = Partners::Possible;
                    if closed.is_empty() {
                        closed.push(Vec::new());
                    }
                }
            }
            open += usize::from(member.side == Side::Request);
            if let Some(exchange) = closed.last_mut() {
                exchange.push((position, member));
            }
        }
        if open > 0 {
            rest.extend(closed.pop().into_iter().flatten());
            rest.sort_by_key(|(position, _)| *position);
        }
        let fits = |exchange: &Run<'g, 'a, S, R>| match exchange.as_slice() {
            [(_, a), (_, b)] if a.side != b.side => fit(pairing, a, b),
            _ => true,
        };
        if closed.iter().all(fits) {
            Self {
                closed,
                partners,
                rest,
                pairs: !late,
            }
        } else {
            unknown()
        }
    }
}

/// Whether the response is one to such a request.
fn fit<P: Pairing, R>(
    pairing: &P,
    request: &Member<'_, P::Summary, R>,
    response: &Member<'_, P::Summary, R>,
) -> bool {
    request.direction != response.direction
        && pairing.compatible(&request.summary, &response.summary)
}

/// Splits what comes after a loss, or from a request on that never gets a response. A request
/// and a response are a possible pair if nothing with their key comes between them, no other
/// response follows before the next request, and the capture lacks nothing between them. The
/// device may as well be one answer behind.
///
/// The capture has no response to a request after the last one, and no request to a response
/// before the first one. Everything else is [`cut`].
///
/// `None` when a possible pair does not fit. Then none of them is likely.
fn possible<'g, 'a, P: Pairing, R>(
    pairing: &P,
    ordered: &[(Position, &'g Member<'a, P::Summary, R>)],
) -> Option<Vec<Exchange<'g, 'a, P::Summary, R>>> {
    let is = |side| move |(_, m): &(Position, &Member<'a, P::Summary, R>)| m.side == side;
    let first = ordered.iter().position(is(Side::Request));
    let (before, ordered) = ordered.split_at(first.unwrap_or(ordered.len()));
    let last = ordered.iter().rposition(is(Side::Response));
    let (between, after) = ordered.split_at(last.map_or(0, |last| last + 1));
    let single =
        |(_, m): &(Position, &'g Member<'a, P::Summary, R>)| Exchange::of(&[*m], Partners::Known);
    let mut output: Vec<_> = before.iter().map(single).collect();
    let mut start = 0;
    let mut at = 0;
    while at < between.len() {
        let pair = match &between[at..] {
            [request, response, rest @ ..]
                if is(Side::Request)(request)
                    && is(Side::Response)(response)
                    && !rest.first().is_some_and(is(Side::Response)) =>
            {
                Some((request.1, response.1)).filter(|(a, b)| a.nothing_missing_until(b))
            }
            _ => None,
        };
        let Some((request, response)) = pair else {
            at += 1;
            continue;
        };
        if !fit(pairing, request, response) {
            return None;
        }
        output.extend(cut(&between[start..at]));
        output.push(Exchange::of(&[request, response], Partners::Possible));
        at += 2;
        start = at;
    }
    output.extend(cut(&between[start..]));
    output.extend(after.iter().map(single));
    Some(output)
}

/// So many messages whose partners are not known are listed together, and up to [`MOST`] if no
/// request begins there. A connection can have any number of them, and the evidence for one
/// transaction has a limit: the bundle of `MOST` messages with 125 registers each is within it.
const TOGETHER: usize = 8;
const MOST: usize = 12;

/// Divides messages whose partners are not known into pieces of a bounded size. Where a piece
/// ends says nothing about them.
fn cut<'g, 'a, S, R>(
    ordered: &[(Position, &'g Member<'a, S, R>)],
) -> impl Iterator<Item = Exchange<'g, 'a, S, R>> {
    let mut pieces: Vec<Exchange<'g, 'a, S, R>> = Vec::new();
    let mut length = 0;
    for (_, member) in ordered {
        let full = length >= TOGETHER && member.side == Side::Request || length >= MOST;
        if full || pieces.is_empty() {
            pieces.push(Exchange::of(&[], Partners::Unknown));
            length = 0;
        }
        length += 1;
        if let Some(piece) = pieces.last_mut() {
            piece.sides[member.side as usize].push(member);
        }
    }
    pieces.into_iter()
}

fn verdict<P: Pairing, R>(
    pairing: &P,
    requests: &[&Member<'_, P::Summary, R>],
    responses: &[&Member<'_, P::Summary, R>],
    competing: bool,
) -> Verdict {
    let unique = match (requests, responses) {
        ([request], [response]) => Some((request, response)),
        _ => None,
    };
    // A window can end before the loss that a message shows is known as one.
    let loss = requests
        .iter()
        .chain(responses)
        .any(|m| m.transport_loss || m.after_loss());
    if competing {
        Verdict::Ambiguous(Ambiguity::CompetingObservation)
    } else if pairing.reuse_is_ambiguous() && (requests.len() > 1 || responses.len() > 1) {
        Verdict::Ambiguous(Ambiguity::IdentifierReuse)
    } else if let Some((request, response)) = unique {
        if request.direction == response.direction {
            Verdict::Ambiguous(Ambiguity::DirectionsNotOpposite)
        } else if !pairing.compatible(&request.summary, &response.summary) {
            Verdict::Inconsistent
        } else if [request, response]
            .iter()
            .any(|m| !m.boundary_verified || m.after_loss())
        {
            // The lost bytes can hold another message with these identifiers.
            Verdict::PairUnverifiedBoundary
        } else {
            Verdict::Pair
        }
    } else if requests.is_empty() {
        if loss {
            Verdict::MissingInTransportLoss(Side::Request)
        } else {
            Verdict::Orphan
        }
    } else if responses.is_empty() {
        if loss {
            Verdict::MissingInTransportLoss(Side::Response)
        } else {
            Verdict::Unanswered
        }
    } else {
        Verdict::Ambiguous(Ambiguity::IdentifierReuse)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A protocol whose messages state their own admission.
    struct Toy {
        reuse: bool,
        loss_blocks: bool,
    }
    #[derive(Clone)]
    struct Message {
        key: u8,
        side: Option<Side>,
        admitted: std::result::Result<u8, Single>,
        boundary: bool,
        competes: bool,
        capture: Option<[u8; 32]>,
    }
    impl Pairing for Toy {
        type Message<'m> = &'m Message;
        type Key = u8;
        type Summary = u8;
        fn admit(
            &self,
            message: &&Message,
            _: &Context,
            budget: &mut Budget<'_>,
        ) -> Result<Admission<u8, u8>> {
            budget.charge(1, "toy_work")?;
            Ok(Admission {
                key: message.key,
                side: message.side,
                admitted: message.admitted.map(|summary| Admitted {
                    capture: [1; 32],
                    summary,
                    boundary_verified: message.boundary,
                }),
                capture: message.capture,
                // As Modbus: a message with prefix evidence competes by it.
                counterpart: !message.competes,
            })
        }
        fn compatible(&self, request: &u8, response: &u8) -> bool {
            request == response
        }
        fn reuse_is_ambiguous(&self) -> bool {
            self.reuse
        }
        fn loss_blocks_pairing(&self) -> bool {
            self.loss_blocks
        }
        fn competing_prefix(&self, message: &&Message) -> Option<([u8; 32], String)> {
            message.competes.then(|| ([1; 32], message.key.to_string()))
        }
        fn competing<W: Copy>(
            &self,
            evidence: &Evidence<W>,
            key: &u8,
            _: usize,
            _: &[&u8],
            remaining: &mut usize,
        ) -> Result<Vec<W>> {
            let found = evidence.get(&key.to_string());
            *remaining = remaining
                .checked_sub(found.len())
                .ok_or_else(|| Error::limit("toy_references"))?;
            Ok(found.to_vec())
        }
    }
    const TOY: Toy = Toy {
        reuse: false,
        loss_blocks: false,
    };

    fn message(key: u8, side: Side) -> Message {
        Message {
            key,
            side: Some(side),
            admitted: Ok(0),
            boundary: true,
            competes: true,
            capture: Some([1; 32]),
        }
    }
    fn context(direction: usize) -> Context {
        Context {
            flow: 0,
            direction,
            ambiguous: false,
            order_uncertain: false,
            acknowledged: None,
            missing: None,
            transport_loss: false,
            boundary_verified: true,
        }
    }
    fn run_with(
        pairing: &Toy,
        messages: &[(Message, Context)],
        competitors: &[Competitor<usize>],
        limits: &Limits,
    ) -> Result<Vec<Transaction<u8, usize, usize>>> {
        let inputs: Vec<Input<'_, Toy, usize>> = messages
            .iter()
            .enumerate()
            .map(|(reference, (message, context))| Input {
                context: *context,
                message,
                reference,
            })
            .collect();
        correlate(
            pairing,
            &inputs,
            competitors,
            |r| *r,
            &mut Budget::new(limits),
        )
    }
    fn verdicts(pairing: &Toy, messages: &[(Message, Context)]) -> Vec<Verdict> {
        run_with(pairing, messages, &[], &Limits::default())
            .unwrap()
            .iter()
            .map(|t| t.verdict)
            .collect()
    }

    #[test]
    fn a_unique_pair_needs_opposite_directions_agreement_and_verified_boundaries() {
        let request = (message(1, Side::Request), context(0));
        let response = (message(1, Side::Response), context(1));
        assert_eq!(
            verdicts(&TOY, &[request.clone(), response.clone()]),
            [Verdict::Pair]
        );
        let same = (message(1, Side::Response), context(0));
        assert_eq!(
            verdicts(&TOY, &[request.clone(), same]),
            [Verdict::Ambiguous(Ambiguity::DirectionsNotOpposite)]
        );
        let mut other = response.clone();
        other.0.admitted = Ok(9);
        assert_eq!(
            verdicts(&TOY, &[request.clone(), other]),
            [Verdict::Inconsistent]
        );
        let mut midstream = response.clone();
        midstream.0.boundary = false;
        assert_eq!(
            verdicts(&TOY, &[request.clone(), midstream]),
            [Verdict::PairUnverifiedBoundary]
        );
        assert_eq!(verdicts(&TOY, &[request]), [Verdict::Unanswered]);
        assert_eq!(verdicts(&TOY, &[response]), [Verdict::Orphan]);
    }

    #[test]
    fn reuse_is_ambiguous_before_a_missing_partner_only_when_the_protocol_says_so() {
        let request = (message(1, Side::Request), context(0));
        let two = [request.clone(), request.clone()];
        assert_eq!(verdicts(&TOY, &two), [Verdict::Unanswered]);
        let reuse = Toy {
            reuse: true,
            loss_blocks: false,
        };
        assert_eq!(
            verdicts(&reuse, &two),
            [Verdict::Ambiguous(Ambiguity::IdentifierReuse)]
        );
        let response = (message(1, Side::Response), context(1));
        assert_eq!(
            verdicts(&TOY, &[request.clone(), request, response]),
            [Verdict::Ambiguous(Ambiguity::IdentifierReuse)]
        );
    }

    #[test]
    fn singles_come_first_in_input_order_and_compete_with_their_key() {
        let mut incomplete = message(1, Side::Request);
        incomplete.admitted = Err(Single::Incomplete);
        let messages = [
            (message(2, Side::Request), context(0)),
            (message(1, Side::Request), context(0)),
            (message(1, Side::Response), context(1)),
            (incomplete, context(0)),
        ];
        let out = run_with(&TOY, &messages, &[], &Limits::default()).unwrap();
        let summary: Vec<_> = out
            .iter()
            .map(|t| (t.key, t.verdict, t.competing.clone()))
            .collect();
        assert_eq!(
            summary,
            [
                (1, Verdict::Single(Single::Incomplete), vec![]),
                (
                    1,
                    Verdict::Ambiguous(Ambiguity::CompetingObservation),
                    vec![3]
                ),
                (2, Verdict::Unanswered, vec![]),
            ]
        );
    }

    #[test]
    fn a_competitor_without_a_witness_blocks_its_flow_and_capture_only() {
        let messages = [
            (message(1, Side::Request), context(0)),
            (message(1, Side::Response), context(1)),
        ];
        let blanket = |capture| Competitor {
            flow: 0,
            capture,
            prefix: String::new(),
            witness: None,
        };
        let verdict = |competitor| {
            run_with(&TOY, &messages, &[competitor], &Limits::default()).unwrap()[0].verdict
        };
        assert_eq!(
            verdict(blanket([1; 32])),
            Verdict::Ambiguous(Ambiguity::CompetingObservation)
        );
        assert_eq!(verdict(blanket([2; 32])), Verdict::Pair);
    }

    #[test]
    fn loss_and_ambiguity_make_singles_according_to_the_protocol() {
        let mut lossy = context(0);
        lossy.transport_loss = true;
        let request = (message(1, Side::Request), lossy);
        // A protocol that pairs across loss: the missing response may be lost.
        assert_eq!(
            verdicts(&TOY, &[request.clone()]),
            [Verdict::MissingInTransportLoss(Side::Response)]
        );
        assert_eq!(
            verdicts(&TOY, &[(message(1, Side::Response), lossy)]),
            [Verdict::MissingInTransportLoss(Side::Request)]
        );
        let mut answered = message(1, Side::Response);
        answered.boundary = false;
        let mut lossy_response = context(1);
        lossy_response.transport_loss = true;
        assert_eq!(
            verdicts(&TOY, &[request.clone(), (answered, lossy_response)]),
            [Verdict::PairUnverifiedBoundary]
        );
        // Loss alone qualifies a pair whose messages report verified boundaries.
        assert_eq!(
            verdicts(
                &TOY,
                &[
                    request.clone(),
                    (message(1, Side::Response), lossy_response)
                ]
            ),
            [Verdict::PairUnverifiedBoundary]
        );
        let blocks = Toy {
            reuse: false,
            loss_blocks: true,
        };
        assert_eq!(
            verdicts(&blocks, &[request]),
            [Verdict::Single(Single::TransportDiscontinuity)]
        );
        let mut ambiguous = context(0);
        ambiguous.ambiguous = true;
        assert_eq!(
            verdicts(&TOY, &[(message(1, Side::Request), ambiguous)]),
            [Verdict::Single(Single::AmbiguousContext)]
        );
        // The protocol's own reason comes before the driver's ambiguity.
        let mut incomplete = message(1, Side::Request);
        incomplete.admitted = Err(Single::Incomplete);
        assert_eq!(
            verdicts(&TOY, &[(incomplete, ambiguous)]),
            [Verdict::Single(Single::Incomplete)]
        );
    }

    #[test]
    fn budgets_fail_the_whole_correlation() {
        let messages = [
            (message(1, Side::Request), context(0)),
            (message(1, Side::Response), context(1)),
        ];
        let limits = Limits {
            max_protocol_messages: 1,
            ..Limits::default()
        };
        let error = run_with(&TOY, &messages, &[], &limits).unwrap_err();
        assert_eq!(error.field, "correlation_messages");
        let limits = Limits {
            max_correlation_checks: 1,
            ..Limits::default()
        };
        let error = run_with(&TOY, &messages, &[], &limits).unwrap_err();
        assert_eq!(error.field, "toy_work");
        // References are charged to what admission left over.
        let mut single = message(1, Side::Request);
        single.admitted = Err(Single::Incomplete);
        let messages = [
            (single, context(0)),
            (message(1, Side::Request), context(0)),
        ];
        let limits = Limits {
            max_correlation_checks: 2,
            ..Limits::default()
        };
        let error = run_with(&TOY, &messages, &[], &limits).unwrap_err();
        assert_eq!(error.field, "toy_references");
    }

    #[test]
    fn a_message_without_a_role_is_unclassified_and_never_pairs() {
        let mut unknown = message(1, Side::Response);
        unknown.side = None;
        let transactions = run_with(
            &TOY,
            &[
                (message(1, Side::Request), context(0)),
                (unknown, context(1)),
            ],
            &[],
            &Limits::default(),
        )
        .unwrap();
        let single = &transactions[0];
        assert_eq!(
            single.verdict,
            Verdict::Single(Single::UnpairableShapeOrRole)
        );
        assert!(single.requests.is_empty() && single.responses.is_empty());
        assert_eq!(single.unclassified, [1]);
        // It still competes with the request's key, so no absence is claimed.
        assert_eq!(
            transactions[1].verdict,
            Verdict::Ambiguous(Ambiguity::CompetingObservation)
        );
        assert_eq!(transactions[1].requests, [0]);
    }

    #[test]
    fn a_kept_out_counterpart_blocks_the_absence_it_could_fill() {
        // A response with the request's key, kept out of pairing for a reason
        // that leaves it a possible counterpart, and without competing
        // evidence of its own.
        let kept_out = |reason| Message {
            admitted: Err(reason),
            competes: false,
            ..message(1, Side::Response)
        };
        for reason in [
            Single::AmbiguousContext,
            Single::Incomplete,
            Single::Unverified("direction"),
            Single::TransportDiscontinuity,
        ] {
            let transactions = run_with(
                &TOY,
                &[
                    (message(1, Side::Request), context(0)),
                    (kept_out(reason), context(1)),
                ],
                &[],
                &Limits::default(),
            )
            .unwrap();
            assert_eq!(transactions[0].verdict, Verdict::Single(reason));
            assert_eq!(
                transactions[1].verdict,
                Verdict::Ambiguous(Ambiguity::CompetingObservation),
                "{reason:?}"
            );
            assert_eq!(transactions[1].competing, [1]);
        }
        // A message the protocol takes out of the model is no counterpart,
        // and a kept-out message of the side present is not the missing one.
        for (reason, side) in [
            (Single::Unsolicited, Side::Response),
            (Single::AmbiguousContext, Side::Request),
        ] {
            let mut other = kept_out(reason);
            other.side = Some(side);
            let verdicts: Vec<_> = run_with(
                &TOY,
                &[(message(1, Side::Request), context(0)), (other, context(1))],
                &[],
                &Limits::default(),
            )
            .unwrap()
            .iter()
            .map(|t| t.verdict)
            .collect();
            assert_eq!(verdicts, [Verdict::Single(reason), Verdict::Unanswered]);
        }
        // Another key or flow is not blocked.
        let transactions = run_with(
            &TOY,
            &[
                (message(1, Side::Request), context(0)),
                (
                    Message {
                        key: 2,
                        ..kept_out(Single::AmbiguousContext)
                    },
                    context(1),
                ),
                (
                    kept_out(Single::AmbiguousContext),
                    Context {
                        flow: 1,
                        ..context(1)
                    },
                ),
            ],
            &[],
            &Limits::default(),
        )
        .unwrap();
        assert_eq!(transactions.last().unwrap().verdict, Verdict::Unanswered);
    }

    #[test]
    fn a_kept_out_counterpart_makes_a_pair_ambiguous_within_its_capture() {
        let kept_out = |side, capture| Message {
            admitted: Err(Single::Incomplete),
            competes: false,
            capture,
            ..message(1, side)
        };
        let pair_with = |other: Message| {
            run_with(
                &TOY,
                &[
                    (message(1, Side::Request), context(0)),
                    (message(1, Side::Response), context(1)),
                    (other, context(1)),
                ],
                &[],
                &Limits::default(),
            )
            .unwrap()
            .last()
            .unwrap()
            .clone()
        };
        // A second possible response or request: the pair is not unique.
        for side in [Side::Response, Side::Request] {
            let group = pair_with(kept_out(side, Some([1; 32])));
            assert_eq!(
                group.verdict,
                Verdict::Ambiguous(Ambiguity::CompetingObservation),
                "{side:?}"
            );
            assert_eq!(group.competing, [2]);
        }
        // A message bound to another capture does not compete; one whose
        // capture is unknown competes in every capture.
        assert_eq!(
            pair_with(kept_out(Side::Response, Some([2; 32]))).verdict,
            Verdict::Pair
        );
        assert_eq!(
            pair_with(kept_out(Side::Response, None)).verdict,
            Verdict::Ambiguous(Ambiguity::CompetingObservation)
        );
    }

    #[test]
    fn a_budget_carries_what_earlier_correlators_spent() {
        let limits = Limits {
            max_protocol_messages: 2,
            ..Limits::default()
        };
        let messages = [
            (message(1, Side::Request), context(0)),
            (message(1, Side::Response), context(1)),
        ];
        let inputs: Vec<Input<'_, Toy, usize>> = messages
            .iter()
            .enumerate()
            .map(|(reference, (message, context))| Input {
                context: *context,
                message,
                reference,
            })
            .collect();
        let mut first = Budget::new(&limits);
        correlate(&TOY, &inputs, &[], |r| *r, &mut first).unwrap();
        // A fresh budget fits the same messages again; one that carries the
        // first call's spending does not.
        correlate(&TOY, &inputs, &[], |r| *r, &mut Budget::new(&limits)).unwrap();
        let mut carried = Budget::new(&limits).with_spent(first.spent());
        let error = correlate(&TOY, &inputs, &[], |r| *r, &mut carried).unwrap_err();
        assert_eq!(error.field, "correlation_messages");
    }
}
