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
use pcap_evidence_core::provenance::{EvidenceBytes, PacketId};
use pcap_evidence_core::status::EvidenceStatus;
use pcap_evidence_core::tcp::{Acknowledgement, Missing, OUT_OF_ORDER};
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
    /// (no response expected, unsolicited, confirmations or unpairable shapes)
    /// cannot. One with an unsupported function can, if the protocol knows its side.
    pub fn could_be_the_counterpart(self) -> bool {
        matches!(
            self,
            Self::Incomplete
                | Self::MessageIncomplete
                | Self::Unverified(_)
                | Self::TransportDiscontinuity
                | Self::CaptureScopeInvalid
                | Self::AmbiguousContext
                | Self::UnsupportedFunctionOrRole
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

/// How sure it is that the reply of a pair belongs to its request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Association {
    /// The reply can belong to no other request.
    Verified,
    /// It can also belong to another one.
    Candidate,
}

impl Association {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Candidate => "candidate",
        }
    }
    /// What the reason of a pair says. `None` if no pair has this reason, and then nobody may
    /// take it for one that is certain.
    pub fn of_reason(reason: &str) -> Option<Self> {
        let mut pairs = Verdict::PAIRS.iter();
        pairs.find_map(|(pair, how)| (pair.reason() == reason).then_some(*how))
    }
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
    /// A pair that would be certain, but the response has an earlier time than the request, by more
    /// than [`OUT_OF_ORDER`]. The clock was set back between them, or files of a recorder are in
    /// the wrong order. Then the response can be of another connection with the same numbers.
    PairAgainstTime,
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
    /// The same at the edge of a flow whose connection goes on in another one: the missing
    /// side may lie there.
    MissingInOtherFlow(Side),
    /// The same beside a message that nobody can read, where the missing side can lie in that
    /// one ([`Pairing::hides`]).
    MissingInUnreadable(Side),
    /// One message that does not enter pairing.
    Single(Single),
}

impl Verdict {
    /// Every verdict that is a pair, and how sure each one is. This is the one list of them: the
    /// tables of the search and of the pages are compared with it.
    pub const PAIRS: [(Self, Association); 5] = [
        (Self::Pair, Association::Verified),
        (Self::PairByOrder, Association::Verified),
        (Self::PairUnverifiedBoundary, Association::Candidate),
        (Self::PairByOrderUnverifiedBoundary, Association::Candidate),
        (Self::PairAgainstTime, Association::Candidate),
    ];
    /// Why several messages can belong together in more than one way.
    pub const AMBIGUOUS: [Ambiguity; 3] = [
        Ambiguity::CompetingObservation,
        Ambiguity::IdentifierReuse,
        Ambiguity::DirectionsNotOpposite,
    ];
    /// Whether the transaction is one request with its response.
    pub fn is_pair(self) -> bool {
        Self::PAIRS.iter().any(|(pair, _)| *pair == self)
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
            Self::PairAgainstTime => (Candidate, "response_time_before_request"),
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
            Self::MissingInOtherFlow(Side::Response) => {
                (Incomplete, "response_may_lie_in_another_flow")
            }
            Self::MissingInOtherFlow(Side::Request) => {
                (Incomplete, "request_may_lie_in_another_flow")
            }
            Self::MissingInUnreadable(Side::Response) => {
                (Incomplete, "response_may_lie_in_unreadable_message")
            }
            Self::MissingInUnreadable(Side::Request) => {
                (Incomplete, "request_may_lie_in_unreadable_message")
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
    /// The driver found the bytes open to more than one interpretation, or a packet of the
    /// flow has no time. A clock that ran backwards is no such reason: which message comes first
    /// is told by the numbers of the stream.
    pub ambiguous: bool,
    /// How much of the other direction's stream the sender had when it sent the
    /// message: the lowest offset that one of its packets acknowledged. It could not
    /// answer anything after that, whatever the order of the capture says.
    pub acknowledged: Option<i64>,
    /// No packet of the message says what its sender had. All that a TCP connection carries after
    /// its first packet says it, so nobody can tell what such a response is to.
    pub silent: bool,
    /// When the first packet of the message was captured, in nanoseconds. `None` if it has no
    /// time, or no flow tells it.
    pub sent: Option<i64>,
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
    /// The capture did not see the start of the connection, and can lack what the other side
    /// sent right after it had got the message. Its first captured byte comes later than the
    /// message acknowledged, or it had acknowledged the message before that was captured. That can
    /// also be if packets came before those of the flow, and the flow has none of the other side
    /// before the message. The answer is then no more absent than after a loss.
    pub next_unseen: bool,
    /// The connection can have packets before and after those of the flow, which the driver
    /// judges as another flow.
    pub goes_on: [bool; 2],
}

impl Context {
    /// The context of a message in a flow that the capture has from its start to its end.
    pub fn whole(flow: usize, direction: usize) -> Self {
        Self {
            flow,
            direction,
            ambiguous: false,
            acknowledged: None,
            silent: false,
            sent: None,
            missing: None,
            transport_loss: false,
            boundary_verified: true,
            next_unseen: false,
            goes_on: [false; 2],
        }
    }
}

/// How a message that was kept out of pairing competes with the messages of its key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Competes {
    /// It belongs to no exchange of that key, or the protocol records it otherwise
    /// ([`Pairing::competing`]).
    No,
    /// It can be the partner of each of them that is of the other side.
    With(Side),
    /// It can be the partner of one that has no other. An exchange that is complete without
    /// it stays as it is.
    WithoutPartner(Side),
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
    /// Unless its reason says otherwise ([`Single::could_be_the_counterpart`]).
    pub competes: Competes,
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
    /// Its direction, and the offset of its first byte in that stream. It says nothing
    /// about exchanges that were complete before it. `None` competes with all of them.
    pub at: Option<(usize, i64)>,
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

impl Place {
    /// The place of a message whose bytes `raw` begin at `start` in their stream.
    pub fn of(raw: &EvidenceBytes, start: i64) -> Option<Self> {
        let frames = || raw.spans().iter().map(|span| span.packet.frame);
        Some(Self {
            first: frames().min()?,
            last: frames().max()?,
            start,
            end: start.checked_add_unsigned(raw.len() as u64)?,
        })
    }
    /// The smallest place that holds all of `parts`.
    pub fn around(parts: impl IntoIterator<Item = Option<Self>>) -> Option<Self> {
        parts.into_iter().reduce(|a, b| {
            let (a, b) = (a?, b?);
            Some(Self {
                first: a.first.min(b.first),
                last: a.last.max(b.last),
                start: a.start.min(b.start),
                end: a.end.max(b.end),
            })
        })?
    }
}

/// [`Context::acknowledged`] of a message that these packets carry, by what the packets of
/// its flow acknowledge. It is the lowest number and not the highest, because a station begins
/// to answer only after it has all of the request, and the first packet of a long answer can
/// have been sent long before the last.
pub fn acknowledged(
    packets: impl IntoIterator<Item = PacketId>,
    acknowledgements: &[Acknowledgement],
) -> Option<i64> {
    packets
        .into_iter()
        .filter_map(|packet| Acknowledgement::find(acknowledgements, packet.frame)?.to)
        .min()
}

/// [`Context::sent`] of a message at `place` in its stream.
pub fn sent(place: Option<Place>, acknowledgements: &[Acknowledgement]) -> Option<i64> {
    Acknowledgement::find(acknowledgements, place?.first)?.time
}

/// [`Context::missing`] of a message of one `direction` that ends at `end` in its stream, and
/// that acknowledged the other stream up to `acknowledged`.
pub fn missing(
    missing: &Missing,
    direction: usize,
    end: i64,
    acknowledged: Option<i64>,
) -> Option<[u64; 2]> {
    let other = 1usize.checked_sub(direction)?;
    Some([
        missing.before(direction, end),
        missing.before(other, acknowledged?),
    ])
}

/// [`Context::next_unseen`] of a message at `place` in its stream. `follows` says that packets
/// of the connection came before those of the flow.
pub fn next_unseen(
    place: Option<Place>,
    acknowledgements: &[Acknowledgement],
    follows: bool,
) -> bool {
    place.is_some_and(|place| {
        let packets = [place.first, place.last].into_iter();
        packets
            .filter_map(|frame| Acknowledgement::find(acknowledgements, frame))
            .any(|told| told.skipped || told.had.map_or(follows, |had| had >= place.end))
    })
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
    /// The key of the requests with which this response competes too, because the other side can
    /// answer it as it answers them.
    fn also_asks(&self, _message: &Self::Message<'_>, _context: &Context) -> Option<Self::Key> {
        None
    }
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
    /// Whether nothing but the order of all messages tells which response is to which request,
    /// so that a device can be one response behind and nobody sees it from the identifiers.
    /// Where the capture lacks bytes, pairing then compares all messages of the flow with
    /// a client that waits for each response.
    fn order_decides(&self) -> bool {
        false
    }
    /// The key of the requests to every station that are also requests of `key`. Each station
    /// answers them under a key of its own.
    fn to_every_station(&self, _key: &Self::Key) -> Option<Self::Key> {
        None
    }
    /// Whether transport loss keeps this protocol's messages after it out of pairing, or
    /// all of the flow where the loss has no place.
    fn loss_blocks_pairing(&self) -> bool {
        false
    }
    /// Whether other messages of its side can lie in this one. Nobody can read it, so its length can
    /// be wrong, and then it goes on over those that came after it.
    fn hides(&self, _message: &Self::Message<'_>) -> bool {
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
    /// [`Context::ambiguous`]
    ambiguous: bool,
    /// Where the message lies, `None` when the protocol does not say.
    place: Option<Place>,
    /// [`Context::acknowledged`]
    acknowledged: Option<i64>,
    /// [`Context::silent`], of a response. A request can come with the first packet.
    silent: bool,
    /// [`Context::sent`]
    sent: Option<i64>,
    /// [`Context::missing`]
    missing: Option<[u64; 2]>,
    /// [`Context::next_unseen`]
    next_unseen: bool,
    /// [`Context::goes_on`]
    goes_on: [bool; 2],
    reference: &'a R,
}
impl<'a, S, R> Member<'a, S, R> {
    fn new(
        side: Side,
        summary: S,
        input: &'a Context,
        place: Option<Place>,
        reference: &'a R,
    ) -> Self {
        Self {
            side,
            direction: input.direction,
            summary,
            boundary_verified: input.boundary_verified,
            transport_loss: input.transport_loss,
            ambiguous: input.ambiguous,
            place,
            acknowledged: input.acknowledged,
            silent: input.silent && side == Side::Response,
            sent: input.sent,
            missing: input.missing,
            next_unseen: input.next_unseen,
            goes_on: input.goes_on,
            reference,
        }
    }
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
        let mut missing = self.missing.filter(|_| !self.ambiguous)?;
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

/// A competing observation, and [`Competitor::at`].
#[derive(Clone, Copy)]
struct Rival<W> {
    witness: W,
    at: Option<(usize, i64)>,
}

/// A message that was kept out of pairing and competes with those of its key.
struct Kept<W> {
    capture: Option<[u8; 32]>,
    competes: Competes,
    rival: Rival<W>,
    /// Where it ends in its stream, and [`Context::acknowledged`].
    end: Option<i64>,
    acknowledged: Option<i64>,
}

/// The messages that can be the partner of one that has none, by their place in the stream of
/// the requests ([`Competes::WithoutPartner`]).
struct Spare<W> {
    requests: Vec<(i64, W)>,
    responses: Vec<(i64, W)>,
}
impl<W> Default for Spare<W> {
    fn default() -> Self {
        Self {
            requests: Vec::new(),
            responses: Vec::new(),
        }
    }
}
impl<W: Copy> Spare<W> {
    fn add(&mut self, side: Side, kept: &Kept<W>) {
        let witness = kept.rival.witness;
        // One without a place can be the partner of any message.
        match side {
            Side::Request => self.requests.push((kept.end.unwrap_or(i64::MIN), witness)),
            Side::Response => {
                let to = kept.acknowledged.unwrap_or(i64::MAX);
                self.responses.push((to, witness));
            }
        }
    }
    fn sort(&mut self) {
        self.requests.sort_by_key(|(end, _)| *end);
        self.responses.sort_by_key(|(to, _)| *to);
    }
    /// The first one whose sender had got `request`.
    fn answer<S, R>(&self, request: &Member<'_, S, R>) -> Option<W> {
        let end = request.place.map_or(i64::MIN, |place| place.end);
        let first = self.responses.partition_point(|(to, _)| *to < end);
        self.responses.get(first).map(|(_, witness)| *witness)
    }
    /// The last one that the sender of `response` had got.
    fn request<S, R>(&self, response: &Member<'_, S, R>) -> Option<W> {
        let to = response.acknowledged.unwrap_or(i64::MAX);
        let after = self.requests.partition_point(|(end, _)| *end <= to);
        let last = self.requests[..after].last();
        last.map(|(_, witness)| *witness)
    }
}

/// Where the messages of a flow lie that others can lie in ([`Pairing::hides`]).
#[derive(Default)]
struct Hiding {
    /// Where the first request begins in its stream.
    requests: Option<i64>,
    /// The last packet of the last response. It can have an answer to whatever came before it.
    responses: Option<u64>,
}
impl Hiding {
    fn add(&mut self, side: Side, place: Option<Place>) {
        match side {
            Side::Request => {
                let start = place.map_or(i64::MIN, |place| place.start);
                self.requests = Some(self.requests.map_or(start, |first| first.min(start)));
            }
            Side::Response => {
                let last = place.map_or(u64::MAX, |place| place.last);
                self.responses = self.responses.max(Some(last));
            }
        }
    }
    fn answers<S, R>(&self, request: &Member<'_, S, R>) -> bool {
        let sent = request.place.map_or(0, |place| place.first);
        self.responses.is_some_and(|last| sent < last)
    }
    fn asks<S, R>(&self, response: &Member<'_, S, R>) -> bool {
        let to = response.acknowledged.unwrap_or(i64::MAX);
        self.requests.is_some_and(|first| first < to)
    }
}

/// The place in each stream from which on something competes with a group.
struct Since([i64; 2]);
impl Since {
    /// `None` when one of the `rivals` has no place.
    fn of<W>(rivals: &[Rival<W>]) -> Option<Self> {
        let mut since = [i64::MAX; 2];
        for rival in rivals {
            let (direction, start) = rival.at?;
            let first = since.get_mut(direction)?;
            *first = start.min(*first);
        }
        Some(Self(since))
    }
    /// Whether it comes after a message: that one was sent before, by a sender that had got
    /// nothing of it.
    fn comes_after<S, R>(&self, m: &Member<'_, S, R>) -> bool {
        let Self(since) = self;
        let ends = |direction: usize, end: Option<i64>| {
            let since = since.get(direction).copied().unwrap_or(i64::MIN);
            since == i64::MAX || end.is_some_and(|end| end <= since)
        };
        ends(m.direction, m.place.map(|place| place.end))
            && ends(1usize.wrapping_sub(m.direction), m.acknowledged)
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
    let mut evidence: BTreeMap<([u8; 32], usize), Evidence<Rival<W>>> = BTreeMap::new();
    let mut blocked = BTreeSet::new();
    for competitor in competitors {
        match competitor.witness {
            Some(witness) => {
                budget.competitor()?;
                let at = competitor.at;
                evidence
                    .entry((competitor.capture, competitor.flow))
                    .or_default()
                    .record(competitor.prefix.clone(), Rival { witness, at });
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
    let mut held: BTreeMap<(usize, P::Key), Vec<Kept<W>>> = BTreeMap::new();
    // The messages of each capture and flow that others can lie in.
    let mut hiding: BTreeMap<(Option<[u8; 32]>, usize), Hiding> = BTreeMap::new();
    let mut unpaired = Unpaired::default();
    let mut output = Vec::new();
    for input in inputs {
        budget.message()?;
        let context = &input.context;
        let admission = pairing.admit(&input.message, context, budget)?;
        // What came before the first loss is whole.
        let after_loss = context.transport_loss && context.missing != Some([0; 2]);
        let single = if pairing.loss_blocks_pairing() && after_loss {
            Err(Single::TransportDiscontinuity)
        } else if context.ambiguous {
            admission.admitted.and(Err(Single::AmbiguousContext))
        } else {
            admission.admitted
        };
        let place = pairing.place(&input.message);
        let kept = |competes| {
            let known = place.filter(|_| admission.capture.is_some());
            Kept {
                capture: admission.capture,
                competes,
                rival: Rival {
                    witness: witness(&input.reference),
                    at: known.map(|place| (context.direction, place.start)),
                },
                end: place.map(|place| place.end),
                acknowledged: context.acknowledged,
            }
        };
        if let Some(key) = pairing.also_asks(&input.message, context) {
            let held = held.entry((context.flow, key)).or_default();
            held.push(kept(Competes::With(Side::Request)));
        }
        match (single, admission.side) {
            (Ok(admitted), Some(side)) => groups
                .entry((admitted.capture, context.flow, admission.key))
                .or_default()
                .push(Member {
                    boundary_verified: admitted.boundary_verified,
                    ..Member::new(side, admitted.summary, context, place, &input.reference)
                }),
            // A message whose role is unknown never pairs.
            (single, side) => {
                if context.transport_loss {
                    // It is not known here whether this one begins the connection.
                    let member =
                        side.map(|side| Member::new(side, (), context, place, &input.reference));
                    let known = (admission.key.clone(), member);
                    unpaired.entry(context.flow).or_default().push(known);
                }
                if let Some(side) = side.filter(|_| pairing.hides(&input.message)) {
                    let at = (admission.capture, context.flow);
                    hiding.entry(at).or_default().add(side, place);
                }
                let reason = single.err().unwrap_or(Single::UnpairableShapeOrRole);
                if admission.competes != Competes::No && reason.could_be_the_counterpart() {
                    held.entry((context.flow, admission.key.clone()))
                        .or_default()
                        .push(kept(admission.competes));
                }
                if let Some((capture, prefix)) = pairing.competing_prefix(&input.message) {
                    evidence.entry((capture, context.flow)).or_default().record(
                        prefix,
                        Rival {
                            witness: witness(&input.reference),
                            at: None,
                        },
                    );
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
    let every = every_station(pairing, &groups, &held, &witness);
    for ((capture, flow, key), group) in groups {
        let requests: Vec<_> = group.iter().filter(|m| m.side == Side::Request).collect();
        let responses: Vec<_> = group.iter().filter(|m| m.side == Side::Response).collect();
        let summaries: Vec<_> = responses.iter().map(|m| &m.summary).collect();
        let mut rivals = pairing.competing(
            evidence.get(&(capture, flow)).unwrap_or(&empty),
            &key,
            requests.len(),
            &summaries,
            &mut remaining,
        )?;
        // A kept-out message of one side competes with a group that has a
        // member of the other side: it could be that member's counterpart,
        // so the group's absence verdict or its unique pair is unsupported.
        let answers = |side| match side {
            Side::Request => !responses.is_empty(),
            Side::Response => !requests.is_empty(),
        };
        let mut spare = Spare::default();
        let kept_out = held.get(&(flow, key.clone())).into_iter().flatten();
        for kept in kept_out {
            remaining = remaining
                .checked_sub(1)
                .ok_or_else(|| Error::limit("correlation_checks"))?;
            match kept.competes {
                _ if kept.capture.is_some_and(|own| own != capture) => {}
                Competes::With(side) if answers(side) => rivals.push(kept.rival),
                Competes::WithoutPartner(side) if answers(side) => spare.add(side, kept),
                _ => {}
            }
        }
        spare.sort();
        let mut blocked = blocked.contains(&(capture, flow));
        if let Some(to_every) = pairing.to_every_station(&key) {
            let own = to_every == key;
            let side = [Side::Request, Side::Response][usize::from(own)];
            let of = |capture| every.get(&(capture, flow, to_every.clone()));
            let others = [of(Some(capture)), of(None)].into_iter().flatten();
            let others: Vec<_> = others.flat_map(|sides| &sides[side as usize]).collect();
            if answers(side) && !others.is_empty() {
                // Many requests to many stations would take more than there is.
                blocked |= others.len() > remaining / 4;
                if !blocked {
                    remaining -= others.len();
                    rivals.extend(others);
                }
            }
        }
        let contested = blocked || !rivals.is_empty();
        let reused = requests.len() > 1 || responses.len() > 1;
        let divided = if contested {
            let since = Since::of(&rivals).filter(|_| !blocked);
            contest(pairing, &group, since.as_ref())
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
        // Each piece names competing observations. Where that would be out of proportion, the
        // group stays whole.
        let most = (NAMED * (group.len() + rivals.len())).min(remaining / 2);
        let divided = divided.and_then(|exchanges| {
            let named = rivals_of(&exchanges, &rivals, most)?;
            remaining -= named.iter().map(Vec::len).sum::<usize>();
            Some(exchanges.into_iter().zip(named).collect::<Vec<_>>())
        });
        let exchanges = divided.unwrap_or_else(|| {
            let partners = if contested {
                Partners::Contested
            } else {
                Partners::Alone
            };
            let all: Vec<_> = group.iter().collect();
            let rivals = rivals.iter().map(|rival| rival.witness).collect();
            vec![(Exchange::of(&all, partners), rivals)]
        });
        for (exchange, competing) in exchanges {
            let [requests, responses] = exchange.sides;
            let verdict = match (verdict(pairing, &requests, &responses), exchange.partners) {
                (_, Partners::Contested) => Verdict::Ambiguous(Ambiguity::CompetingObservation),
                (_, Partners::Unknown) => Verdict::Ambiguous(Ambiguity::IdentifierReuse),
                (Verdict::Pair, Partners::Known) => Verdict::PairByOrder,
                (
                    Verdict::Pair | Verdict::PairUnverifiedBoundary,
                    Partners::Known | Partners::Possible,
                ) => Verdict::PairByOrderUnverifiedBoundary,
                (other, _) => other,
            };
            let verdict = match (verdict, requests.as_slice(), responses.as_slice()) {
                (Verdict::Pair | Verdict::PairByOrder, [request], [response])
                    if against_time(request.sent, response.sent) =>
                {
                    Verdict::PairAgainstTime
                }
                (other, ..) => other,
            };
            let partner = match verdict {
                Verdict::Unanswered | Verdict::MissingInOtherFlow(Side::Response) => {
                    requests.iter().find_map(|request| spare.answer(request))
                }
                Verdict::Orphan | Verdict::MissingInOtherFlow(Side::Request) => responses
                    .iter()
                    .find_map(|response| spare.request(response)),
                _ => None,
            };
            let (verdict, competing) = match partner {
                Some(partner) => (
                    Verdict::Ambiguous(Ambiguity::CompetingObservation),
                    vec![partner],
                ),
                None => (verdict, competing),
            };
            let hiding = [Some(capture), None].map(|capture| hiding.get(&(capture, flow)));
            let mut hiding = hiding.into_iter().flatten();
            let verdict = match verdict {
                Verdict::Unanswered
                    if hiding.any(|all| requests.iter().any(|one| all.answers(one))) =>
                {
                    Verdict::MissingInUnreadable(Side::Response)
                }
                Verdict::Orphan if hiding.any(|all| responses.iter().any(|one| all.asks(one))) => {
                    Verdict::MissingInUnreadable(Side::Request)
                }
                verdict => verdict,
            };
            output.push(Transaction {
                flow,
                key: key.clone(),
                requests: requests.iter().map(|m| m.reference.clone()).collect(),
                responses: responses.iter().map(|m| m.reference.clone()).collect(),
                unclassified: Vec::new(),
                competing,
                verdict,
            });
        }
    }
    budget.work = budget.limits.max_correlation_checks - remaining;
    Ok(output)
}

/// So many times as a group has messages and competing observations, its pieces may name one.
const NAMED: usize = 32;

/// Per capture and flow, the requests to every station and the responses of the stations, by
/// [`Pairing::to_every_station`]. A message that was kept out of pairing can have no known capture.
type EveryStation<K, W> = BTreeMap<(Option<[u8; 32]>, usize, K), [Vec<Rival<W>>; 2]>;

fn every_station<P: Pairing, R, W: Copy>(
    pairing: &P,
    groups: &Groups<'_, P::Key, P::Summary, R>,
    held: &BTreeMap<(usize, P::Key), Vec<Kept<W>>>,
    witness: impl Fn(&R) -> W,
) -> EveryStation<P::Key, W> {
    let mut every = EveryStation::new();
    // Only a group of requests to every station needs the responses of the stations.
    let mut asked = BTreeSet::new();
    for own in [true, false] {
        let side = [Side::Response, Side::Request][usize::from(own)];
        let wanted = |key: &P::Key| {
            let to_every = pairing.to_every_station(key);
            to_every.filter(|to_every| (to_every == key) == own)
        };
        for ((capture, flow, key), group) in groups {
            let Some(to_every) = wanted(key) else {
                continue;
            };
            let at = (*flow, to_every);
            if own {
                asked.insert(at.clone());
            } else if !asked.contains(&at) {
                continue;
            }
            let members = group.iter().filter(|m| m.side == side).map(|m| Rival {
                witness: witness(m.reference),
                at: m.place.map(|place| (m.direction, place.start)),
            });
            let sides: &mut [Vec<_>; 2] = every.entry((Some(*capture), at.0, at.1)).or_default();
            sides[side as usize].extend(members);
        }
        for ((flow, key), kept) in held {
            let Some(to_every) = wanted(key) else {
                continue;
            };
            if !own && !asked.contains(&(*flow, to_every.clone())) {
                continue;
            }
            for kept in kept.iter().filter(|k| k.competes == Competes::With(side)) {
                let sides = every.entry((kept.capture, *flow, to_every.clone()));
                sides.or_default()[side as usize].push(kept.rival);
            }
        }
    }
    every
}

/// Splits a group with which something competes, from the place `since` on or everywhere. The
/// exchanges that were complete before it are as in [`exchanges`]. All others are [`cut`].
fn contest<'g, 'a, P: Pairing, R>(
    pairing: &P,
    group: &'g [Member<'a, P::Summary, R>],
    since: Option<&Since>,
) -> Option<Vec<Exchange<'g, 'a, P::Summary, R>>> {
    let ordered = in_order(group)?;
    let (mut output, rest) = match since {
        Some(since) => {
            let reading = Reading::new(pairing, &ordered, false, Some(since));
            (reading.complete(), reading.rest)
        }
        None => (Vec::new(), ordered),
    };
    output.extend(cut(&rest).map(|piece| Exchange {
        partners: Partners::Contested,
        ..piece
    }));
    Some(output)
}

/// The competing observations to name with each of the `exchanges`: all of them if they
/// compete with one only. Otherwise those with a place are named with the messages around
/// them, and at most [`MOST`] each time. `None` if that makes more than `most`.
fn rivals_of<S, R, W: Copy>(
    exchanges: &[Exchange<'_, '_, S, R>],
    rivals: &[Rival<W>],
    most: usize,
) -> Option<Vec<Vec<W>>> {
    let contested = |exchange: &Exchange<'_, '_, S, R>| exchange.partners == Partners::Contested;
    let copies = exchanges.iter().filter(|e| contested(e)).count();
    // By direction, where each begins, in this order.
    let mut placed = [Vec::new(), Vec::new()];
    let mut everywhere = Vec::new();
    for rival in rivals {
        match rival.at {
            Some((direction @ (0 | 1), start)) if copies > 1 => {
                placed[direction].push((start, rival.witness));
            }
            _ => everywhere.push(rival.witness),
        }
    }
    let each = everywhere.len() + placed.iter().map(|p| p.len().min(MOST)).sum::<usize>();
    copies.checked_mul(each).filter(|all| *all <= most)?;
    for placed in &mut placed {
        placed.sort_by_key(|(start, _)| *start);
    }
    // How many of them lie before the messages.
    let mut before = [0; 2];
    let of = |exchange: &Exchange<'_, '_, S, R>| {
        if !contested(exchange) {
            return Vec::new();
        }
        let mut near = everywhere.clone();
        for (direction, placed) in placed.iter().enumerate() {
            let reached = exchange.sides.iter().flatten().filter_map(|m| {
                let own = m.direction == direction;
                own.then_some(m.place?.end).or(m.acknowledged)
            });
            let reached = reached.max().unwrap_or(i64::MAX);
            let among = placed.partition_point(|(start, _)| *start < reached);
            // Also the last one before, and the next one.
            let first = before[direction].min(among).saturating_sub(1);
            let last = placed.len().min(among + 1);
            let first = first.max(last.saturating_sub(MOST));
            near.extend(placed[first..last].iter().map(|(_, witness)| *witness));
            before[direction] = among;
        }
        near
    };
    Some(exchanges.iter().map(of).collect())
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
    /// The partner of each can be one of the competing observations.
    Contested,
    /// No other message has their key, so that their order says nothing more.
    Alone,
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
///
/// Nothing is lost before a known start. A message whose sender had not got all of that was
/// under way at the same time.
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
    let start_known = messages.iter().any(|m| m.boundary_verified);
    let start = if start_known { 0 } else { i64::MIN };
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
        if message.reached.iter().any(|reached| *reached < start) {
            answers = None;
        }
        // The bytes since the last message, without those of this one.
        let mut lost = message.missing;
        if let Some(last) = &last {
            for (i, lost) in lost.iter_mut().enumerate() {
                let own = if i == side { message.size as i64 } else { 0 };
                let bytes = message.reached[i].saturating_sub(last.reached[i].max(start));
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
    let answers = |messages: Vec<Option<_>>| {
        let messages = messages.into_iter().collect::<Option<Vec<_>>>();
        messages.map_or((None, true), |messages| answers(pairing, messages))
    };
    type Used<K> = BTreeMap<K, [usize; 2]>;
    let order = |((capture, flow), (mut messages, used)): (_, (Vec<_>, Used<P::Key>))| {
        let others = unpaired.get(&flow).into_iter().flatten();
        messages.extend(others.map(|(key, m)| m.as_ref()?.seen(key, None)));
        let (answers, late) = if pairing.order_decides() {
            answers(messages)
        } else {
            (None, false)
        };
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
/// before. So are those after an exchange of more than [`OVERLAP`] requests, and those from a
/// response on that does not say what its sender had.
///
/// There are none at all if the responses of an exchange do not fit its requests, since all of
/// them could be one answer late, or if the order is not known. If `late` says so of the flow
/// ([`answers`]),
/// the start of the connection must have been seen, and only what comes before the loss counts.
///
/// `None` when the protocol does not say where a message lies.
fn exchanges<'g, 'a, P: Pairing, R>(
    pairing: &P,
    group: &'g [Member<'a, P::Summary, R>],
    late: bool,
) -> Option<Vec<Exchange<'g, 'a, P::Summary, R>>> {
    let ordered = in_order(group)?;
    let single = |(_, m): &(_, &'g _)| Exchange::of(&[*m], Partners::Known);
    if group.iter().all(|m| m.side == group[0].side) {
        // Nothing in the capture can be the partner of one of them, whatever their order is.
        return Some(ordered.iter().map(single).collect());
    }
    let reading = Reading::new(pairing, &ordered, late, None);
    let mut output = reading.complete();
    let rest = &reading.rest;
    let pairs = reading.pairs.then(|| possible(pairing, rest)).flatten();
    output.extend(pairs.unwrap_or_else(|| cut(rest).collect()));
    Some(output)
}

/// What the order of the messages of a group says.
struct Reading<'g, 'a, S, R> {
    /// The exchanges that are complete before a loss and before a request without a response.
    closed: Vec<Run<'g, 'a, S, R>>,
    /// In how many of the first ones the two messages belong together. In the others that is
    /// possible.
    sure: usize,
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
        since: Option<&Since>,
    ) -> Self {
        let unknown = || Self {
            closed: Vec::new(),
            sure: 0,
            rest: ordered.to_vec(),
            pairs: false,
        };
        let early = |m: &Member<'_, S, R>| {
            !m.after_loss() && since.is_none_or(|since| since.comes_after(m))
        };
        let last = ordered.iter().rposition(|(_, m)| early(m));
        let (mut rest, mut before): (Run<'g, 'a, S, R>, Run<'g, 'a, S, R>) = (vec![], vec![]);
        for (at, one) in ordered.iter().enumerate() {
            // A request says what its sender had got when it sent it last, or nothing. The sender
            // of a later message had got it.
            let sent = one.1.side == Side::Request || one.1.acknowledged.is_none();
            if early(one.1) || sent && last.is_some_and(|last| at < last) {
                before.push(*one);
            } else {
                rest.push(*one);
            }
        }
        if late && before.iter().any(|(_, m)| !m.boundary_verified) {
            return unknown();
        }
        let mut directions = [None; 2];
        let mut open = 0usize;
        let mut too_many = false;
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
                    too_many = true;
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
        // The order that the capture has it in is all that is known of a silent one.
        let silent = |exchange: &Run<'g, 'a, S, R>| exchange.iter().any(|(_, m)| m.silent);
        let mut sure = match closed.iter().position(silent) {
            _ if too_many => 0,
            Some(at) => at,
            None => closed.len(),
        };
        // There can be more responses, but each request needs one.
        let mut fits = |(at, exchange): (usize, &Run<'g, 'a, S, R>)| {
            let of = |side| {
                let of = exchange.iter().filter(move |(_, m)| m.side == side);
                of.collect::<Vec<_>>()
            };
            let (requests, responses) = (of(Side::Request), of(Side::Response));
            if requests.len() > OVERLAP {
                sure = sure.min(at);
                return true;
            }
            let sizes = [requests.len(), responses.len()];
            matched(sizes, |request, response| {
                let (request, response) = (requests[request], responses[response]);
                request.0 < response.0 && fit(pairing, request.1, response.1)
            })
        };
        if closed.iter().enumerate().all(&mut fits) {
            Self {
                closed,
                sure,
                rest,
                pairs: !late,
            }
        } else {
            unknown()
        }
    }
    /// The complete exchanges.
    fn complete(&self) -> Vec<Exchange<'g, 'a, S, R>> {
        let mut output = Vec::new();
        for (at, exchange) in self.closed.iter().enumerate() {
            match exchange.as_slice() {
                [(_, request), (_, response)] if request.side != response.side => {
                    let known = at < self.sure;
                    let partners = [Partners::Possible, Partners::Known][usize::from(known)];
                    output.push(Exchange::of(&[request, response], partners));
                }
                [(_, response)] if !response.boundary_verified => {
                    output.push(Exchange::of(&[response], Partners::Known));
                }
                overlapping => output.extend(cut(overlapping)),
            }
        }
        output
    }
}

/// So many requests with one key can wait for their responses at a time. If more do, nobody can
/// say what the messages after them belong to.
pub(crate) const OVERLAP: usize = 32;

/// Whether each of some requests can have a response of its own. `sizes` says how many of both
/// there are, and `fits` whether a response can be to a request.
pub(crate) fn matched(sizes: [usize; 2], fits: impl Fn(usize, usize) -> bool) -> bool {
    /// Finds a response for `request`, if need be one of another request that can have another.
    fn find(
        request: usize,
        fits: &impl Fn(usize, usize) -> bool,
        taken: &mut [Option<usize>],
        tried: &mut [bool],
    ) -> bool {
        for response in 0..taken.len() {
            if tried[response] || !fits(request, response) {
                continue;
            }
            tried[response] = true;
            let other = taken[response];
            if other.is_none_or(|other| find(other, fits, taken, tried)) {
                taken[response] = Some(request);
                return true;
            }
        }
        false
    }
    let [requests, responses] = sizes;
    let mut taken = vec![None; responses];
    (0..requests).all(|request| find(request, &fits, &mut taken, &mut vec![false; responses]))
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

/// Whether a response was captured so long before its request that no recorder explains it.
fn against_time(request: Option<i64>, response: Option<i64>) -> bool {
    let times = request.zip(response);
    times.is_some_and(|(request, response)| {
        i128::from(request) - i128::from(response) > OUT_OF_ORDER
    })
}

fn verdict<P: Pairing, R>(
    pairing: &P,
    requests: &[&Member<'_, P::Summary, R>],
    responses: &[&Member<'_, P::Summary, R>],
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
    if pairing.reuse_is_ambiguous() && (requests.len() > 1 || responses.len() > 1) {
        Verdict::Ambiguous(Ambiguity::IdentifierReuse)
    } else if let Some((request, response)) = unique {
        if request.direction == response.direction {
            Verdict::Ambiguous(Ambiguity::DirectionsNotOpposite)
        } else if !pairing.compatible(&request.summary, &response.summary) {
            Verdict::Inconsistent
        } else if [request, response]
            .iter()
            .any(|m| !m.boundary_verified || m.after_loss() || m.silent)
        {
            // The lost bytes can hold another message with these identifiers.
            Verdict::PairUnverifiedBoundary
        } else {
            Verdict::Pair
        }
    } else if requests.is_empty() {
        if loss {
            Verdict::MissingInTransportLoss(Side::Request)
        } else if responses.iter().any(|m| m.goes_on[0]) {
            Verdict::MissingInOtherFlow(Side::Request)
        } else {
            Verdict::Orphan
        }
    } else if responses.is_empty() {
        let unseen = requests.iter().any(|m| m.next_unseen);
        let [before, after] = [0, 1].map(|at| requests.iter().any(|m| m.goes_on[at]));
        if !loss && (after || before && unseen) {
            Verdict::MissingInOtherFlow(Side::Response)
        } else if loss || unseen {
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
                competes: match message.side {
                    Some(side) if !message.competes => Competes::With(side),
                    _ => Competes::No,
                },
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
        Context::whole(0, direction)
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

    /// A recorder can write packets a little out of order. A response that was there long before the
    /// request can be one of another connection with the same numbers.
    #[test]
    fn a_response_with_an_earlier_time_is_a_candidate_only() {
        const SECOND: i64 = 1_000_000_000;
        for (request, response, expected) in [
            (
                Some(20 * SECOND),
                Some(10 * SECOND),
                Verdict::PairAgainstTime,
            ),
            (
                Some(20 * SECOND + 1),
                Some(19 * SECOND),
                Verdict::PairAgainstTime,
            ),
            (Some(20 * SECOND), Some(19 * SECOND), Verdict::Pair),
            (Some(20 * SECOND), Some(9000 * SECOND), Verdict::Pair),
            (Some(i64::MAX), Some(i64::MIN), Verdict::PairAgainstTime),
            (None, Some(10 * SECOND), Verdict::Pair),
            (Some(20 * SECOND), None, Verdict::Pair),
        ] {
            let sent = |direction, sent| Context {
                sent,
                ..context(direction)
            };
            let pair = [
                (message(1, Side::Request), sent(0, request)),
                (message(1, Side::Response), sent(1, response)),
            ];
            assert_eq!(
                verdicts(&TOY, &pair),
                [expected],
                "{request:?} {response:?}"
            );
        }
        assert_eq!(
            Association::of_reason("response_time_before_request"),
            Some(Association::Candidate)
        );
    }

    #[test]
    fn each_request_needs_a_response_of_its_own() {
        // For each request, the responses that fit.
        for (requests, responses, expected) in [
            (&[][..], 0, true),
            (&[&[0][..]], 1, true),
            (&[&[]], 1, false),
            (&[&[0], &[0]], 2, false),
            // The first one has to take another response than the first that fits.
            (&[&[0, 1], &[0]], 2, true),
            (&[&[0, 1], &[0, 2], &[0]], 3, true),
            (&[&[0, 1], &[0, 1], &[0, 1], &[2, 3]], 4, false),
            // There can be more responses than requests.
            (&[&[2]], 3, true),
        ] {
            let sizes = [requests.len(), responses];
            let found = matched(sizes, |request, response| {
                requests[request].contains(&response)
            });
            assert_eq!(found, expected, "{requests:?}");
        }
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
            at: None,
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
