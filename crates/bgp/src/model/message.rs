//! Typed results of decoding one BGP message.
use crate::model::attrs::{
    As4Reconstruction, AttributeRange, MalformedAttributeEnvelope, PathAttributes,
};
use crate::model::prefix::Prefix;
use crate::model::status::{
    OpaqueNlriKind, PeerRelationship, PeerRelationshipBasis, RouteAction, SourceKind, UpdateAction,
    UpdateDisposition,
};
use pcap_evidence_core::depth::Limits;
use pcap_evidence_core::json::Json;
use pcap_evidence_core::provenance::Evidence;
use std::sync::Arc;

/// One route action decoded from an UPDATE (or supplied by an importer),
/// with the attribute occurrences that apply to it.
#[derive(Clone, Debug)]
pub struct RouteRecord {
    pub(crate) action: RouteAction,
    pub(crate) prefix: Prefix,
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) path_id: Option<u32>,
    pub(crate) attributes: Arc<PathAttributes>,
    pub(crate) attribute_ranges: Arc<[AttributeRange]>,
}
impl RouteRecord {
    pub fn action(&self) -> RouteAction {
        self.action
    }
    pub fn prefix(&self) -> &Prefix {
        &self.prefix
    }
    pub fn field_range(&self) -> std::ops::Range<usize> {
        self.start..self.end
    }
    pub fn path_id(&self) -> Option<u32> {
        self.path_id
    }
    pub fn attributes(&self) -> &PathAttributes {
        &self.attributes
    }
    pub fn attribute_ranges(&self) -> &[AttributeRange] {
        &self.attribute_ranges
    }
}

/// The typed result of decoding one UPDATE under a layout context: route
/// actions after RFC 7606 handling, every attribute occurrence, and the NLRI
/// retained only by hash.
#[derive(Clone, Debug)]
pub struct DecodedUpdate {
    pub(crate) records: Vec<RouteRecord>,
    pub(crate) issues: Vec<&'static str>,
    pub(crate) attribute_ranges: Vec<AttributeRange>,
    pub(crate) disposition: UpdateDisposition,
    pub(crate) known_disposition: UpdateAction,
    pub(crate) peer_relationship: PeerRelationship,
    pub(crate) peer_relationship_basis: PeerRelationshipBasis,
    pub(crate) peer_relationship_unresolved: bool,
    pub(crate) end_of_rib: Vec<(u16, u8)>,
    pub(crate) as4_reconstruction: As4Reconstruction,
    pub(crate) opaque_nlri: Vec<OpaqueNlri>,
    pub(crate) missing_mandatory: Vec<u8>,
    pub(crate) malformed_attribute_envelope: Option<MalformedAttributeEnvelope>,
    pub(crate) internal_local_pref_missing: bool,
}
impl DecodedUpdate {
    pub fn records(&self) -> &[RouteRecord] {
        &self.records
    }
    pub fn issues(&self) -> &[&'static str] {
        &self.issues
    }
    pub fn attribute_ranges(&self) -> &[AttributeRange] {
        &self.attribute_ranges
    }
    pub fn disposition(&self) -> UpdateDisposition {
        self.disposition
    }
    /// The RFC 7606 action before peer-relationship and LOCAL_PREF quarantine.
    pub fn known_disposition(&self) -> UpdateAction {
        self.known_disposition
    }
    pub fn peer_relationship(&self) -> PeerRelationship {
        self.peer_relationship
    }
    pub fn peer_relationship_basis(&self) -> PeerRelationshipBasis {
        self.peer_relationship_basis
    }
    pub fn peer_relationship_unresolved(&self) -> bool {
        self.peer_relationship_unresolved
    }
    /// At most one `(afi, safi)` End-of-RIB marker.
    pub fn end_of_rib(&self) -> &[(u16, u8)] {
        &self.end_of_rib
    }
    pub fn as4_reconstruction(&self) -> &As4Reconstruction {
        &self.as4_reconstruction
    }
    pub fn opaque_nlri(&self) -> &[OpaqueNlri] {
        &self.opaque_nlri
    }
    pub fn missing_mandatory(&self) -> &[u8] {
        &self.missing_mandatory
    }
    pub fn malformed_attribute_envelope(&self) -> Option<&MalformedAttributeEnvelope> {
        self.malformed_attribute_envelope.as_ref()
    }
    pub fn internal_local_pref_missing(&self) -> bool {
        self.internal_local_pref_missing
    }
}

/// An NLRI byte range retained by hash rather than published as a route.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpaqueNlri {
    pub(crate) kind: OpaqueNlriKind,
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) sha256: String,
    /// The suppressed route, when the range was a decoded route.
    pub(crate) route: Option<SuppressedRoute>,
}
impl OpaqueNlri {
    pub fn kind(&self) -> OpaqueNlriKind {
        self.kind
    }
    pub fn range(&self) -> std::ops::Range<usize> {
        self.start..self.end
    }
    pub fn sha256(&self) -> &str {
        &self.sha256
    }
    pub fn route(&self) -> Option<&SuppressedRoute> {
        self.route.as_ref()
    }
}

/// A decoded route withheld because the UPDATE's disposition forbids
/// publishing it as a route action.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SuppressedRoute {
    pub(crate) action: RouteAction,
    pub(crate) prefix: Prefix,
    pub(crate) path_id: Option<u32>,
}
impl SuppressedRoute {
    pub fn action(&self) -> RouteAction {
        self.action
    }
    pub fn prefix(&self) -> &Prefix {
        &self.prefix
    }
    pub fn path_id(&self) -> Option<u32> {
        self.path_id
    }
}

/// Caller-supplied identity labels of one decoded or imported message.
#[derive(Clone, Debug)]
pub struct MessageSource {
    pub(crate) kind: SourceKind,
    pub(crate) source_id: String,
    pub(crate) record_id: String,
    pub(crate) observed_at_ns: Option<i64>,
    pub(crate) session: Option<String>,
    pub(crate) direction: Option<u8>,
    pub(crate) peer: Option<String>,
    pub(crate) local: Option<String>,
}
impl MessageSource {
    pub fn kind(&self) -> SourceKind {
        self.kind
    }
    pub fn source_id(&self) -> &str {
        &self.source_id
    }
    pub fn record_id(&self) -> &str {
        &self.record_id
    }
    pub fn session(&self) -> Option<&str> {
        self.session.as_deref()
    }
    pub fn direction(&self) -> Option<u8> {
        self.direction
    }
}

/// One capability occurrence of an OPEN: its code and value digest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapabilityOccurrence {
    pub(crate) code: u8,
    pub(crate) sha256: String,
}
impl CapabilityOccurrence {
    pub fn code(&self) -> u8 {
        self.code
    }
    pub fn sha256(&self) -> &str {
        &self.sha256
    }
}

/// What one OPEN advertised, in wire order. Never negotiated state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenDetail {
    pub(crate) ambiguous: bool,
    pub(crate) capabilities: Vec<CapabilityOccurrence>,
}
impl OpenDetail {
    /// The OPEN cannot select one capability interpretation.
    pub fn ambiguous(&self) -> bool {
        self.ambiguous
    }
    pub fn capabilities(&self) -> &[CapabilityOccurrence] {
        &self.capabilities
    }
}

/// Typed content of one decoded BGP message, by message type.
#[derive(Clone, Debug)]
pub enum MessageDetail {
    Open(OpenDetail),
    Update(Box<DecodedUpdate>),
    Notification { code: u8, subcode: u8 },
    Keepalive,
    RouteRefresh { afi: u16, subtype: u8, safi: u8 },
}

/// One decoded captured BGP message. In-process consumers read the typed
/// detail; `route_evidence_v2` is the pinned projection that is printed,
/// journalled and hashed (`observation_sha256`).
#[derive(Clone, Debug)]
pub struct Message {
    pub(crate) source: MessageSource,
    pub(crate) generation: Option<u64>,
    pub(crate) issues: Vec<&'static str>,
    pub(crate) detail: MessageDetail,
    /// The captured source bytes' spans, packets, digest and length.
    pub(crate) evidence: Evidence,
    /// The limits the message was decoded under. The observation of the
    /// message is built under the same limits (`Observation::from_message`).
    pub(crate) limits: Limits,
    pub(crate) route_evidence_v2: Json,
}
impl Message {
    pub fn source(&self) -> &MessageSource {
        &self.source
    }
    /// The caller-scoped generation stamped on the message; `None` when the
    /// message had no session scope.
    pub fn generation(&self) -> Option<u64> {
        self.generation
    }
    pub fn issues(&self) -> &[&'static str] {
        &self.issues
    }
    pub fn detail(&self) -> &MessageDetail {
        &self.detail
    }
    pub fn evidence(&self) -> &Evidence {
        &self.evidence
    }
    pub fn limits(&self) -> &Limits {
        &self.limits
    }
    pub fn message_type(&self) -> u8 {
        match self.detail {
            MessageDetail::Open(_) => 1,
            MessageDetail::Update(_) => 2,
            MessageDetail::Notification { .. } => 3,
            MessageDetail::Keepalive => 4,
            MessageDetail::RouteRefresh { .. } => 5,
        }
    }
    /// Route actions of an UPDATE; empty for every other message type.
    pub fn routes(&self) -> &[RouteRecord] {
        match &self.detail {
            MessageDetail::Update(update) => &update.records,
            _ => &[],
        }
    }
    /// The canonical `pcap-evidence.bgp.route-evidence.v2` projection.
    pub fn route_evidence_v2(&self) -> &Json {
        &self.route_evidence_v2
    }
    pub fn into_route_evidence_v2(self) -> Json {
        self.route_evidence_v2
    }
}
