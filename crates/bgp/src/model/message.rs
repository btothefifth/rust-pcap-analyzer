//! Typed results of decoding one BGP message.
use crate::model::attrs::{
    As4Reconstruction, AttributeRange, MalformedAttributeEnvelope, PathAttributes,
};
use crate::model::prefix::Prefix;
use crate::model::status::{
    OpaqueNlriKind, PeerRelationship, PeerRelationshipBasis, RouteAction, SourceKind, UpdateAction,
    UpdateDisposition,
};

/// One route action decoded from an UPDATE (or supplied by an importer),
/// with the attribute occurrences that apply to it.
#[derive(Clone, Debug)]
pub struct RouteRecord {
    pub(crate) action: RouteAction,
    pub(crate) prefix: Prefix,
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) path_id: Option<u32>,
    pub(crate) attributes: PathAttributes,
    pub(crate) attribute_ranges: Vec<AttributeRange>,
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
