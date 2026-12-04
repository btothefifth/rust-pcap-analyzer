//! Decoded path attributes and the per-occurrence evidence the wire decoder
//! retains for them. Fields are crate-private: only the decoder builds these
//! values, and consumers read them through accessors.
use crate::model::prefix::Prefix;
use crate::model::status::{
    As4Status, AttributeDisposition, EnvelopeDefect, Interpretation, PeerRelationship,
    PeerRelationshipBasis, Repetition, UpdateAction,
};
use pcap_evidence_core::json::Json;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AsPathSegment {
    pub kind: u8,
    pub values: Vec<u32>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PathAttributes {
    pub origin: Option<u8>,
    pub as_path: Vec<AsPathSegment>,
    pub next_hop: Option<String>,
    pub med: Option<u32>,
    pub local_preference: Option<u32>,
    pub aggregator: Option<String>,
    pub communities: Vec<u32>,
    pub originator_id: Option<String>,
    pub cluster_list: Vec<String>,
    pub mp_reach: Vec<Prefix>,
    pub mp_unreach: Vec<Prefix>,
}

/// RFC 4271 and RFC 7606 flag, length and multiplicity checks of one
/// occurrence. `expected_flags` is `None` for an attribute code this decoder
/// does not know.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AttributeValidation {
    pub(crate) expected_flags: Option<u8>,
    pub(crate) flags_valid: bool,
    pub(crate) reserved_bits_nonzero: bool,
    pub(crate) partial_bit_unexpected: bool,
    pub(crate) length_valid: bool,
    pub(crate) multiplicity_valid: bool,
}
impl AttributeValidation {
    pub fn known(&self) -> bool {
        self.expected_flags.is_some()
    }
    pub fn expected_flags(&self) -> Option<u8> {
        self.expected_flags
    }
    pub fn flags_valid(&self) -> bool {
        self.flags_valid
    }
    pub fn reserved_bits_nonzero(&self) -> bool {
        self.reserved_bits_nonzero
    }
    pub fn partial_bit_unexpected(&self) -> bool {
        self.partial_bit_unexpected
    }
    pub fn length_valid(&self) -> bool {
        self.length_valid
    }
    pub fn multiplicity_valid(&self) -> bool {
        self.multiplicity_valid
    }
}

/// One complete path-attribute occurrence: its exact byte range and digest,
/// the decoded projection, and how the decoder classified it.
#[derive(Clone, Debug)]
pub struct AttributeRange {
    pub(crate) code: u8,
    pub(crate) flags: u8,
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) sha256: String,
    pub(crate) value_start: usize,
    pub(crate) value_hex: Option<String>,
    /// The decoded value as rendered in `attribute_ranges[].decoded`.
    pub(crate) value: Json,
    /// LARGE_COMMUNITY tuples of a valid type-32 occurrence.
    pub(crate) large_communities: Option<Vec<[u32; 3]>>,
    pub(crate) interpretation: Interpretation,
    pub(crate) repetition: Repetition,
    pub(crate) validation: AttributeValidation,
    pub(crate) disposition: AttributeDisposition,
    pub(crate) peer_relationship: Option<PeerRelationship>,
    pub(crate) peer_relationship_basis: Option<PeerRelationshipBasis>,
    pub(crate) peer_relationship_unresolved: bool,
}
impl AttributeRange {
    pub fn code(&self) -> u8 {
        self.code
    }
    pub fn flags(&self) -> u8 {
        self.flags
    }
    pub fn range(&self) -> std::ops::Range<usize> {
        self.start..self.end
    }
    pub fn value_range(&self) -> std::ops::Range<usize> {
        self.value_start..self.end
    }
    pub fn sha256(&self) -> &str {
        &self.sha256
    }
    pub fn interpretation(&self) -> Interpretation {
        self.interpretation
    }
    pub fn repetition(&self) -> Repetition {
        self.repetition
    }
    pub fn validation(&self) -> &AttributeValidation {
        &self.validation
    }
    pub fn disposition(&self) -> AttributeDisposition {
        self.disposition
    }
    /// The UPDATE action this occurrence asks for, if any.
    pub fn action(&self) -> Option<UpdateAction> {
        self.disposition.action()
    }
    pub fn peer_relationship_unresolved(&self) -> bool {
        self.peer_relationship_unresolved
    }
}

/// RFC 6793 reconciliation of AS_PATH/AGGREGATOR with AS4_PATH/AS4_AGGREGATOR.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct As4Reconstruction {
    pub(crate) status: As4Status,
    pub(crate) effective_as_path: Vec<AsPathSegment>,
    pub(crate) effective_aggregator: Option<String>,
    pub(crate) base_as_path_start: Option<usize>,
    pub(crate) as4_path_start: Option<usize>,
    pub(crate) base_aggregator_start: Option<usize>,
    pub(crate) as4_aggregator_start: Option<usize>,
}
impl As4Reconstruction {
    pub fn status(&self) -> As4Status {
        self.status
    }
    pub fn effective_as_path(&self) -> &[AsPathSegment] {
        &self.effective_as_path
    }
    pub fn effective_aggregator(&self) -> Option<&str> {
        self.effective_aggregator.as_deref()
    }
}

/// A final attribute envelope that does not fit its UPDATE. The bytes are
/// retained by hash and are never an `AttributeRange`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MalformedAttributeEnvelope {
    pub(crate) reason: EnvelopeDefect,
    pub(crate) code: Option<u8>,
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) sha256: String,
}
impl MalformedAttributeEnvelope {
    pub fn reason(&self) -> EnvelopeDefect {
        self.reason
    }
    pub fn code(&self) -> Option<u8> {
        self.code
    }
    pub fn range(&self) -> std::ops::Range<usize> {
        self.start..self.end
    }
    /// An incomplete MP_REACH or MP_UNREACH envelope hides a whole NLRI set.
    pub fn multiprotocol(&self) -> bool {
        matches!(self.code, Some(14 | 15))
    }
}
