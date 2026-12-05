//! Closed vocabularies shared by the wire decoder, importers and reducers.
//! Each enum's `as_str` is the only spelling that reaches output.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceKind {
    Captured,
    Imported,
}
impl SourceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Captured => "captured",
            Self::Imported => "imported",
        }
    }
    /// The variant `as_str` spells `name`, if any.
    pub fn from_name(name: &str) -> Option<Self> {
        [Self::Captured, Self::Imported]
            .into_iter()
            .find(|v| v.as_str() == name)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteAction {
    Announce,
    Withdraw,
}
impl RouteAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Announce => "announce",
            Self::Withdraw => "withdraw",
        }
    }
    /// The variant `as_str` spells `name`, if any.
    pub fn from_name(name: &str) -> Option<Self> {
        [Self::Announce, Self::Withdraw]
            .into_iter()
            .find(|v| v.as_str() == name)
    }
}

/// Explicit relationship between this parser's local speaker and its BGP peer.
/// `Unknown` is the compatibility default and is never inferred from packet
/// addresses, transport ports, or the order in which peers appear.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PeerRelationship {
    #[default]
    Unknown,
    Internal,
    External,
}

impl PeerRelationship {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Internal => "internal",
            Self::External => "external",
        }
    }
    /// The variant `as_str` spells `name`, if any.
    pub fn from_name(name: &str) -> Option<Self> {
        [Self::Unknown, Self::Internal, Self::External]
            .into_iter()
            .find(|v| v.as_str() == name)
    }
}

/// Which evidence imported BGP4MP replay requires before it decodes an UPDATE.
///
/// `Observed` (the default) decodes an UPDATE only in a reported Established
/// state with unambiguous bilateral OPEN evidence. `MrtSubtype` additionally
/// decodes an UPDATE of a session for which the source holds no state or OPEN
/// evidence at all, using the wire grammar the MRT subtype declares (RFC 6396
/// AS4 subtypes, RFC 8050 ADD-PATH subtypes). Such output carries the
/// `mrt_subtype_declared` capability basis and the `session_state_not_observed`
/// issue. Evidence that is present and contradicts or does not establish
/// Established still quarantines exactly as under `Observed`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SessionContext {
    #[default]
    Observed,
    MrtSubtype,
}

impl SessionContext {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Observed => "observed",
            Self::MrtSubtype => "mrt_subtype",
        }
    }
}

/// Declares a closed vocabulary: the enum, its `as_str` table and `ALL`.
macro_rules! vocabulary {
    (
        $(#[$meta:meta])*
        pub enum $name:ident {
            $($(#[$vmeta:meta])* $variant:ident => $text:literal,)+
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
        pub enum $name {
            $($(#[$vmeta])* $variant,)+
        }
        impl $name {
            pub const ALL: &'static [Self] = &[$(Self::$variant,)+];
            pub fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text,)+
                }
            }
            /// The variant `as_str` spells `name`, if any.
            pub fn from_name(name: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|v| v.as_str() == name)
            }
        }
    };
}

vocabulary! {
    /// How one path-attribute occurrence was read under the layout context.
    pub enum Interpretation {
        DecodedSubset => "decoded_subset",
        Unsupported => "unsupported",
        InvalidRetainedByHash => "invalid_retained_by_hash",
        UnresolvedAsnWidth => "unresolved_asn_width",
        WireShapeOnlyNotNegotiated => "wire_shape_only_not_negotiated",
        UnresolvedCapabilityContext => "unresolved_capability_context",
        UnresolvedNextHopContext => "unresolved_next_hop_context",
        OpaqueFamilyCapabilityOrAddPathLayout => "opaque_family_capability_or_add_path_layout",
        DecodedButDiscardedForExternalPeer => "decoded_but_discarded_for_external_peer",
        DecodedButUnresolvedPeerRelationship => "decoded_but_unresolved_peer_relationship",
    }
}

impl Interpretation {
    /// The ASN width or capability context needed to read the value is
    /// unresolved, so the decoded value is not semantic evidence.
    pub(crate) fn asn_width_unresolved(self) -> bool {
        matches!(
            self,
            Self::UnresolvedAsnWidth
                | Self::WireShapeOnlyNotNegotiated
                | Self::UnresolvedCapabilityContext
        )
    }
}

vocabulary! {
    /// Relation of an occurrence to earlier occurrences of the same code.
    pub enum Repetition {
        First => "first",
        DuplicateIdentical => "duplicate_identical",
        Conflicting => "conflicting",
    }
}

vocabulary! {
    /// RFC 7606 handling of a single path-attribute occurrence.
    pub enum AttributeDisposition {
        AcceptEvidenceOnly => "accept_evidence_only",
        AttributeDiscard => "attribute_discard",
        TreatAsWithdraw => "treat_as_withdraw",
        SessionReset => "session_reset",
        DiscardLaterOccurrence => "discard_later_occurrence",
        PeerRelationshipUnresolved => "peer_relationship_unresolved",
    }
}

impl AttributeDisposition {
    /// The UPDATE-level action this occurrence asks for, if it asks for one.
    pub fn action(self) -> Option<UpdateAction> {
        match self {
            Self::AcceptEvidenceOnly => Some(UpdateAction::AcceptEvidenceOnly),
            Self::AttributeDiscard => Some(UpdateAction::AttributeDiscard),
            Self::TreatAsWithdraw => Some(UpdateAction::TreatAsWithdraw),
            Self::SessionReset => Some(UpdateAction::SessionReset),
            Self::DiscardLaterOccurrence | Self::PeerRelationshipUnresolved => None,
        }
    }
}

vocabulary! {
    /// RFC 7606 action for a whole UPDATE, ordered from weakest to strongest.
    pub enum UpdateAction {
        AcceptEvidenceOnly => "accept_evidence_only",
        AttributeDiscard => "attribute_discard",
        TreatAsWithdraw => "treat_as_withdraw",
        SessionReset => "session_reset",
    }
}

impl UpdateAction {
    pub(crate) fn rank(self) -> u8 {
        match self {
            Self::AcceptEvidenceOnly => 0,
            Self::AttributeDiscard => 1,
            Self::TreatAsWithdraw => 2,
            Self::SessionReset => 3,
        }
    }
    pub(crate) fn strongest(self, other: Self) -> Self {
        if other.rank() > self.rank() {
            other
        } else {
            self
        }
    }
}

vocabulary! {
    /// The UPDATE disposition after peer-relationship and LOCAL_PREF
    /// quarantine are applied to the known RFC 7606 action.
    pub enum UpdateDisposition {
        AcceptEvidenceOnly => "accept_evidence_only",
        AttributeDiscard => "attribute_discard",
        TreatAsWithdraw => "treat_as_withdraw",
        SessionReset => "session_reset",
        PeerRelationshipUnresolved => "peer_relationship_unresolved",
        InternalLocalPrefMissing => "internal_local_pref_missing",
    }
}

impl From<UpdateAction> for UpdateDisposition {
    fn from(action: UpdateAction) -> Self {
        match action {
            UpdateAction::AcceptEvidenceOnly => Self::AcceptEvidenceOnly,
            UpdateAction::AttributeDiscard => Self::AttributeDiscard,
            UpdateAction::TreatAsWithdraw => Self::TreatAsWithdraw,
            UpdateAction::SessionReset => Self::SessionReset,
        }
    }
}

vocabulary! {
    /// Where the peer relationship used for RFC 7606 handling came from.
    pub enum PeerRelationshipBasis {
        ExplicitConfiguration => "explicit_configuration",
        DefaultUnknown => "default_unknown",
    }
}

impl PeerRelationshipBasis {
    pub(crate) fn from_configured(configured: bool) -> Self {
        if configured {
            Self::ExplicitConfiguration
        } else {
            Self::DefaultUnknown
        }
    }
}

vocabulary! {
    /// Outcome of RFC 6793 AS4_PATH and AS4_AGGREGATOR reconciliation.
    pub enum As4Status {
        NoAs4Path => "no_as4_path",
        UnresolvedLayout => "unresolved_layout",
        NewNewDiscardAs4Attributes => "new_new_discard_as4_attributes",
        NonAsTransAggregatorDiscardAs4 => "non_as_trans_aggregator_discard_as4",
        OldNewAggregatorReconstructed => "old_new_aggregator_reconstructed",
        LongerAs4PathIgnored => "longer_as4_path_ignored",
        OldNewReconstructed => "old_new_reconstructed",
        OldNewReconstructedConfederationDiscarded => "old_new_reconstructed_confederation_discarded",
        As4WithoutBasePath => "as4_without_base_path",
    }
}

impl As4Status {
    /// The effective AS_PATH was rebuilt from AS_PATH and AS4_PATH.
    pub(crate) fn path_replacement_performed(self) -> bool {
        matches!(
            self,
            Self::OldNewReconstructed | Self::OldNewReconstructedConfederationDiscarded
        )
    }
}

vocabulary! {
    /// Why the final path-attribute envelope of an UPDATE is incomplete.
    pub enum EnvelopeDefect {
        ShortHeader => "short_header",
        ShortExtendedHeader => "short_extended_header",
        ValueOverrun => "value_overrun",
    }
}

vocabulary! {
    /// Why an NLRI byte range is retained by hash instead of as a route.
    pub enum OpaqueNlriKind {
        MultiprotocolLayoutUnresolved => "multiprotocol_layout_unresolved",
        Withdrawn => "withdrawn",
        Announced => "announced",
        SessionResetRoute => "session_reset_route",
        InternalLocalPrefMissingRoute => "internal_local_pref_missing_route",
        PeerRelationshipUnresolvedRoute => "peer_relationship_unresolved_route",
    }
}

vocabulary! {
    /// The outcome of applying one event to a reducer. Each reducer returns
    /// only its own subset:
    ///
    /// - session observer: `Applied`, `IdenticalReplay`, `Historical`,
    ///   `Closed`, `IdentityConflict`;
    /// - Adj-RIB-In: `Applied`, `IdenticalReplay`, `Historical`,
    ///   `MissingScope`, `IdentityConflict`;
    /// - candidate state (replay reducer): `Applied`, `IdenticalReplay`, `MissingScope`,
    ///   `LateGeneration`, `ClosedGeneration`, `RecordIdentityConflict`,
    ///   `CallerGenerationReset`, `NonAdvancingReset`,
    ///   `NotificationClosesGeneration`, `MetadataOnly`.
    ///
    /// The candidate state reports a conflicting record identity as
    /// `record_identity_conflict` and the other two reducers as
    /// `identity_conflict`; both spellings are pinned output, so they are two
    /// variants.
    pub enum ApplyStatus {
        Applied => "applied",
        IdenticalReplay => "identical_replay",
        Historical => "historical",
        Closed => "closed",
        MissingScope => "missing_scope",
        IdentityConflict => "identity_conflict",
        RecordIdentityConflict => "record_identity_conflict",
        LateGeneration => "late_generation",
        ClosedGeneration => "closed_generation",
        CallerGenerationReset => "caller_generation_reset",
        NonAdvancingReset => "nonadvancing_reset",
        NotificationClosesGeneration => "notification_closes_generation",
        MetadataOnly => "metadata_only",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn distinct(names: impl IntoIterator<Item = &'static str>) -> usize {
        let names: Vec<_> = names.into_iter().collect();
        let unique: BTreeSet<_> = names.iter().copied().collect();
        assert_eq!(unique.len(), names.len(), "{names:?}");
        for name in &names {
            assert!(!name.is_empty());
            assert!(name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'));
        }
        names.len()
    }

    #[test]
    fn every_vocabulary_spells_each_variant_once() {
        assert_eq!(distinct(Interpretation::ALL.iter().map(|v| v.as_str())), 10);
        assert_eq!(distinct(Repetition::ALL.iter().map(|v| v.as_str())), 3);
        assert_eq!(
            distinct(AttributeDisposition::ALL.iter().map(|v| v.as_str())),
            6
        );
        assert_eq!(distinct(UpdateAction::ALL.iter().map(|v| v.as_str())), 4);
        assert_eq!(
            distinct(UpdateDisposition::ALL.iter().map(|v| v.as_str())),
            6
        );
        assert_eq!(
            distinct(PeerRelationshipBasis::ALL.iter().map(|v| v.as_str())),
            2
        );
        assert_eq!(distinct(As4Status::ALL.iter().map(|v| v.as_str())), 9);
        assert_eq!(distinct(EnvelopeDefect::ALL.iter().map(|v| v.as_str())), 3);
        assert_eq!(distinct(OpaqueNlriKind::ALL.iter().map(|v| v.as_str())), 6);
        assert_eq!(distinct(ApplyStatus::ALL.iter().map(|v| v.as_str())), 13);
    }

    #[test]
    fn dispositions_map_to_the_same_spelled_update_action() {
        for disposition in AttributeDisposition::ALL {
            if let Some(action) = disposition.action() {
                assert_eq!(action.as_str(), disposition.as_str());
                assert_eq!(UpdateDisposition::from(action).as_str(), action.as_str());
            }
        }
        let ranked: Vec<_> = UpdateAction::ALL.iter().map(|a| a.rank()).collect();
        assert_eq!(ranked, [0, 1, 2, 3]);
    }
}
