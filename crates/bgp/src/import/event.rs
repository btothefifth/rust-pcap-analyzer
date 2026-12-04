//! Typed records of MRT BGP4MP and BMP replay events.
//!
//! Each replay step builds the typed record together with its rendered event
//! document (`mrt-session-event.v1` or `bmp-event.v1`) from the same values.
//! The replay, the native-RIB join and the session filters read the typed
//! fields; the rendered document is only printed, retained, referenced by a
//! source occurrence and charged (its encoded length is the pinned charge).
use pcap_evidence_core::json::Json;
use pcap_evidence_core::json::LegacyNumber;

/// `event_kind` of a BGP4MP session event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Bgp4mpEventKind {
    StateChange,
    Message,
    MalformedRecord,
}
impl Bgp4mpEventKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::StateChange => "state_change",
            Self::Message => "message",
            Self::MalformedRecord => "malformed_record",
        }
    }
}

/// `parse_status` of a BGP4MP session event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ParseStatus {
    ReportedTransition,
    Rejected,
    Quarantined,
    QuarantinedAmbiguousSession,
    QuarantinedCoverageUnknown,
    QuarantinedSessionReset,
    QuarantinedOpenFsmState,
    QuarantinedKeepaliveFsmState,
    QuarantinedRouteRefreshFsmState,
    QuarantinedRouteRefreshCapabilityContext,
    DecodedOpen,
    DecodedUpdateCandidate,
    OpaqueUpdateContinuityGap,
    DecodedNotificationReset,
    DecodedKeepalive,
    DecodedRouteRefresh,
    IgnoredUnknownRouteRefreshSubtype,
}
impl ParseStatus {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::ReportedTransition => "reported_transition",
            Self::Rejected => "rejected",
            Self::Quarantined => "quarantined",
            Self::QuarantinedAmbiguousSession => "quarantined_ambiguous_session",
            Self::QuarantinedCoverageUnknown => "quarantined_coverage_unknown",
            Self::QuarantinedSessionReset => "quarantined_session_reset",
            Self::QuarantinedOpenFsmState => "quarantined_open_fsm_state",
            Self::QuarantinedKeepaliveFsmState => "quarantined_keepalive_fsm_state",
            Self::QuarantinedRouteRefreshFsmState => "quarantined_route_refresh_fsm_state",
            Self::QuarantinedRouteRefreshCapabilityContext => {
                "quarantined_route_refresh_capability_context"
            }
            Self::DecodedOpen => "decoded_open",
            Self::DecodedUpdateCandidate => "decoded_update_candidate",
            Self::OpaqueUpdateContinuityGap => "opaque_update_continuity_gap",
            Self::DecodedNotificationReset => "decoded_notification_reset",
            Self::DecodedKeepalive => "decoded_keepalive",
            Self::DecodedRouteRefresh => "decoded_route_refresh",
            Self::IgnoredUnknownRouteRefreshSubtype => "ignored_unknown_route_refresh_subtype",
        }
    }

    /// `rejected` or any `quarantined_*` status: the source message cannot
    /// prove continuity of older candidates in its scope.
    pub(crate) fn is_rejection(self) -> bool {
        self == Self::Rejected || self.as_str().starts_with("quarantined")
    }

    /// The event names no single real session: its scope is the affected
    /// inventory in `detail.affected_scopes`.
    pub(crate) fn names_affected_scopes(self) -> bool {
        matches!(
            self,
            Self::QuarantinedAmbiguousSession | Self::QuarantinedCoverageUnknown
        )
    }
}

/// One real session scope an ambiguous or coverage-closing event affects.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct AffectedScope {
    pub(crate) session: String,
    pub(crate) generation: u64,
}

/// The `affected_scopes` array of a rendered event detail.
pub(crate) fn affected_scopes_json(scopes: &[AffectedScope]) -> Json {
    Json::array(scopes.iter().map(|scope| {
        Json::object([
            ("session", scope.session.clone().into()),
            ("generation", scope.generation.number()),
        ])
    }))
}

/// A BGP4MP session event: the typed fields the replay reads back, and the
/// rendered `mrt-session-event.v1` document built from the same values.
#[derive(Clone, Debug, PartialEq)]
pub struct Bgp4mpEvent {
    pub(crate) kind: Bgp4mpEventKind,
    pub(crate) status: ParseStatus,
    /// `None` only for a malformed record whose session is unrecoverable.
    pub(crate) session: Option<String>,
    pub(crate) generation: Option<u64>,
    pub(crate) direction: Option<u8>,
    /// Present exactly when `status.names_affected_scopes()`.
    pub(crate) affected_scopes: Option<Vec<AffectedScope>>,
    /// The decoder generation after a NOTIFICATION reset.
    pub(crate) next_generation: Option<u64>,
    pub(crate) rendered: Json,
}
impl Bgp4mpEvent {
    /// The rendered `mrt-session-event.v1` document.
    pub fn json(&self) -> &Json {
        &self.rendered
    }
}

/// A BMP replay event: the typed session scope its session filter reads, and
/// the rendered `bmp-event.v1` document built from the same values.
#[derive(Clone, Debug, PartialEq)]
pub struct BmpEvent {
    pub(crate) session: Option<String>,
    /// An explicit inventory owns session membership, even when empty.
    pub(crate) affected_scopes: Option<Vec<AffectedScope>>,
    pub(crate) rendered: Json,
}
impl BmpEvent {
    /// The rendered `bmp-event.v1` document.
    pub fn json(&self) -> &Json {
        &self.rendered
    }
}
