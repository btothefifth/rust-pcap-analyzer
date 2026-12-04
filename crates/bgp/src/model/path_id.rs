//! ADD-PATH identifiers.

/// The path identifier is part of an ADD-PATH route key. `Absent` is the
/// ordinary non-ADD-PATH layout; an unresolved layout never reaches this type.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum RoutePathId {
    Absent,
    Present(u32),
}

/// The path identifier of a reducer route key. It is distinct from
/// [`RoutePathId`] because `Unknown` exists only here: a reducer key may be
/// recorded before the session's ADD-PATH layout is resolved, while a decoded
/// route always has a resolved layout.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum PathId {
    Absent,
    Present(u32),
    Unknown,
}
impl PathId {
    /// The key-field spelling shared by the RIB, manager and store reports:
    /// `null`, the identifier, or `"unknown"`.
    pub(crate) fn key_json(self) -> pcap_evidence_core::json::Json {
        match self {
            Self::Absent => pcap_evidence_core::json::Json::Null,
            Self::Present(value) => value.into(),
            Self::Unknown => "unknown".into(),
        }
    }
}
impl From<RoutePathId> for PathId {
    fn from(value: RoutePathId) -> Self {
        match value {
            RoutePathId::Absent => Self::Absent,
            RoutePathId::Present(value) => Self::Present(value),
        }
    }
}
