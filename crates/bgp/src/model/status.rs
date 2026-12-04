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
}
