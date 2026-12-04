//! ADD-PATH identifiers.

/// The path identifier is part of an ADD-PATH route key. `Absent` is the
/// ordinary non-ADD-PATH layout; an unresolved layout never reaches this type.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum RoutePathId {
    Absent,
    Present(u32),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum PathId {
    Absent,
    Present(u32),
    Unknown,
}
