//! ADD-PATH identifiers.
use pcap_evidence_core::json::Json;
use std::cmp::Ordering;

/// The path identifier of a route: `Absent` is the ordinary non-ADD-PATH
/// layout, `Present` the ADD-PATH identifier. A decoded route always has a
/// resolved layout, so it carries a `PathId`.
///
/// A reducer route key may be recorded before the session's ADD-PATH layout
/// is resolved. It carries `Option<PathId>`, where `None` is that unresolved
/// layout; `key_json` and `key_cmp` are its spelling and its order.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum PathId {
    Absent,
    Present(u32),
}

/// The key-field spelling of a reducer key's path identifier, shared by the
/// RIB, manager and store reports: `null`, the identifier, or `"unknown"`
/// when the layout is unresolved.
pub(crate) fn key_json(path_id: Option<PathId>) -> Json {
    match path_id {
        Some(PathId::Absent) => Json::Null,
        Some(PathId::Present(value)) => value.into(),
        None => "unknown".into(),
    }
}

/// The order of reducer keys by path identifier: absent, then present
/// identifiers by value, then the unresolved layout last.
pub(crate) fn key_cmp(a: Option<PathId>, b: Option<PathId>) -> Ordering {
    match (a, b) {
        (Some(a), Some(b)) => a.cmp(&b),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unresolved_keys_order_after_every_resolved_identifier() {
        let keys = [
            Some(PathId::Absent),
            Some(PathId::Present(0)),
            Some(PathId::Present(u32::MAX)),
            None,
        ];
        for (i, a) in keys.iter().enumerate() {
            for (j, b) in keys.iter().enumerate() {
                assert_eq!(key_cmp(*a, *b), i.cmp(&j));
            }
        }
    }
}
