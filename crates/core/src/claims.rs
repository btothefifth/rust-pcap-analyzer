//! Fixed claims: the members in which an output object states what this tool
//! does not establish (`"device_effect_established": false`, ...). Each output
//! schema keeps its claims in one table, next to its renderer, and renders
//! them from that table only; nothing else writes those keys. Every value is
//! `false`: changing one is a change of evidence semantics
//! (`docs/ENGINEERING.md`, policy decisions 1–10).
use crate::json::Json;

/// One schema's claims, in the order they render.
pub type Claims = &'static [(&'static str, bool)];

/// The members of `claims`, in table order, to place in an object.
pub fn members(claims: Claims) -> impl Iterator<Item = (&'static str, Json)> {
    claims.iter().map(|&(key, value)| (key, Json::Bool(value)))
}

/// Whether every claim of `tables` is false and no table repeats a key; each
/// table's unit test asserts this.
pub fn all_false_and_unique(tables: &[Claims]) -> bool {
    tables.iter().all(|table| {
        let mut keys: Vec<_> = table.iter().map(|(key, _)| *key).collect();
        keys.sort_unstable();
        keys.dedup();
        keys.len() == table.len() && table.iter().all(|(_, value)| !value)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn members_render_in_table_order_and_the_check_sees_a_true_or_repeated_claim() {
        const TABLE: Claims = &[("b_established", false), ("a_established", false)];
        let rendered = Json::object(members(TABLE)).encode();
        assert_eq!(rendered, r#"{"b_established":false,"a_established":false}"#);
        assert!(all_false_and_unique(&[TABLE]));
        assert!(!all_false_and_unique(&[&[("a", true)]]));
        assert!(!all_false_and_unique(&[&[("a", false), ("a", false)]]));
    }
}
