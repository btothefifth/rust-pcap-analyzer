//! Native effect classification of imported changes.
use super::*;

#[test]
fn imported_change_classification_preserves_difference_and_exact_effect_witnesses() {
    let (bytes, _, _) = bmp_bytes(true, true, false, false);
    for (format, bytes, expected) in [
        ("bmp", bytes, "applied_native_gap"),
        ("mrt", mrt_bytes(false, true), "applied_native_reset"),
    ] {
        let f = fixture(format, &bytes, "checkpoint-a");
        for output in [changes(&f, &Query::default()), cli(&f, "changes", &[])] {
            let d = json::document(&output);
            let rows: Vec<&Value> = d
                .array_at("events")
                .iter()
                .filter(|e| e.member("native_effect_classification").is_some())
                .collect();
            assert!(!rows.is_empty(), "{output}");
            assert!(rows
                .iter()
                .any(|e| e.at("native_effect_classification") == expected));
            for e in rows {
                assert_eq!(
                    e.at("difference"),
                    "source_metadata_or_boundary_no_route_action"
                );
                assert!(e.at("source_id") == "source-a" && e.at("checkpoint_id") == "checkpoint-a");
                let effects = e.array_at("native_continuity");
                let kinds: BTreeSet<String> =
                    effects.iter().map(|x| x.at("kind").to_string()).collect();
                let has = |kind: &str| kinds.contains(&format!("{kind:?}"));
                let classification = match (kinds.len(), has("reset"), has("gap")) {
                    (2, true, true) => "applied_native_reset_and_gap",
                    (1, true, false) => "applied_native_reset",
                    (1, false, true) => "applied_native_gap",
                    _ => "no_applied_native_effect",
                };
                assert_eq!(e.at("native_effect_classification"), classification, "{e}");
                assert!(json::is_vocabulary(e.str_at("kind")), "{e}");
                assert!(effects.iter().all(|x| {
                    x.at("source_id") == e.at("source_id")
                        && x.at("partition_id")
                            .as_str()
                            .is_some_and(|id| id.starts_with("import-context-v1:"))
                        && x.at("record_id").truthy()
                        && ["applied", "identity_conflict", "missing_scope"]
                            .iter()
                            .any(|status| x.at("native_status") == *status)
                }));
            }
        }
    }
}
