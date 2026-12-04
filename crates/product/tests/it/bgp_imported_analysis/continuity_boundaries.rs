//! Imported gaps, resets and cuts scoped to their session, direction and peer.
use super::*;

#[test]
fn bmp_directional_cut_keeps_missing_prefix_unresolved_and_historical_match_supported() {
    let (bytes, start, end) = bmp_bytes(true, true, false, false);
    let f = fixture("bmp", &bytes, "checkpoint-a");
    assert_eq!(end - start, 48);
    for session in ["bmp:0:pre", "bmp:0:post"] {
        for presence in ["present", "absent"] {
            expect(&f, session, "198.51.100.0/24", presence, "unresolved");
        }
        expect(&f, session, "203.0.113.0/24", "present", "supported");
    }
    expect(&f, "bmp:1:pre", "198.51.100.0/24", "absent", "supported");
    let q = Query {
        session: Some("bmp:0:pre".into()),
        direction: Some(0),
        ..Query::default()
    };
    let out = f.store.changes(&q, &Limits::default()).unwrap();
    assert!(out.contains("malformed_known_record"), "{out}");
    assert!(out.contains(&format!("\"start\":{start}")), "{out}");
    assert!(out.contains(&format!("\"end\":{end}")), "{out}");
    let text = profile(&f.store, "bmp:0:pre", "198.51.100.0/24", "absent");
    let path = f.root.join("profile.txt");
    fs::write(&path, text).unwrap();
    let out = cli(&f, "expectations", &["--profile", path.to_str().unwrap()]);
    assert!(out.contains("\"status\":\"unresolved\""), "{out}");
    let out = cli(
        &f,
        "changes",
        &["--session", "bmp:0:pre", "--direction", "0"],
    );
    assert!(out.contains("malformed_known_record"), "{out}");
}

#[test]
fn bmp_gap_then_update_cannot_bridge_predecessors_but_sibling_and_recovery_survive() {
    let (bytes, _, _) = bmp_bytes(true, true, true, true);
    let f = fixture("bmp", &bytes, "checkpoint-a");
    let out = f
        .store
        .changes(
            &Query::default(),
            &Limits {
                fields: 65_536,
                ..Limits::default()
            },
        )
        .unwrap();
    // Only the unaffected sibling peer may retain its identical predecessor.
    let d = json::document(&out);
    let events: Vec<&Value> = d
        .array_at("events")
        .iter()
        .filter(|e| e.at("kind") == "announce")
        .collect();
    let repeated: Vec<&&Value> = events
        .iter()
        .filter(|e| e.at("difference") == "unchanged_repeated_announcement")
        .collect();
    assert_eq!(repeated.len(), 1, "{out}");
    let e = repeated[0];
    assert_eq!(e.at("native_scope.session"), "bmp:1:pre");
    assert!(
        e.u64_at("before_reference.observation.observation_index")
            < e.u64_at("reference.observation_index")
    );
    assert_eq!(e.at("native_scope.source_id"), "source-a");
    assert_eq!(e.at("native_scope.checkpoint_id"), "checkpoint-a");
    assert!(events
        .iter()
        .filter(|e| {
            let session = e.at("native_scope.session");
            session == "bmp:0:pre" || session == "bmp:0:post"
        })
        .all(|e| e.at("before_reference").is_null()));
    for session in ["bmp:0:pre", "bmp:0:post"] {
        expect(&f, session, "198.51.100.0/24", "absent", "unresolved");
    }
}

#[test]
fn contextless_metadata_honors_known_source_for_metadata_only_and_route_stores() {
    for routes in [false, true] {
        let (bytes, _, _) = bmp_bytes(routes, false, false, false);
        let f = fixture("bmp", &bytes, "checkpoint-a");
        let all = changes(&f, &Query::default());
        let matching = changes(
            &f,
            &Query {
                source: Some("source-a".into()),
                ..Query::default()
            },
        );
        assert_eq!(all, matching);
        assert!(!all.contains("\"events\":[]"));
        let wrong = changes(
            &f,
            &Query {
                source: Some("source-b".into()),
                ..Query::default()
            },
        );
        assert!(wrong.contains("\"events\":[]"), "{wrong:?}");
        for source in ["source-a", "source-b"] {
            let out = cli(&f, "changes", &["--source", source]);
            assert_eq!(out.contains("\"events\":[]"), source == "source-b", "{out}");
        }
        let out = cli(&f, "changes", &[]);
        assert!(!out.contains("\"events\":[]"));
    }
}

#[test]
fn mrt_native_gap_affects_direction_selected_generation() {
    mrt_boundary_witness(true, false);
}

#[test]
fn mrt_native_reset_affects_previous_generation_under_direction_selection() {
    mrt_boundary_witness(false, true);
}

#[test]
fn opaque_mrt_route_content_retains_coverage_uncertainty_without_native_mutation() {
    let mut bytes = mrt_bytes(false, false);
    bytes.extend(mrt(99, &[0, 0, 0, 0]));
    let f = fixture("mrt", &bytes, "checkpoint-a");
    let opaque = f
        .store
        .imported_source_events()
        .iter()
        .find(|e| {
            matches!(
                e.kind,
                pcap_evidence_bgp::model::source::ImportedSourceEventKind::Opaque
            )
        })
        .unwrap();
    assert!(opaque.native_continuity.is_empty());
    assert!(opaque.context.is_none());
    let session = f
        .store
        .observations()
        .iter()
        .find(|o| !o.routes().is_empty())
        .unwrap()
        .source()
        .session
        .as_ref()
        .unwrap();
    expect(&f, session, "198.51.100.0/24", "absent", "unresolved");
    expect(&f, session, "203.0.113.0/24", "present", "supported");
    let mut text = profile(&f.store, session, "198.51.100.0/24", "absent");
    text = text.replace("|source-a|", "|source-b|");
    let p = ExpectationProfile::parse(text.as_bytes(), &Limits::default()).unwrap();
    let out = f.store.expectations(&p, &Limits::default()).unwrap();
    assert!(out.contains("\"imported_boundary_witnesses\":[]"));
    let events = changes(
        &f,
        &Query {
            source: Some("source-b".into()),
            ..Query::default()
        },
    );
    assert!(events.contains("\"events\":[]"));
}

#[test]
fn imported_boundary_peer_filters_use_actual_peer_and_keep_omitted_filter_api_and_cli() {
    let (bytes, _, _) = bmp_bytes(true, true, false, false);
    let f = fixture("bmp", &bytes, "checkpoint-a");
    let actual = f
        .store
        .observations()
        .iter()
        .find_map(|o| {
            o.import_context()
                .filter(|c| c.session == "bmp:0:pre")
                .and_then(|c| c.peer.clone())
        })
        .unwrap();
    for peer in [None, Some(actual.as_str()), Some("unrelated-peer")] {
        let q = Query {
            session: Some("bmp:0:pre".into()),
            direction: Some(0),
            peer: peer.map(String::from),
            ..Query::default()
        };
        let out = changes(&f, &q);
        assert_continuity_effects(&out, peer != Some("unrelated-peer"), &actual);
        let mut args = vec!["--session", "bmp:0:pre", "--direction", "0"];
        if let Some(peer) = peer {
            args.extend(["--peer", peer]);
        }
        let out = cli(&f, "changes", &args);
        assert_continuity_effects(&out, peer != Some("unrelated-peer"), &actual);
    }
    let base = v2_profile(&profile(&f.store, "bmp:0:pre", "203.0.114.0/24", "present"));
    for peer in ["none".to_string(), encode_optional_text("unrelated-peer")] {
        let mut lines = base.lines().map(String::from).collect::<Vec<_>>();
        let row = lines
            .iter_mut()
            .find(|line| line.starts_with("expectation="))
            .unwrap();
        let mut fields = row
            .strip_prefix("expectation=")
            .unwrap()
            .split('|')
            .map(String::from)
            .collect::<Vec<_>>();
        fields[7] = peer;
        *row = format!("expectation={}", fields.join("|"));
        let parsed =
            ExpectationProfile::parse((lines.join("\n") + "\n").as_bytes(), &Limits::default())
                .unwrap();
        let out = f.store.expectations(&parsed, &Limits::default()).unwrap();
        assert!(out.contains("\"imported_boundary_witnesses\":[]"), "{out}");
        assert!(out.contains("\"status\":\"unresolved\""));
    }
}
