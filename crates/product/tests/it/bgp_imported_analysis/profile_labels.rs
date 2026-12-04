//! Expectation-profile labels: v2 optional text, checkpoints and sessions.
use super::*;

#[test]
fn legacy_absent_checkpoint_collision_is_explicit() {
    let (bytes, _, _) = bmp_bytes(true, false, false, false);
    let f = fixture("bmp", &bytes, "absent");
    let out = f
        .store
        .query(
            &Query {
                checkpoint: Some("absent".into()),
                ..Query::default()
            },
            &Limits::default(),
        )
        .unwrap();
    assert!(out.contains("203.0.113.0"));
    let text = profile(&f.store, "bmp:0:pre", "203.0.113.0/24", "present");
    let e = ExpectationProfile::parse(text.as_bytes(), &Limits::default()).unwrap_err();
    assert!(e
        .to_string()
        .contains("exact capture lifecycle or import checkpoint required"));
}

#[test]
fn v2_optional_text_preserves_literal_checkpoint_and_legacy_prefix_labels_api_and_cli() {
    for checkpoint in [
        "absent",
        "checkpoint-a",
        "none",
        "text:foo",
        "a|b%:é",
        " spaced ",
    ] {
        let (bytes, _, _) = bmp_bytes(true, false, false, false);
        let f = fixture("bmp", &bytes, checkpoint);
        let q = Query {
            checkpoint: Some(checkpoint.into()),
            ..Query::default()
        };
        assert!(f
            .store
            .query(&q, &Limits::default())
            .unwrap()
            .contains("203.0.113.0"));
        let cli_query = cli(&f, "query", &["--checkpoint", checkpoint]);
        assert!(cli_query.contains("203.0.113.0"));
        for (prefix, presence, status) in [
            ("203.0.113.0/24", "present", "supported"),
            ("203.0.113.0/24", "absent", "contradicted"),
            ("198.51.100.0/24", "absent", "supported"),
        ] {
            let text = checkpoint_profile(&f, checkpoint, prefix, presence);
            let p = ExpectationProfile::parse(text.as_bytes(), &Limits::default()).unwrap();
            let out = f.store.expectations(&p, &Limits::default()).unwrap();
            assert_eq!(result_status(&out), status, "{out}");
            assert_eq!(
                json::document(&out).str_at("profile_schema"),
                "pcap-evidence.bgp.expectation-profile.v2"
            );
            let path = f.root.join("v2-profile.txt");
            fs::write(&path, text).unwrap();
            let out = cli(&f, "expectations", &["--profile", path.to_str().unwrap()]);
            assert_eq!(result_status(&out), status, "{out}");
        }
        if checkpoint == "text:foo" {
            expect(&f, "bmp:0:pre", "203.0.113.0/24", "present", "supported");
        }
    }
}

#[test]
fn v2_optional_labels_are_canonical_bounded_and_header_order_independent() {
    let (bytes, _, _) = bmp_bytes(true, false, false, false);
    let f = fixture("bmp", &bytes, "checkpoint-a");
    let original = v2_profile(&profile(&f.store, "bmp:0:pre", "203.0.113.0/24", "present"));
    // Header order retains v1 behavior even with the schema after the row.
    let mut lines = original.lines().collect::<Vec<_>>();
    let schema = lines.remove(0);
    lines.push(schema);
    let reordered = lines.join("\n") + "\n";
    assert!(ExpectationProfile::parse(reordered.as_bytes(), &Limits::default()).is_ok());
    for invalid in [
        "text:",
        "text:%",
        "text:%0",
        "text:%gg",
        "text:%7c",
        "text:%41",
        "text:%00",
        "text:%0A",
        "text:%FF",
        "text:%C0%AF",
        "text:a|b",
        "text:a:b",
        "text: ",
        "absent",
        "unknown",
    ] {
        let bad = original.replace("text:checkpoint-a", invalid);
        assert!(
            ExpectationProfile::parse(bad.as_bytes(), &Limits::default()).is_err(),
            "{invalid}"
        );
    }
    // Every byte may need escaping: 512 two-byte Unicode characters are 1024
    // decoded bytes, 3072 encoded bytes, plus the optional-text type prefix.
    let exact = "é".repeat(512);
    let text = original.replace("text:checkpoint-a", &encode_optional_text(&exact));
    assert!(ExpectationProfile::parse(text.as_bytes(), &Limits::default()).is_ok());
    let below = text.len() - 1;
    assert!(ExpectationProfile::parse(
        text.as_bytes(),
        &Limits {
            input_bytes: below,
            ..Limits::default()
        }
    )
    .is_err());
    let too_long = original.replace("text:checkpoint-a", &encode_optional_text(&(exact + "a")));
    assert!(ExpectationProfile::parse(too_long.as_bytes(), &Limits::default()).is_err());
    for peer in ["absent", "none", "text:foo", "a|b%:é"] {
        let c = f
            .store
            .observations()
            .iter()
            .find(|o| !o.routes().is_empty())
            .unwrap()
            .import_context()
            .unwrap();
        let text = original.replace(
            &encode_optional_text(c.peer.as_ref().unwrap()),
            &encode_optional_text(peer),
        );
        let p = ExpectationProfile::parse(text.as_bytes(), &Limits::default()).unwrap();
        let out = f.store.expectations(&p, &Limits::default()).unwrap();
        assert_eq!(
            result_status(&out),
            "unresolved",
            "literal peer cannot wildcard {out}"
        );
    }
}

#[test]
fn captured_v2_exact_optional_absence_remains_distinct_from_literal_labels() {
    use pcap_evidence_bgp::{store::captured::JournalWriter, wire::PcapMetadata};
    use pcap_evidence_core::{
        provenance::{EvidenceBytes, PacketId},
        sha256,
    };
    use pcap_evidence_testkit::bgp::{
        self as testkit_bgp, as_path_segment, attribute, prefix, AS_PATH, AS_SEQUENCE,
        FLAG_TRANSITIVE, NEXT_HOP, ORIGIN,
    };
    let root = scratch!("bgp-imported-analysis-capture");
    let path = root.join("source.store");
    let mut w = JournalWriter::create(
        &path,
        "capture-a".into(),
        [3; 32],
        1_048_576,
        Limits::default(),
    )
    .unwrap();
    // Capture replay uses the wire evidence under its default relationship.
    // ORIGIN, two-byte AS_PATH and NEXT_HOP are complete without LOCAL_PREF.
    let attributes = [
        attribute(FLAG_TRANSITIVE, ORIGIN, &[0]),
        attribute(
            FLAG_TRANSITIVE,
            AS_PATH,
            &as_path_segment(AS_SEQUENCE, false, &[65001]),
        ),
        attribute(FLAG_TRANSITIVE, NEXT_HOP, &[192, 0, 2, 9]),
    ]
    .concat();
    let captured_update = testkit_bgp::update(&[], &attributes, &prefix(24, &[203, 0, 113]));
    for (frame, direction, message) in [
        (1, 0, open(65001, 1)),
        (2, 1, open(65001, 2)),
        (3, 0, captured_update),
    ] {
        let evidence = EvidenceBytes::from_packet(
            &message,
            PacketId {
                capture: [3; 32],
                frame,
                record_offset: 100 * frame,
            },
            0,
        );
        w.message(
            1,
            &evidence,
            &PcapMetadata {
                source_id: "capture-a".into(),
                record_id: format!("capture-{frame}"),
                observed_at_ns: None,
                session: Some(1),
                direction: Some(direction),
                peer: None,
                local: None,
            },
        )
        .unwrap();
    }
    w.seal().unwrap();
    let store = VerifiedStore::load(
        &path,
        1_048_576,
        MrtLimits::default(),
        Limits::default(),
        MrtReplayOptions::default(),
    )
    .unwrap();
    let f = Fixture { root, path, store };
    let routes: Vec<_> = f
        .store
        .observations()
        .iter()
        .flat_map(|observation| observation.routes())
        .collect();
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].prefix().address, "203.0.113.0");
    assert_eq!(routes[0].prefix().length, 24);
    assert!(!routes[0].ambiguous_attributes());
    let pcap_evidence_core::json::Json::Object(identity) = routes[0].semantic_identity() else {
        panic!("captured route retains its typed semantic identity");
    };
    assert!(identity.iter().any(|(key, value)| {
        *key == "completeness"
            && value == &pcap_evidence_core::json::Json::String("complete".into())
    }));
    let pcap_evidence_core::json::Json::Object(attributes) = routes[0].attributes() else {
        panic!("captured route retains its decoded attributes");
    };
    for (name, expected) in [
        ("origin", pcap_evidence_core::json::Json::Number(0)),
        (
            "next_hop",
            pcap_evidence_core::json::Json::String("192.0.2.9".into()),
        ),
        ("local_preference", pcap_evidence_core::json::Json::Null),
    ] {
        assert!(attributes
            .iter()
            .any(|(key, value)| *key == name && *value == expected));
    }
    let versions: Vec<_> = f.store.retained_route_versions().collect();
    assert_eq!(versions.len(), 1);
    let (key, _, version) = versions[0];
    assert_eq!(key.scope.peer, None);
    assert_eq!(key.scope.direction, Some(0));
    assert_eq!(key.scope.generation, 0);
    assert!(version.native_version_index.is_some());
    assert_eq!(
        version.disposition,
        pcap_evidence_bgp::rib::adj_rib_in::VersionDisposition::Current
    );
    let native = f
        .store
        .query(&Query::default(), &Limits::default())
        .unwrap();
    let native_document = json::document(&native);
    assert!(native_document.any_member("status", "active"), "{native}");
    assert!(
        native_document.any_member("native_current", &true),
        "{native}"
    );
    let text=format!("schema=pcap-evidence.bgp.expectation-profile.v2\nprovenance=source-built-capture\ntime_basis=source_occurrence_order\ncoverage=unknown\nexpectation=row|present|text:capture-a|capture-namespace-sha256:{}:captured-lifecycle:0|text:1|0|0|none|none|0|1|1|203.0.113.0/24|absent|origin:65001|unknown|unknown|unknown|unknown\n",sha256::hex(&[3;32]));
    let p = ExpectationProfile::parse(text.as_bytes(), &Limits::default()).unwrap();
    let out = f.store.expectations(&p, &Limits::default()).unwrap();
    assert_eq!(result_status(&out), "supported", "{out}");
    let path = f.root.join("capture-profile.txt");
    fs::write(&path, &text).unwrap();
    let out = cli_with_relationship(
        &f,
        "expectations",
        &["--profile", path.to_str().unwrap()],
        None,
    );
    assert_eq!(result_status(&out), "supported", "{out}");
    let p = ExpectationProfile::parse(
        text.replace("|none|none|0|", "|text:absent|none|0|")
            .as_bytes(),
        &Limits::default(),
    )
    .unwrap();
    let out = f.store.expectations(&p, &Limits::default()).unwrap();
    assert_eq!(result_status(&out), "unresolved", "{out}");
}

#[test]
fn v2_source_and_derived_mrt_session_preserve_native_labels_api_and_cli() {
    let bytes = mrt_bytes(false, false);
    for label in ["absent", "none", "text:foo", "a|b%:é", " spaced "] {
        let f = fixture_labeled("mrt", &bytes, label, label);
        let o = f
            .store
            .observations()
            .iter()
            .find(|o| !o.routes().is_empty())
            .unwrap();
        let c = o.import_context().unwrap();
        let partition = SourcePartition::from_import_context(c, &Limits::default()).unwrap();
        let text = format!("schema=pcap-evidence.bgp.expectation-profile.v2\nprovenance=source-built-fixture\ntime_basis=source_occurrence_order\ncoverage=unknown\nexpectation=row|present|{}|{}|{}|{}|{}|{}|{}|absent|1|1|203.0.113.0/24|absent|origin:65001|unknown|unknown|unknown|unknown\n", encode_optional_text(&c.source_id), partition.partition_id, encode_optional_text(&c.session), c.generation, c.direction.unwrap(), encode_optional_text(c.peer.as_ref().unwrap()), encode_optional_text(label));
        let parsed = ExpectationProfile::parse(text.as_bytes(), &Limits::default()).unwrap();
        assert_eq!(
            result_status(&f.store.expectations(&parsed, &Limits::default()).unwrap()),
            "supported"
        );
        let path = f.root.join("profile-v2.txt");
        fs::write(&path, &text).unwrap();
        assert_eq!(
            result_status(&cli(
                &f,
                "expectations",
                &["--profile", path.to_str().unwrap()]
            )),
            "supported"
        );
        let q = Query {
            source: Some(label.into()),
            session: Some(c.session.clone()),
            checkpoint: Some(label.into()),
            ..Query::default()
        };
        assert!(!has_empty_array(
            &f.store.query(&q, &Limits::default()).unwrap(),
            "rows"
        ));
        assert!(!has_empty_array(
            &cli(
                &f,
                "query",
                &[
                    "--source",
                    label,
                    "--session",
                    &c.session,
                    "--checkpoint",
                    label
                ]
            ),
            "rows"
        ));
        let window = pcap_evidence_bgp::persisted::query::ReportedTimeWindow {
            source: label.into(),
            clock_policy: pcap_evidence_bgp::model::source::ClockPolicy::SourceLabel,
            clock_id: "mrt-bgp4mp-record-timestamp".into(),
            start_ns: 0,
            end_ns: 200_000_000_000,
        };
        let timed = Query {
            time_window: Some(window.clone()),
            ..q.clone()
        };
        assert!(timed.validate().is_ok());
        assert!(!has_empty_array(
            &f.store.query(&timed, &Limits::default()).unwrap(),
            "rows"
        ));
        assert!(!has_empty_array(
            &cli(
                &f,
                "query",
                &[
                    "--source",
                    label,
                    "--session",
                    &c.session,
                    "--checkpoint",
                    label,
                    "--reported-clock-policy",
                    "source-label",
                    "--reported-clock-id",
                    "mrt-bgp4mp-record-timestamp",
                    "--reported-clock-source",
                    label,
                    "--reported-start-ns",
                    "0",
                    "--reported-end-ns",
                    "200000000000"
                ]
            ),
            "rows"
        ));
        let wrong = Query {
            time_window: Some(pcap_evidence_bgp::persisted::query::ReportedTimeWindow {
                source: "other-source".into(),
                ..window
            }),
            ..q
        };
        assert!(wrong.validate().is_err());
        if label == "text:foo" {
            expect(&f, &c.session, "203.0.113.0/24", "present", "supported");
        }
        for field in [2, 4] {
            for (label, accepted) in [("é".repeat(512), true), ("é".repeat(512) + "a", false)] {
                let mut lines = text.lines().map(String::from).collect::<Vec<_>>();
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
                fields[field] = encode_optional_text(&label);
                *row = format!("expectation={}", fields.join("|"));
                assert_eq!(
                    ExpectationProfile::parse(
                        (lines.join("\n") + "\n").as_bytes(),
                        &Limits::default()
                    )
                    .is_ok(),
                    accepted
                );
            }
            for invalid in [
                "none", "bare", "text:", "text:%41", "text:%ff", "text:%FF", "text:%00",
            ] {
                let mut lines = text.lines().map(String::from).collect::<Vec<_>>();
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
                fields[field] = invalid.into();
                *row = format!("expectation={}", fields.join("|"));
                assert!(ExpectationProfile::parse(
                    (lines.join("\n") + "\n").as_bytes(),
                    &Limits::default()
                )
                .is_err());
            }
        }
    }
}

/// The status of the only result of an expectations document.
fn result_status(output: &str) -> String {
    let document = json::document(output);
    let results = document.array_at("results");
    assert_eq!(results.len(), 1, "{output}");
    results[0].str_at("status").to_string()
}

/// Whether any member called `name`, at any depth, is an empty array.
fn has_empty_array(output: &str, name: &str) -> bool {
    json::document(output).any_member(name, &Value::Array(Vec::new()))
}
