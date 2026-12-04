//! Exact output admission and scope-scan bounds at the public consumers.
use super::*;

#[test]
fn effectful_changes_output_admits_exact_and_one_below_all_owned_dimensions() {
    let (bytes, _, _) = bmp_bytes(true, true, false, false);
    let f = fixture("bmp", &bytes, "checkpoint-a");
    // Select the complete source document so output-copy admission exceeds
    // the VerifiedStore construction preflight, which precedes this consumer.
    // Direction-filtered behavior is covered by the separate boundary cases.
    let q = Query::default();
    let high = Limits {
        fields: 65536,
        ..Limits::default()
    };
    let expected = f.store.changes(&q, &high).unwrap();
    let document = json::document(&expected);
    assert!(document
        .find_all("native_continuity")
        .iter()
        .any(|value| value
            .as_array()
            .and_then(<[Value]>::first)
            .is_some_and(|first| first.as_object().is_some())));
    // Independent JSON traversal checks the complete public projection rather
    // than reusing product node/span counters.
    let (nodes, spans) = census(&document);
    let counts = [nodes, spans];
    // Locate each owning admission frontier without weakening any other cap.
    // This tests the complete effectful public document, not just its carrier.
    for dimension in ["bytes", "spans", "fields", "allocation", "work"] {
        let set = |n| {
            let mut limits = high.clone();
            match dimension {
                "bytes" => limits.output_bytes = n,
                "spans" => limits.spans = n,
                "fields" => limits.fields = n,
                "allocation" => limits.retained_bytes = n,
                _ => limits.work = n,
            }
            limits
        };
        let mut low = 1usize;
        let mut upper = match dimension {
            "bytes" => high.output_bytes,
            "spans" => high.spans,
            "fields" => high.fields,
            "allocation" => high.retained_bytes,
            _ => high.work,
        };
        assert!(f.store.changes(&q, &set(upper)).is_ok());
        while low < upper {
            let middle = low + (upper - low) / 2;
            if f.store.changes(&q, &set(middle)).is_ok() {
                upper = middle;
            } else {
                low = middle + 1;
            }
        }
        assert_eq!(
            f.store.changes(&q, &set(low)).unwrap(),
            expected,
            "{dimension}"
        );
        let error = f.store.changes(&q, &set(low - 1)).unwrap_err();
        assert!(
            error.code == pcap_evidence_core::ErrorCode::LimitExceeded,
            "{dimension}: {error}"
        );
        if dimension == "bytes" {
            assert_eq!(low, expected.len());
        }
        if dimension == "spans" {
            assert_eq!(low, counts[1]);
        }
        if dimension == "fields" {
            assert!(low >= counts[0]);
        }
        if dimension == "allocation" {
            assert!(error.field.contains("allocation"), "{error}");
        }
        if dimension == "work" {
            assert!(
                error.field.contains("allocation") || error.field.contains("work"),
                "{error}"
            );
        }
    }
}

#[test]
fn multi_effect_bmp_mrt_producer_limits_reject_without_publishing_destination() {
    let (bmp_bytes, _, _) = bmp_bytes(true, true, true, true);
    for (format, bytes) in [("bmp", bmp_bytes), ("mrt", mrt_bytes(true, true))] {
        let f = fixture(format, &bytes, "checkpoint-a");
        let high = Limits {
            fields: 65536,
            ..Limits::default()
        };
        let options = MrtReplayOptions {
            peer_relationship: Some(PeerRelationship::Internal),
            ..Default::default()
        };
        let (effects, native_bytes) = if format == "bmp" {
            let archive = bgp_bmp_store::replay_with_options(
                &f.path,
                1_048_576,
                BmpLimits::default(),
                high.clone(),
                bgp_bmp_store::BmpReplayOptions {
                    peer_relationship: options.peer_relationship,
                },
            )
            .unwrap();
            (
                archive
                    .source_events
                    .iter()
                    .map(|e| e.native_continuity.len())
                    .sum::<usize>(),
                archive.bmp_rib.retained_bytes(),
            )
        } else {
            let archive = bgp_mrt_store::replay_with_options(
                &f.path,
                1_048_576,
                MrtLimits::default(),
                high.clone(),
                options,
            )
            .unwrap();
            (
                archive
                    .source_events
                    .iter()
                    .map(|e| e.native_continuity.len())
                    .sum::<usize>(),
                archive.bgp4mp_rib.retained_bytes(),
            )
        };
        assert!(
            effects >= 2,
            "{format}: expected multiple actual native effects"
        );
        assert!(native_bytes > 0);
        let probe = f.root.join("bounded-producer.store");
        let attempt = |limits: Limits| {
            let result = if format == "bmp" {
                bgp_bmp_store::create_with_options(
                    &probe,
                    &bytes,
                    BmpSource {
                        source_id: "source-a".into(),
                        checkpoint_id: "checkpoint-a".into(),
                    },
                    1_048_576,
                    BmpLimits::default(),
                    limits,
                    bgp_bmp_store::BmpReplayOptions {
                        peer_relationship: options.peer_relationship,
                    },
                )
                .map(|_| ())
            } else {
                bgp_mrt_store::create_with_options(
                    &probe,
                    &bytes,
                    MrtSource {
                        source_id: "source-a".into(),
                        checkpoint_id: "checkpoint-a".into(),
                    },
                    1_048_576,
                    MrtLimits::default(),
                    limits,
                    options,
                )
                .map(|_| ())
            };
            if result.is_ok() {
                assert!(probe.is_file());
                fs::remove_file(&probe).unwrap();
            } else {
                assert!(
                    !probe.exists(),
                    "{format}: rejected transaction published its destination"
                );
            }
            result
        };
        for work in [false, true] {
            let set = |n| {
                if work {
                    Limits {
                        work: n,
                        ..high.clone()
                    }
                } else {
                    Limits {
                        retained_bytes: n,
                        ..high.clone()
                    }
                }
            };
            let mut low = 1;
            let mut upper = if work { high.work } else { high.retained_bytes };
            attempt(set(upper)).unwrap();
            while low < upper {
                let middle = low + (upper - low) / 2;
                if attempt(set(middle)).is_ok() {
                    upper = middle;
                } else {
                    low = middle + 1;
                }
            }
            attempt(set(low)).unwrap();
            assert_eq!(
                attempt(set(low - 1)).unwrap_err().code,
                pcap_evidence_core::ErrorCode::LimitExceeded
            );
        }
    }
}

#[test]
fn imported_scope_inventory_bounds_many_irrelevant_scope_scans_at_public_consumers() {
    // Eight independently identified peers, both directional native scopes admitted,
    // then one source-built malformed RM per peer. Each native gap is unrelated
    // to the caller's exact peer. The old nested loops visit at least
    // 256 expectation rows * 16 effects * 16 observations = 65,536
    // observation members, before any event/route work. This is an independent
    // static model, not a measured visit count or a consumer-refusal claim.
    let mut bytes = Vec::new();
    for id in 1..=8 {
        bytes.extend(up(id));
        bytes.extend(rm(id, 0));
        bytes.extend(rm(id, 0x40));
    }
    for id in 1..=8 {
        bytes.extend(bmp(0, &peer(id, 0)));
    }
    // This finite source uses explicit 64 MiB logical work and retention grants
    // plus 65,536 fields for both setup and analysis.
    // All other caps and production defaults remain unchanged; setup is
    // excluded from the terminal operation measurement.
    assert!(bytes.len() < 65_536);
    let f = fixture_labeled_with_limits(
        "bmp",
        &bytes,
        "source-a",
        "checkpoint-a",
        Limits {
            work: 64 * 1024 * 1024,
            retained_bytes: 64 * 1024 * 1024,
            fields: 65_536,
            ..Limits::default()
        },
    );
    assert_eq!(f.store.observations().len(), 16);
    assert_eq!(
        f.store
            .imported_source_events()
            .iter()
            .map(|e| e.native_continuity.len())
            .sum::<usize>(),
        16
    );
    let base = profile(&f.store, "bmp:0:pre", "198.51.100.0/24", "absent");
    let make_profile = |base: &str, count: usize| {
        let header = base
            .lines()
            .filter(|line| !line.starts_with("expectation="))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        let fields = base
            .lines()
            .find(|line| line.starts_with("expectation="))
            .unwrap()
            .strip_prefix("expectation=")
            .unwrap()
            .split('|')
            .collect::<Vec<_>>();
        let mut text = header.clone();
        for i in 0..count {
            let mut row = fields.iter().map(|s| s.to_string()).collect::<Vec<_>>();
            row[0] = format!("scope-{i}");
            row[7] = "unrelated-peer".into();
            text.push_str(&format!("expectation={}\n", row.join("|")));
        }
        text
    };
    let high = Limits {
        fields: 65_536,
        work: 64 * 1024 * 1024,
        retained_bytes: 64 * 1024 * 1024,
        ..Limits::default()
    };
    let expectation_rows = 256usize;
    let text = make_profile(&base, expectation_rows);
    let analytic_profile = ExpectationProfile::parse(text.as_bytes(), &high).unwrap();
    let started = std::time::Instant::now();
    let expected = f.store.expectations(&analytic_profile, &high).unwrap();
    let elapsed = started.elapsed();
    eprintln!("scale_terminal_elapsed_ns={} output_sha256={} output_bytes={} modeled_old_observation_visits={}",
        elapsed.as_nanos(), pcap_evidence_core::sha256::hex(&pcap_evidence_core::sha256::digest(expected.as_bytes())), expected.len(), expectation_rows * 16 * 16);
    let results = json::document(&expected);
    let results = results.array_at("results");
    assert_eq!(results.len(), expectation_rows);
    assert!(results.iter().all(|r| {
        r.at("status") == "unresolved"
            && r.at("reason") == "no_observed_exact_scope"
            && *r.at("scoped_observations") == json::dec(0)
            && r.at("witnesses")
                .as_array()
                .is_some_and(<[Value]>::is_empty)
            && r.at("imported_boundary_witnesses")
                .as_array()
                .is_some_and(<[Value]>::is_empty)
    }));
    let mut low = 1usize;
    let mut upper = high.work;
    while low < upper {
        let middle = low + (upper - low) / 2;
        let limits = Limits {
            work: middle,
            ..high.clone()
        };
        if f.store.expectations(&analytic_profile, &limits).is_ok() {
            upper = middle;
        } else {
            low = middle + 1;
        }
    }
    assert_eq!(
        f.store
            .expectations(
                &analytic_profile,
                &Limits {
                    work: low,
                    ..high.clone()
                }
            )
            .unwrap(),
        expected
    );
    let below = f
        .store
        .expectations(
            &analytic_profile,
            &Limits {
                work: low - 1,
                ..high.clone()
            },
        )
        .unwrap_err();
    assert_eq!(below.code, pcap_evidence_core::ErrorCode::LimitExceeded);
    eprintln!(
        "scale_work_frontier={} below_error_field={}",
        low, below.field
    );
    // The rejection owner identifies whether store preflight, output admission,
    // or analysis work controls this fixture's threshold; no scan-specific
    // frontier is inferred from a source/output refusal.
    // The CLI owns default producer/load and field caps. Its sibling fixture
    // uses the same independently built wire/scope semantics at small scale,
    // preserving an ordinary public CLI join without changing those defaults.
    let (small_bytes, _, _) = bmp_bytes(true, true, false, false);
    let small = fixture("bmp", &small_bytes, "checkpoint-a");
    let base = profile(&small.store, "bmp:0:pre", "198.51.100.0/24", "absent");
    let text = make_profile(&base, 8);
    let path = small.root.join("scoped-profile.txt");
    fs::write(&path, &text).unwrap();
    let profile = ExpectationProfile::parse(text.as_bytes(), &Limits::default()).unwrap();
    let api = small
        .store
        .expectations(&profile, &Limits::default())
        .unwrap();
    let cli = cli(
        &small,
        "expectations",
        &["--profile", path.to_str().unwrap()],
    );
    let results = json::document(&cli);
    let results = results.array_at("results");
    assert_eq!(results.len(), 8);
    assert!(results.iter().all(|r| {
        r.at("status") == "unresolved"
            && *r.at("scoped_observations") == json::dec(0)
            && r.at("imported_boundary_witnesses")
                .as_array()
                .is_some_and(<[Value]>::is_empty)
    }));
    assert_eq!(api.trim(), cli.trim());
}
