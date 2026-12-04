//! Tiny source-built stores exercised by fresh CLI processes. Expected policy
//! order and winning IDs are hand-calculated, not obtained from the evaluator.
use pcap_evidence::{
    provenance::{EvidenceBytes, PacketId},
    sha256,
};
use pcap_evidence_bgp::{
    import::mrt::container::MrtLimits,
    persisted::{PolicyProfile, Query, VerifiedStore},
    store::captured::JournalWriter,
    store::mrt_blob::MrtReplayOptions,
    wire::PcapMetadata,
};
use pcap_evidence_core::depth::Limits;
use pcap_evidence_testkit::{
    cli::{self as runner, Run},
    json::{self, Value},
    scratch,
    scratch::Scratch,
};
use std::{
    fs,
    path::{Path, PathBuf},
};
fn wire(med: u32, neighbor: u16) -> Vec<u8> {
    let mut attrs = vec![0x40, 1, 1, 0, 0x40, 2, 4, 2, 1];
    attrs.extend_from_slice(&neighbor.to_be_bytes());
    attrs.extend_from_slice(&[0x40, 3, 4, 192, 0, 2, 9, 0x80, 4, 4]);
    attrs.extend_from_slice(&med.to_be_bytes());
    let mut body = vec![0, 0];
    body.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    body.extend(attrs);
    body.extend_from_slice(&[24, 203, 0, 113]);
    let mut out = vec![0xff; 16];
    out.extend_from_slice(&((19 + body.len()) as u16).to_be_bytes());
    out.push(2);
    out.extend(body);
    out
}
fn open_session(w: &mut JournalWriter, capture: [u8; 32], session: u64) {
    for direction in [0u8, 1] {
        let mut message = vec![0xff; 16];
        message.extend_from_slice(&29u16.to_be_bytes());
        message.push(1);
        message.extend_from_slice(&[4, 0xfd, 0xe9, 0, 90, 192, 0, 2, direction + 1, 0]);
        let evidence = EvidenceBytes::from_packet(
            &message,
            PacketId {
                capture,
                frame: 1000 + session * 2 + u64::from(direction),
                record_offset: 10000 + session * 100 + u64::from(direction),
            },
            0,
        );
        w.message(
            session,
            &evidence,
            &PcapMetadata {
                source_id: "capture-a".into(),
                record_id: format!("open-{session}-{direction}"),
                observed_at_ns: Some(99),
                session: Some(session),
                direction: Some(direction),
                peer: Some(format!("192.0.2.{session}")),
                local: Some("192.0.2.100".into()),
            },
        )
        .unwrap();
    }
}
fn capture(path: &Path, namespace: u8, meds: [u32; 2], neighbors: [u16; 2]) {
    let capture = [namespace; 32];
    let mut w = JournalWriter::create(
        path,
        "capture-a".into(),
        capture,
        1024 * 1024,
        Limits::default(),
    )
    .unwrap();
    for i in 0..2 {
        open_session(&mut w, capture, i as u64 + 1);
        let bytes = wire(meds[i], neighbors[i]);
        let e = EvidenceBytes::from_packet(
            &bytes,
            PacketId {
                capture,
                frame: i as u64 + 1,
                record_offset: i as u64 * 100,
            },
            0,
        );
        let session = i as u64 + 1;
        w.message(
            session,
            &e,
            &PcapMetadata {
                source_id: "capture-a".into(),
                record_id: format!("message-{session}"),
                observed_at_ns: Some(100),
                session: Some(session),
                direction: Some(0),
                peer: Some(format!("192.0.2.{session}")),
                local: Some("192.0.2.100".into()),
            },
        )
        .unwrap();
    }
    w.seal().unwrap();
}
fn profile(med: &str, age: &str, routers: bool) -> String {
    let mut s=format!("schema=pcap-evidence.bgp.persisted-policy.v1\nprovenance=synthetic-explicit-owner\ncomparison_context=router-fixture\nmissing_local_preference=100\nmed_rule={med}\nage_rule={age}\n");
    if routers {
        s.push_str("router_input=capture-a|1|192.0.2.1|false|0|192.0.2.1|true|192.0.2.1\nrouter_input=capture-a|2|192.0.2.2|false|0|192.0.2.2|true|192.0.2.2\n")
    }
    s
}
fn cli(args: &[&str]) -> Run {
    runner::run(env!("CARGO_BIN_EXE_pcap-depth"), args)
}
fn assert_cli_usage(result: &Run) {
    assert_eq!(result.code, Some(4));
    let d = json::document(&result.stderr);
    assert!(
        d.at("error") == "usage" && d.at("field") == "arguments",
        "{d}"
    );
}
fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

// Independent source bytes: a valid IPv4 UPDATE carries LOCAL_PREF 200.
// Neither ASN equality nor a producer projection supplies relationship truth.
fn relationship_source(format: &str) -> Vec<u8> {
    relationship_source_with_rejections(format, 0)
}

fn relationship_source_with_rejections(format: &str, rejection_count: usize) -> Vec<u8> {
    fn bgp(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![255; 16];
        v.extend_from_slice(&((19 + body.len()) as u16).to_be_bytes());
        v.push(kind);
        v.extend_from_slice(body);
        v
    }
    fn open(asn: u16, id: u8) -> Vec<u8> {
        let mut v = vec![4];
        v.extend_from_slice(&asn.to_be_bytes());
        v.extend_from_slice(&[0, 90, 192, 0, 2, id, 0]);
        bgp(1, &v)
    }
    let width = if format == "mrt" { 2 } else { 4 };
    let mut attrs = vec![0x40, 1, 1, 0, 0x40, 2, width + 2, 2, 1];
    if width == 2 {
        attrs.extend_from_slice(&65001u16.to_be_bytes());
    } else {
        attrs.extend_from_slice(&65001u32.to_be_bytes());
    }
    attrs.extend_from_slice(&[0x40, 3, 4, 192, 0, 2, 1, 0x40, 5, 4]);
    attrs.extend_from_slice(&200u32.to_be_bytes());
    let mut body = vec![0, 0];
    body.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    body.extend_from_slice(&attrs);
    body.extend_from_slice(&[24, 198, 51, 100]);
    let update = bgp(2, &body);
    let mut updates = vec![update];
    // A Partial Large Communities value has valid framing but incomplete
    // announcement identity. Every appended message is a distinct occurrence.
    attrs.extend_from_slice(&[0xe0, 32, 12, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3]);
    let mut incomplete = vec![0, 0];
    incomplete.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    incomplete.extend(attrs);
    incomplete.extend_from_slice(&[24, 198, 51, 100]);
    for _ in 0..rejection_count {
        updates.push(bgp(2, &incomplete));
    }
    if format == "mrt" {
        let record = |subtype: u16, payload: &[u8]| {
            let mut body = vec![0xfd, 0xe9, 0xfd, 0xe8, 0, 7, 0, 1];
            body.extend_from_slice(&[192, 0, 2, 1, 192, 0, 2, 254]);
            body.extend_from_slice(payload);
            let mut v = 100u32.to_be_bytes().to_vec();
            v.extend_from_slice(&16u16.to_be_bytes());
            v.extend_from_slice(&subtype.to_be_bytes());
            v.extend_from_slice(&(body.len() as u32).to_be_bytes());
            v.extend(body);
            v
        };
        let mut records = vec![
            record(0, &[0, 3, 0, 4]),
            record(1, &open(65001, 1)),
            record(6, &open(65000, 254)),
            record(0, &[0, 4, 0, 5]),
            record(0, &[0, 5, 0, 6]),
        ];
        records.extend(updates.iter().map(|update| record(1, update)));
        records.concat()
    } else {
        let mut peer = vec![0, 0];
        peer.extend_from_slice(&[0; 20]);
        peer.extend_from_slice(&[192, 0, 2, 1]);
        peer.extend_from_slice(&65001u32.to_be_bytes());
        peer.extend_from_slice(&[192, 0, 2, 1]);
        peer.extend_from_slice(&100u32.to_be_bytes());
        peer.extend_from_slice(&0u32.to_be_bytes());
        let record = |kind: u8, body: &[u8]| {
            let mut v = vec![3];
            v.extend_from_slice(&((6 + body.len()) as u32).to_be_bytes());
            v.push(kind);
            v.extend_from_slice(body);
            v
        };
        let mut up = peer.clone();
        up.extend_from_slice(&[0; 12]);
        up.extend_from_slice(&[192, 0, 2, 254, 0, 179, 0x9c, 0x40]);
        up.extend(open(65000, 254));
        up.extend(open(65001, 1));
        let mut records = vec![record(3, &up)];
        for update in updates {
            let mut monitoring = peer.clone();
            monitoring.extend(update);
            records.push(record(0, &monitoring));
        }
        records.concat()
    }
}

// Valid UPDATE framing with a Partial Large Communities attribute retains an
// incomplete announcement, rather than authorizing a replacement candidate.
fn incomplete_capture_update() -> Vec<u8> {
    let mut bytes = wire(0, 65001);
    let attribute_len = u16::from_be_bytes([bytes[21], bytes[22]]) as usize;
    let partial = [0xe0, 32, 12, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3];
    bytes.splice(23 + attribute_len..23 + attribute_len, partial);
    bytes[21..23].copy_from_slice(&((attribute_len + partial.len()) as u16).to_be_bytes());
    let len = bytes.len() as u16;
    bytes[16..18].copy_from_slice(&len.to_be_bytes());
    bytes
}
fn captured_update(
    writer: &mut JournalWriter,
    namespace: [u8; 32],
    session: u64,
    frame: u64,
    record_id: &str,
    bytes: Vec<u8>,
) {
    let evidence = EvidenceBytes::from_packet(
        &bytes,
        PacketId {
            capture: namespace,
            frame,
            record_offset: frame * 100,
        },
        0,
    );
    writer
        .message(
            session,
            &evidence,
            &PcapMetadata {
                source_id: "capture-a".into(),
                record_id: record_id.into(),
                observed_at_ns: Some(100),
                session: Some(session),
                direction: Some(0),
                peer: Some(format!("192.0.2.{session}")),
                local: Some("192.0.2.100".into()),
            },
        )
        .unwrap();
}
fn captured_rejection_occurrences(
    archive: &pcap_evidence_bgp::store::captured::ReplayArchive,
) -> Vec<String> {
    archive
        .observations
        .iter()
        .enumerate()
        .filter_map(|(index, observation)| {
            if !observation
                .routes()
                .iter()
                .any(|route| route.ambiguous_attributes())
            {
                return None;
            }
            let evidence = &archive.observation_evidence[index];
            Some(format!(
                "captured-lifecycle:{}:record:{}:observation:{}",
                evidence.lifecycle,
                sha256::hex(&evidence.journal_record_sha256),
                sha256::hex(&observation.sha256())
            ))
        })
        .collect()
}

#[test]
fn captured_native_rejections_reach_fresh_query_policy_and_preserve_accepted_routes() {
    use pcap_evidence_bgp::{rib::adj_rib_in::RouteStatus, store::captured as bgp_store};
    let scratch = scratch!("bgp-persisted");
    let path = scratch.join("native-rejections.journal");
    let ns = [61; 32];
    let mut writer = JournalWriter::create(
        &path,
        "capture-a".into(),
        ns,
        1024 * 1024,
        Limits::default(),
    )
    .unwrap();
    open_session(&mut writer, ns, 1);
    open_session(&mut writer, ns, 2);
    captured_update(&mut writer, ns, 1, 10, "accepted", wire(0, 65001));
    captured_update(
        &mut writer,
        ns,
        1,
        11,
        "incomplete-a",
        incomplete_capture_update(),
    );
    captured_update(
        &mut writer,
        ns,
        1,
        12,
        "incomplete-b",
        incomplete_capture_update(),
    );
    captured_update(&mut writer, ns, 2, 20, "sibling", wire(100, 65001));
    writer.seal().unwrap();
    let archive = bgp_store::replay(&path, 1024 * 1024, Limits::default()).unwrap();
    assert_eq!(archive.rejected_records, 0);
    assert_eq!(
        archive
            .sessions
            .iter()
            .map(|s| s.summary.rejected_routes)
            .sum::<usize>(),
        2
    );
    assert_eq!(archive.route_entries.len(), 2);
    assert!(archive
        .route_entries
        .iter()
        .all(|entry| entry.status == RouteStatus::Active));
    assert!(archive
        .sessions
        .iter()
        .all(|session| session.summary.gaps == 0));
    let accepted = archive
        .route_entries
        .iter()
        .find(|entry| entry.key.scope.session == "1")
        .unwrap();
    assert_eq!(accepted.last_witness, "accepted");
    assert_eq!(accepted.versions.len(), 1);
    assert_eq!(accepted.versions[0].witnesses, vec!["accepted"]);
    let occurrences = captured_rejection_occurrences(&archive);
    assert_eq!(occurrences.len(), 2);
    assert_ne!(occurrences[0], occurrences[1]);
    let store = VerifiedStore::load(
        &path,
        1024 * 1024,
        MrtLimits::default(),
        Limits::default(),
        MrtReplayOptions::default(),
    )
    .unwrap();
    let query = Query {
        status: Some("rejected".into()),
        session: Some("1".into()),
        prefix: Some("203.0.113.0/24".into()),
        peer: Some("192.0.2.1".into()),
        source: Some("capture-a".into()),
        ..Query::default()
    };
    let result = store.query(&query, &Limits::default()).unwrap();
    assert_eq!(
        result.matches("\"status\":\"rejected\"").count(),
        2,
        "{result}"
    );
    assert_eq!(result.matches("\"native_current\":false").count(), 2);
    assert_eq!(result.matches("\"alternatives\":[]").count(), 2);
    assert_eq!(result.matches("\"captured_lifecycle\":0").count(), 2);
    assert_eq!(result.matches("\"checkpoint_id\":null").count(), 2);
    assert_eq!(
        result
            .matches("\"reason\":\"ambiguous_attribute_context\"")
            .count(),
        2
    );
    for occurrence in &occurrences {
        assert!(
            result.contains(&format!("\"occurrence_id\":\"{occurrence}\"")),
            "{result}"
        );
    }
    for record in ["incomplete-a", "incomplete-b"] {
        assert!(result.contains(&format!("\"record_id\":\"{record}\"")));
    }
    for missing in [
        Query {
            peer: Some("192.0.2.2".into()),
            ..query.clone()
        },
        Query {
            source: Some("other".into()),
            ..query.clone()
        },
        Query {
            checkpoint: Some("unavailable".into()),
            ..query.clone()
        },
    ] {
        assert!(store
            .query(&missing, &Limits::default())
            .unwrap()
            .contains("\"routes\":[]"));
    }
    let active = store
        .query(
            &Query {
                status: Some("active".into()),
                ..Query::default()
            },
            &Limits::default(),
        )
        .unwrap();
    assert_eq!(active.matches("\"native_current\":true").count(), 2);
    let prof = PolicyProfile::parse(
        profile("compare_all", "skip", true).as_bytes(),
        &Limits::default(),
    )
    .unwrap();
    let policy = store
        .policy(&Query::default(), &prof, &Limits::default())
        .unwrap();
    assert!(policy.contains("\"selected\":\"rib:0\""), "{policy}");
    for index in 0..2 {
        assert!(
            policy.contains(&format!(
                "\"id\":\"rejected:{index}\",\"status\":\"rejected\""
            )),
            "{policy}"
        );
    }
    for occurrence in &occurrences {
        assert!(policy.contains(occurrence));
    }
    for (rendered, policy_output) in [(&result, false), (&policy, true)] {
        let render = |limits: &Limits| {
            if policy_output {
                store.policy(&Query::default(), &prof, limits)
            } else {
                store.query(&query, limits)
            }
        };
        assert_eq!(
            render(&Limits {
                output_bytes: rendered.len(),
                ..Limits::default()
            })
            .unwrap(),
            *rendered
        );
        assert!(render(&Limits {
            output_bytes: rendered.len() - 1,
            ..Limits::default()
        })
        .is_err());
    }
    assert!(store
        .query(
            &Query::default(),
            &Limits {
                elements: 3,
                ..Limits::default()
            }
        )
        .is_err());
    // Find the real replay admission threshold, then exercise the last accepted
    // unit and the adjacent refusal without deriving a debug-string estimate.
    for retained in [true, false] {
        let replay = |budget| {
            let limits = if retained {
                Limits {
                    retained_bytes: budget,
                    ..Limits::default()
                }
            } else {
                Limits {
                    work: budget,
                    ..Limits::default()
                }
            };
            bgp_store::replay(&path, 1024 * 1024, limits)
        };
        let mut lo = 1;
        let mut hi = if retained {
            Limits::default().retained_bytes
        } else {
            Limits::default().work
        };
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if replay(mid).is_ok() {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        assert!(replay(lo).is_ok());
        assert!(replay(lo - 1).is_err());
    }
    let output = scratch.join("rejected.json");
    let queried = cli(&[
        "bgp",
        "query",
        text(&path),
        "--status",
        "rejected",
        "--session",
        "1",
        "--prefix",
        "203.0.113.0/24",
        "--peer",
        "192.0.2.1",
        "--source",
        "capture-a",
        "--output",
        text(&output),
    ]);
    assert!(
        queried.success(),
        "{}",
        String::from_utf8_lossy(&queried.stderr)
    );
    assert_eq!(fs::read_to_string(&output).unwrap().trim_end(), result);
    let profile_path = scratch.join("policy.profile");
    fs::write(&profile_path, profile("compare_all", "skip", true)).unwrap();
    let output = scratch.join("policy.json");
    let evaluated = cli(&[
        "bgp",
        "policy",
        text(&path),
        "--policy-profile",
        text(&profile_path),
        "--output",
        text(&output),
    ]);
    assert!(
        evaluated.success(),
        "{}",
        String::from_utf8_lossy(&evaluated.stderr)
    );
    assert_eq!(fs::read_to_string(output).unwrap().trim_end(), policy);
}

#[test]
fn captured_native_rejections_keep_end_clear_and_reused_session_occurrences_historical() {
    use pcap_evidence_bgp::store::captured as bgp_store;
    let scratch = scratch!("bgp-persisted");
    let path = scratch.join("rejection-history.journal");
    let ns = [62; 32];
    let mut writer = JournalWriter::create(
        &path,
        "capture-a".into(),
        ns,
        1024 * 1024,
        Limits::default(),
    )
    .unwrap();
    for lifecycle in 0..3 {
        open_session(&mut writer, ns, 1);
        captured_update(
            &mut writer,
            ns,
            1,
            10 + lifecycle * 10,
            "accepted",
            wire(0, 65001),
        );
        if lifecycle < 2 {
            captured_update(
                &mut writer,
                ns,
                1,
                11 + lifecycle * 10,
                "reused-a",
                incomplete_capture_update(),
            );
            captured_update(
                &mut writer,
                ns,
                1,
                12 + lifecycle * 10,
                "reused-b",
                incomplete_capture_update(),
            );
        }
        if lifecycle == 0 {
            writer.end_session(1).unwrap();
        }
        if lifecycle == 1 {
            writer.clear().unwrap();
        }
    }
    writer.seal().unwrap();
    let archive = bgp_store::replay(&path, 1024 * 1024, Limits::default()).unwrap();
    assert_eq!(archive.route_entries.len(), 3);
    assert_eq!(archive.rejected_records, 0);
    assert_eq!(
        archive
            .sessions
            .iter()
            .map(|s| s.summary.rejected_routes)
            .collect::<Vec<_>>(),
        vec![2, 2, 0]
    );
    let occurrences = captured_rejection_occurrences(&archive);
    assert_eq!(occurrences.len(), 4);
    let store = VerifiedStore::load(
        &path,
        1024 * 1024,
        MrtLimits::default(),
        Limits::default(),
        MrtReplayOptions::default(),
    )
    .unwrap();
    let result = store
        .query(
            &Query {
                status: Some("rejected".into()),
                ..Query::default()
            },
            &Limits::default(),
        )
        .unwrap();
    assert_eq!(
        result.matches("\"status\":\"rejected\"").count(),
        4,
        "{result}"
    );
    assert_eq!(result.matches("\"native_current\":false").count(), 4);
    assert_eq!(result.matches("\"captured_lifecycle\":0").count(), 2);
    assert_eq!(result.matches("\"captured_lifecycle\":1").count(), 2);
    assert!(!result.contains("\"captured_lifecycle\":2"));
    assert_eq!(result.matches("\"record_id\":\"reused-a\"").count(), 2);
    assert_eq!(result.matches("\"record_id\":\"reused-b\"").count(), 2);
    for occurrence in &occurrences {
        assert!(
            result.contains(&format!("\"occurrence_id\":\"{occurrence}\"")),
            "{result}"
        );
    }
    let prof =
        PolicyProfile::parse(profile("skip", "skip", true).as_bytes(), &Limits::default()).unwrap();
    let policy = store
        .policy(&Query::default(), &prof, &Limits::default())
        .unwrap();
    assert!(policy.contains("\"selected\":\"rib:2\""), "{policy}");
    assert!(!policy.contains("\"selected\":\"rib:0\""));
    assert!(!policy.contains("\"selected\":\"rib:1\""));
    for index in 0..4 {
        assert!(
            policy.contains(&format!(
                "\"id\":\"rejected:{index}\",\"status\":\"rejected\""
            )),
            "{policy}"
        );
    }
    for occurrence in &occurrences {
        assert!(policy.contains(occurrence));
    }
    let active = store
        .query(
            &Query {
                status: Some("active".into()),
                ..Query::default()
            },
            &Limits::default(),
        )
        .unwrap();
    assert_eq!(active.matches("\"native_current\":true").count(), 1);
    assert_eq!(active.matches("\"native_current\":false").count(), 2);
    assert!(!active.contains("\"status\":\"withdrawn\""));
}

#[test]
fn imported_rejections_reach_rich_query_and_policy_without_replacing_active_routes() {
    use pcap_evidence_bgp::{
        rib::adj_rib_in::RouteStatus, store::bmp_blob as bgp_bmp_store,
        store::mrt_blob as bgp_mrt_store,
    };
    for format in ["mrt", "bmp"] {
        let scratch = scratch!("bgp-persisted");
        let raw = relationship_source_with_rejections(format, 2);
        let input = scratch.join(&format!("input.{format}"));
        fs::write(&input, &raw).unwrap();
        let workspace = scratch.join("import");
        let import_command = format!("import-{format}");
        let imported = cli(&[
            "bgp",
            &import_command,
            text(&input),
            "--workspace",
            text(&workspace),
            "--source-id",
            "rejection-source",
            "--checkpoint",
            "rejection-checkpoint",
            "--peer-relationship",
            "internal",
        ]);
        assert!(
            imported.success(),
            "{}",
            String::from_utf8_lossy(&imported.stderr)
        );
        let path = workspace.join(format!("bgp.{format}"));
        let options = MrtReplayOptions {
            peer_relationship: Some(pcap_evidence_bgp::wire::PeerRelationship::Internal),
        };
        let (entries, rejected, observations) = if format == "mrt" {
            let replay = bgp_mrt_store::replay_with_options(
                &path,
                1024 * 1024,
                MrtLimits::default(),
                Limits::default(),
                options,
            )
            .unwrap();
            (
                replay
                    .bgp4mp_rib
                    .entries()
                    .values()
                    .cloned()
                    .collect::<Vec<_>>(),
                replay.bgp4mp_rib.rejections().to_vec(),
                replay.state.observations().to_vec(),
            )
        } else {
            let replay = bgp_bmp_store::replay_with_options(
                &path,
                1024 * 1024,
                Default::default(),
                Limits::default(),
                bgp_bmp_store::BmpReplayOptions {
                    peer_relationship: options.peer_relationship,
                },
            )
            .unwrap();
            (
                replay
                    .bmp_rib
                    .entries()
                    .values()
                    .cloned()
                    .collect::<Vec<_>>(),
                replay.bmp_rib.rejections().to_vec(),
                replay.state.observations().to_vec(),
            )
        };
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].status, RouteStatus::Active);
        assert_eq!(rejected.len(), 2);
        assert!(rejected
            .iter()
            .all(|r| r.reason == "ambiguous_attribute_context"));
        assert_eq!(rejected[0].key, entries[0].key);
        assert_eq!(rejected[1].key, entries[0].key);
        assert_ne!(rejected[0].record_id, rejected[1].record_id);
        let store = VerifiedStore::load(
            &path,
            1024 * 1024,
            MrtLimits::default(),
            Limits::default(),
            options,
        )
        .unwrap();
        let query = Query {
            status: Some("rejected".into()),
            source: Some("rejection-source".into()),
            checkpoint: Some("rejection-checkpoint".into()),
            prefix: Some("198.51.100.0/24".into()),
            ..Query::default()
        };
        let result = store.query(&query, &Limits::default()).unwrap();
        assert_eq!(
            result.matches("\"native_current\":false").count(),
            2,
            "{result}"
        );
        assert_eq!(
            result.matches("\"status\":\"rejected\"").count(),
            2,
            "{result}"
        );
        assert_eq!(result.matches("\"alternatives\":[]").count(), 2, "{result}");
        for rejection in &rejected {
            let observation = observations
                .iter()
                .find(|o| o.source().record_id == rejection.record_id)
                .unwrap();
            assert!(observation
                .routes()
                .iter()
                .any(|r| r.ambiguous_attributes()));
            assert!(result.contains(&format!("\"record_id\":\"{}\"", rejection.record_id)));
            let digest = sha256::hex(&observation.sha256());
            assert!(result.contains(&format!("\"observation_sha256\":\"{digest}\"")));
            assert!(result.contains(&format!("\"occurrence_id\":\"observation:{digest}\"")));
        }
        let exact = Limits {
            output_bytes: result.len(),
            ..Limits::default()
        };
        assert_eq!(store.query(&query, &exact).unwrap(), result);
        assert!(store
            .query(
                &query,
                &Limits {
                    output_bytes: result.len() - 1,
                    ..Limits::default()
                }
            )
            .is_err());
        assert!(store
            .query(
                &Query::default(),
                &Limits {
                    elements: 2,
                    ..Limits::default()
                }
            )
            .is_err());
        let absent = Query {
            source: Some("other-source".into()),
            ..query.clone()
        };
        assert!(store
            .query(&absent, &Limits::default())
            .unwrap()
            .contains("\"routes\":[]"));
        let active = store
            .query(
                &Query {
                    status: Some("active".into()),
                    ..Query::default()
                },
                &Limits::default(),
            )
            .unwrap();
        assert_eq!(active.matches("\"native_current\":true").count(), 1);
        assert!(active.contains("\"rejection\":null"));
        let profile = PolicyProfile::parse(
            profile("skip", "skip", false).as_bytes(),
            &Limits::default(),
        )
        .unwrap();
        let policy = store
            .policy(&Query::default(), &profile, &Limits::default())
            .unwrap();
        assert!(policy.contains("\"selected\":\"rib:0\""), "{policy}");
        assert_eq!(
            policy
                .matches("\"reason\":\"ambiguous_attribute_context\"")
                .count(),
            2
        );
        for index in 0..2 {
            assert!(
                policy.contains(&format!(
                    "\"id\":\"rejected:{index}\",\"status\":\"rejected\""
                )),
                "{policy}"
            );
        }
        let output = scratch.join("query.json");
        let queried = cli(&[
            "bgp",
            "query",
            text(&path),
            "--status",
            "rejected",
            "--source",
            "rejection-source",
            "--checkpoint",
            "rejection-checkpoint",
            "--prefix",
            "198.51.100.0/24",
            "--peer-relationship",
            "internal",
            "--output",
            text(&output),
        ]);
        assert!(
            queried.success(),
            "{}",
            String::from_utf8_lossy(&queried.stderr)
        );
        assert_eq!(fs::read_to_string(output).unwrap().trim_end(), result);
    }
}

fn relationship_store(s: &Scratch, format: &str, side: &str) -> PathBuf {
    let input = s.join(&format!("{side}.{format}"));
    fs::write(&input, relationship_source(format)).unwrap();
    let workspace = s.join(&format!("{side}-workspace"));
    let command = format!("import-{format}");
    let result = cli(&[
        "bgp",
        &command,
        text(&input),
        "--workspace",
        text(&workspace),
        "--source-id",
        side,
        "--checkpoint",
        side,
    ]);
    assert!(
        result.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    workspace.join(format!("bgp.{format}"))
}

fn association_relationship_oracle(
    path: &Path,
    left: &str,
    right: &str,
    left_format: &str,
    right_format: &str,
) {
    let d = json::document(fs::read(path).unwrap());
    let sides = [
        (left, left_format, "route_evidence"),
        (right, right_format, "internal_evidence"),
    ];
    for (n, (rel, format, key)) in sides.into_iter().enumerate() {
        let reference = &d.array_at("stores")[n];
        assert_eq!(reference.at("peer_relationship"), rel, "{n}: {reference}");
        let basis = if rel == "unknown" {
            "default_unknown"
        } else {
            "explicit_configuration"
        };
        assert_eq!(
            reference.at("peer_relationship_basis"),
            basis,
            "{reference}"
        );
        let side = ["left", "right"][n];
        assert_eq!(reference.at("sealed_store.source_id"), side, "{reference}");
        assert_eq!(
            reference.at("sealed_store.checkpoint_id"),
            side,
            "{reference}"
        );
        let source = path.parent().unwrap().join(format!("{side}.{format}"));
        let digest = pcap_evidence_testkit::sha256::hex(&fs::read(source).unwrap());
        assert_eq!(
            reference.at("sealed_store.source_sha256"),
            digest.as_str(),
            "{reference}"
        );
        let rows = d.array_at(&format!("association_report.{key}"));
        if rel == "unknown" {
            // Unknown LOCAL_PREF quarantines the route action.
            assert!(rows.is_empty(), "{rows:?}");
            continue;
        }
        assert_eq!(rows.len(), 1, "{rows:?}");
        let routes: Vec<&Value> = rows
            .iter()
            .flat_map(Value::descendants)
            .filter(|v| v.member("attributes").is_some() && v.member("attribute_ranges").is_some())
            .collect();
        assert_eq!(routes.len(), 1, "{routes:?}");
        let route = routes[0];
        assert_eq!(route.at("action"), "announce", "{route}");
        let local_preference = route.at("attributes.local_preference");
        if rel == "internal" {
            assert_eq!(local_preference, &200u64, "{route}");
        } else {
            assert!(local_preference.is_null(), "{route}");
        }
        // Imported spans use the source proof carrier.
        assert!(route.array_at("attribute_ranges").is_empty(), "{route}");
        let lp: Vec<&Value> = route
            .array_at("imported_attribute_occurrences.occurrences")
            .iter()
            .filter(|v| *v.at("type") == 5u64)
            .collect();
        assert_eq!(lp.len(), 1, "{lp:?}");
        let lp = lp[0];
        assert!(
            *lp.at("decoded") == 200u64
                && *lp.at("flags") == 64u64
                && lp.at("value_hex") == "000000c8",
            "{lp}"
        );
        assert!(
            lp.at("peer_relationship") == rel
                && lp.at("peer_relationship_basis") == "explicit_configuration",
            "{lp}"
        );
        assert_eq!(lp.at("peer_relationship_unresolved"), &false, "{lp}");
        assert!(
            lp.at("validation.flags_valid").truthy() && lp.at("validation.length_valid").truthy(),
            "{lp}"
        );
        let disposition = if rel == "internal" {
            "accept_evidence_only"
        } else {
            "attribute_discard"
        };
        assert_eq!(lp.at("disposition"), disposition, "{lp}");
    }
}

fn relationship_associate(
    s: &Scratch,
    left: &Path,
    right: &Path,
    name: &str,
    flags: &[&str],
) -> PathBuf {
    let output = s.join(name);
    let mut args = vec![
        "bgp",
        "associate",
        text(left),
        "--with-store",
        text(right),
        "--comparison-namespace",
        "explicit-relationship-test",
        "--clock-policy",
        "ignore",
        "--clock-basis",
        "synthetic-spatial-only",
        "--output",
        text(&output),
    ];
    args.extend_from_slice(flags);
    let result = cli(&args);
    assert!(
        result.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    output
}

#[test]
fn association_left_relationship_does_not_configure_omitted_right() {
    let s = scratch!("bgp-persisted");
    let left = relationship_store(&s, "mrt", "left");
    let right = relationship_store(&s, "mrt", "right");
    let output = relationship_associate(
        &s,
        &left,
        &right,
        "left-only.json",
        &["--peer-relationship", "internal"],
    );
    association_relationship_oracle(&output, "internal", "unknown", "mrt", "mrt");
}

#[test]
fn association_per_input_relationship_preserves_wire_usability_for_mrt_and_bmp() {
    for (left_format, right_format) in [
        ("mrt", "mrt"),
        ("mrt", "bmp"),
        ("bmp", "mrt"),
        ("bmp", "bmp"),
    ] {
        let s = scratch!("bgp-persisted");
        let left = relationship_store(&s, left_format, "left");
        let right = relationship_store(&s, right_format, "right");
        for (name, left_rel, right_rel, flags) in [
            (
                "internal-external.json",
                "internal",
                "external",
                vec![
                    "--peer-relationship",
                    "internal",
                    "--other-peer-relationship",
                    "external",
                ],
            ),
            (
                "external-internal.json",
                "external",
                "internal",
                vec![
                    "--peer-relationship",
                    "external",
                    "--other-peer-relationship",
                    "internal",
                ],
            ),
            (
                "right-only.json",
                "unknown",
                "internal",
                vec!["--other-peer-relationship", "internal"],
            ),
            ("default.json", "unknown", "unknown", vec![]),
        ] {
            let output = relationship_associate(&s, &left, &right, name, &flags);
            association_relationship_oracle(
                &output,
                left_rel,
                right_rel,
                left_format,
                right_format,
            );
        }
    }
}

#[test]
fn other_relationship_flag_rejects_wrong_commands_and_malformed_values_without_output() {
    let s = scratch!("bgp-persisted");
    let input = relationship_store(&s, "mrt", "left");
    let config = s.join("policy.txt");
    fs::write(&config, profile("skip", "skip", false)).unwrap();
    for (n, command) in ["query", "policy", "replay", "state", "export"]
        .iter()
        .enumerate()
    {
        let output = s.join(&format!("wrong-{n}.json"));
        let mut args = vec![
            "bgp",
            command,
            text(&input),
            "--other-peer-relationship",
            "internal",
            "--output",
            text(&output),
        ];
        if *command == "policy" {
            args.extend(["--policy-profile", text(&config)]);
        }
        let result = cli(&args);
        assert!(!result.success());
        assert_cli_usage(&result);
        assert!(!output.exists());
    }
    for format in ["mrt", "bmp"] {
        let source = s.join(&format!("wrong-input.{format}"));
        fs::write(&source, relationship_source(format)).unwrap();
        let workspace = s.join(&format!("denied-{format}-workspace"));
        let command = format!("import-{format}");
        let result = cli(&[
            "bgp",
            &command,
            text(&source),
            "--workspace",
            text(&workspace),
            "--source-id",
            "valid",
            "--checkpoint",
            "valid",
            "--other-peer-relationship",
            "internal",
        ]);
        assert!(!result.success());
        assert_cli_usage(&result);
        assert!(!workspace.exists());
    }
    let workspace = s.join("denied-workspace");
    let unit = s.join("valid.bgp");
    fs::write(&unit, wire(0, 65001)).unwrap();
    let pcap = s.join("empty.pcap");
    fs::write(
        &pcap,
        [
            0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0,
            0,
        ],
    )
    .unwrap();
    for args in [
        vec![
            "decode",
            "bgp",
            text(&unit),
            "--other-peer-relationship",
            "internal",
        ],
        vec![
            "analyze",
            text(&pcap),
            "--workspace",
            text(&workspace),
            "--other-peer-relationship",
            "internal",
        ],
    ] {
        let result = cli(&args);
        assert!(!result.success());
        assert_cli_usage(&result);
        assert!(!s.join("denied-workspace").exists());
    }
    let output = s.join("session-query.json");
    let session = "mrt-bgp4mp:4:left:4:left:1:9:192.0.2.1:11:192.0.2.254:65001:65000:7:0";
    let control = s.join("valid-session-query.json");
    assert!(cli(&[
        "bgp",
        "query",
        text(&input),
        "--session",
        session,
        "--peer-relationship",
        "internal",
        "--output",
        text(&control)
    ])
    .success());
    let result = cli(&[
        "bgp",
        "query",
        text(&input),
        "--session",
        session,
        "--other-peer-relationship",
        "internal",
        "--output",
        text(&output),
    ]);
    assert!(!result.success());
    assert_cli_usage(&result);
    assert!(!output.exists());
    for (n, flags) in [
        vec!["--other-peer-relationship", "ibgp"],
        vec![
            "--other-peer-relationship",
            "internal",
            "--other-peer-relationship",
            "external",
        ],
        vec!["--other-peer-relationship"],
    ]
    .iter()
    .enumerate()
    {
        let output = s.join(&format!("malformed-{n}.json"));
        let mut args = vec![
            "bgp",
            "associate",
            text(&input),
            "--with-store",
            text(&input),
            "--comparison-namespace",
            "test",
            "--clock-policy",
            "same-clock",
            "--output",
            text(&output),
        ];
        args.extend_from_slice(flags);
        let result = cli(&args);
        assert!(!result.success());
        assert_cli_usage(&result);
        assert!(!output.exists());
    }
}

fn assert_single_input_relationship(path: &Path, rel: &str) {
    let d = json::document(fs::read(path).unwrap());
    let store = d.at("store");
    assert_eq!(store.at("peer_relationship"), rel, "{store}");
    let basis = if rel == "unknown" {
        "default_unknown"
    } else {
        "explicit_configuration"
    };
    assert_eq!(store.at("peer_relationship_basis"), basis, "{store}");
    let rows = d
        .member("routes")
        .or_else(|| d.member("alternatives"))
        .and_then(Value::as_array)
        .expect("routes or alternatives");
    let policy_results = d.member("policy_results");
    if rel == "unknown" {
        assert!(rows.is_empty(), "{rows:?}");
        if let Some(results) = policy_results {
            assert_eq!(results.as_array(), Some(&[][..]), "{d}");
        }
    } else {
        assert!(
            rows.len() == 1 && rows[0].at("status") == "active",
            "{rows:?}"
        );
        let attributes = rows[0].at("alternatives[0].attributes");
        let local_preference = attributes.at("local_preference");
        if rel == "internal" {
            assert_eq!(local_preference, &200u64, "{attributes}");
        } else {
            assert!(local_preference.is_null(), "{attributes}");
        }
        if let Some(results) = policy_results {
            assert_eq!(results.as_array().map(<[Value]>::len), Some(1), "{d}");
        }
    }
}

#[test]
fn relationship_scope_single_input_query_policy_and_capture_override_boundaries() {
    for format in ["mrt", "bmp"] {
        let s = scratch!("bgp-persisted");
        let store = relationship_store(&s, format, "left");
        let config = s.join("profile.txt");
        fs::write(&config, profile("skip", "skip", false)).unwrap();
        for command in ["query", "policy"] {
            for rel in ["internal", "external", "unknown"] {
                let output = s.join(&format!("{command}-{rel}.json"));
                let mut args = vec!["bgp", command, text(&store), "--output", text(&output)];
                if command == "policy" {
                    args.extend(["--policy-profile", text(&config)]);
                }
                if rel != "unknown" {
                    args.extend(["--peer-relationship", rel]);
                }
                let result = cli(&args);
                assert!(
                    result.success(),
                    "{}",
                    String::from_utf8_lossy(&result.stderr)
                );
                assert_single_input_relationship(&output, rel);
            }
        }
        let captured = s.join("captured.journal");
        capture(&captured, 201, [0, 0], [65001, 65001]);
        relationship_associate(
            &s,
            &store,
            &captured,
            "captured-right-default.json",
            &["--peer-relationship", "internal"],
        );
        relationship_associate(
            &s,
            &captured,
            &store,
            "captured-left-default.json",
            &["--other-peer-relationship", "internal"],
        );
        for (n, left, right, flags) in [
            (
                0,
                &store,
                &captured,
                vec!["--other-peer-relationship", "internal"],
            ),
            (
                1,
                &captured,
                &store,
                vec!["--peer-relationship", "internal"],
            ),
        ] {
            let output = s.join(&format!("captured-override-{n}.json"));
            let mut args = vec![
                "bgp",
                "associate",
                text(left),
                "--with-store",
                text(right),
                "--comparison-namespace",
                "test",
                "--clock-policy",
                "same-clock",
                "--output",
                text(&output),
            ];
            args.extend(flags);
            let result = cli(&args);
            assert!(!result.success());
            assert!(String::from_utf8_lossy(&result.stderr)
                .contains("capture replay does not accept imported relationship override"));
            assert!(!output.exists());
        }
    }
}
#[test]
fn strict_profile_rejects_unknown_duplicate_missing_malformed_and_limits() {
    let l = Limits::default();
    let good = profile("same_neighbor_as", "skip", true);
    assert!(PolicyProfile::parse(good.as_bytes(), &l).is_ok());
    for bad in [
        good.replace("med_rule=same_neighbor_as\n", ""),
        format!("{good}med_rule=skip\n"),
        format!("{good}unexpected=true\n"),
        good.replace(
            "missing_local_preference=100",
            "missing_local_preference=0100",
        ),
        good.replace("med_rule=same_neighbor_as", "med_rule=default"),
        good.replace("|false|0|", "|maybe|0|"),
        format!("{good}router_input=capture-a|1|192.0.2.1|false|0|192.0.2.1|true|192.0.2.1\n"),
    ] {
        assert!(
            PolicyProfile::parse(bad.as_bytes(), &l).is_err(),
            "accepted {bad}"
        );
    }
    let mut small = l.clone();
    small.input_bytes = good.len();
    assert!(PolicyProfile::parse(good.as_bytes(), &small).is_ok());
    small.input_bytes -= 1;
    assert!(PolicyProfile::parse(good.as_bytes(), &small).is_err());
}
#[test]
fn fresh_policy_query_filters_trace_missing_inputs_med_scope_and_tie() {
    let s = scratch!("bgp-persisted");
    let source = s.join("source.journal");
    capture(&source, 7, [100, 1], [65001, 65002]);
    let config = s.join("profile.txt");
    fs::write(&config, profile("same_neighbor_as", "skip", true)).unwrap();
    let a = s.join("policy-a.json");
    let b = s.join("policy-b.json");
    for output in [&a, &b] {
        let result = cli(&[
            "bgp",
            "policy",
            text(&source),
            "--policy-profile",
            text(&config),
            "--output",
            text(output),
        ]);
        assert!(
            result.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
    let out = fs::read_to_string(&a).unwrap();
    assert_eq!(fs::read(&a).unwrap(), fs::read(&b).unwrap());
    // Reordering explicit router configuration cannot change the trace.
    let original = profile("same_neighbor_as", "skip", true);
    let mut lines: Vec<_> = original.lines().collect();
    lines.swap(6, 7);
    fs::write(&config, format!("{}\n", lines.join("\n"))).unwrap();
    let permuted = s.join("permuted.json");
    assert!(cli(&[
        "bgp",
        "policy",
        text(&source),
        "--policy-profile",
        text(&config),
        "--output",
        text(&permuted)
    ])
    .success());
    assert_eq!(fs::read(&a).unwrap(), fs::read(&permuted).unwrap());
    assert!(out.contains("\"selected\":\"rib:0\""), "{out}");
    assert!(out.contains("different_neighbor_as"));
    assert!(out.contains("\"criterion\":\"router_id\""));
    assert!(out.contains("\"source_authenticated\":false"));
    assert!(out.contains("\"candidate_store_binding\":\"not_provided_by_policy_api\""));
    fs::write(&config, profile("compare_all", "skip", true)).unwrap();
    let c = s.join("med.json");
    assert!(cli(&[
        "bgp",
        "policy",
        text(&source),
        "--policy-profile",
        text(&config),
        "--output",
        text(&c)
    ])
    .success());
    assert!(fs::read_to_string(&c)
        .unwrap()
        .contains("\"selected\":\"rib:1\""));
    fs::write(&config, profile("unknown", "skip", true)).unwrap();
    let d = s.join("unknown-med.json");
    assert!(cli(&[
        "bgp",
        "policy",
        text(&source),
        "--policy-profile",
        text(&config),
        "--output",
        text(&d)
    ])
    .success());
    let unknown = fs::read_to_string(&d).unwrap();
    assert!(unknown.contains("med_policy_configuration_missing"));
    assert!(unknown.contains("\"selected\":null"));
    fs::write(&config, profile("skip", "skip", false)).unwrap();
    let e = s.join("unknown-router.json");
    assert!(cli(&[
        "bgp",
        "policy",
        text(&source),
        "--policy-profile",
        text(&config),
        "--output",
        text(&e)
    ])
    .success());
    let unknown = fs::read_to_string(&e).unwrap();
    assert!(unknown.contains("incomparable_at_locally_originated"));
    assert!(unknown.contains("\"selected\":null"));
    let q = s.join("query.json");
    assert!(cli(&[
        "bgp",
        "query",
        text(&source),
        "--prefix",
        "203.0.113.0/24",
        "--afi",
        "1",
        "--safi",
        "1",
        "--source",
        "capture-a",
        "--peer",
        "192.0.2.2",
        "--status",
        "active",
        "--output",
        text(&q)
    ])
    .success());
    let query = fs::read_to_string(&q).unwrap();
    assert!(query.contains("\"id\":\"rib:1\""));
    assert!(!query.contains("\"id\":\"rib:0\""));
    assert!(query.contains("capture-namespace-sha256"));
    let none = s.join("none.json");
    assert!(cli(&[
        "bgp",
        "query",
        text(&source),
        "--checkpoint",
        "unavailable-capture-checkpoint",
        "--output",
        text(&none)
    ])
    .success());
    assert!(fs::read_to_string(&none).unwrap().contains("\"routes\":[]"));
}
#[test]
fn canonical_exact_output_no_overwrite_projection_and_corruption() {
    let s = scratch!("bgp-persisted");
    let source = s.join("source.journal");
    capture(&source, 8, [0, 0], [65001, 65001]);
    let a = s.join("query.json");
    assert!(cli(&["bgp", "query", text(&source), "--output", text(&a)]).success());
    let bytes = fs::read(&a).unwrap();
    let limit = bytes.len().to_string();
    let exact = s.join("exact.json");
    assert!(cli(&[
        "bgp",
        "query",
        text(&source),
        "--output",
        text(&exact),
        "--max-output-bytes",
        &limit
    ])
    .success());
    assert_eq!(bytes, fs::read(&exact).unwrap());
    let small = s.join("small.json");
    assert!(!cli(&[
        "bgp",
        "query",
        text(&source),
        "--output",
        text(&small),
        "--max-output-bytes",
        &(bytes.len() - 1).to_string()
    ])
    .success());
    assert!(!small.exists());
    assert!(!s.join("small.json.partial").exists());
    assert!(!cli(&["bgp", "query", text(&source), "--output", text(&a)]).success());
    assert_eq!(bytes, fs::read(&a).unwrap());
    let projection = s.join("projection.json");
    fs::write(&projection, &bytes).unwrap();
    let denied = s.join("denied.json");
    assert!(!cli(&["bgp", "query", text(&projection), "--output", text(&denied)]).success());
    assert!(!denied.exists());
    let mut raw = fs::read(&source).unwrap();
    raw[100] ^= 1;
    let corrupted = s.join("corrupt.journal");
    fs::write(&corrupted, raw).unwrap();
    let denied = s.join("corruption.json");
    assert!(!cli(&["bgp", "query", text(&corrupted), "--output", text(&denied)]).success());
    assert!(!denied.exists());
}
#[test]
fn multi_store_association_preserves_partitions_clock_unknown_and_occurrences() {
    let s = scratch!("bgp-persisted");
    let left = s.join("left.journal");
    let right = s.join("right.journal");
    capture(&left, 11, [0, 0], [65001, 65001]);
    capture(&right, 12, [0, 0], [65001, 65001]);
    let a = s.join("same.json");
    let result = cli(&[
        "bgp",
        "associate",
        text(&left),
        "--with-store",
        text(&right),
        "--comparison-namespace",
        "explicit-shared-analysis",
        "--clock-policy",
        "same-clock",
        "--output",
        text(&a),
    ]);
    assert!(
        result.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let out = fs::read_to_string(&a).unwrap();
    assert_association_clock_report(&a, 11, 12, "incompatible", "incompatible_clock");
    assert!(out.contains("pcap-evidence.bgp.association.v2"));
    assert!(out.contains("pcap-evidence.association-input.v2"));
    assert!(out.contains("\"side\":\"route_evidence\""));
    assert!(out.contains(&sha256::hex(&[11; 32])));
    assert!(out.contains(&sha256::hex(&[12; 32])));
    assert!(out.contains("\"occurrences_merged\":false"));
    assert!(out.contains("insufficient_coverage"));
    let invalid = s.join("invalid.json");
    assert!(!cli(&[
        "bgp",
        "associate",
        text(&left),
        "--with-store",
        text(&right),
        "--comparison-namespace",
        "explicit-shared-analysis",
        "--clock-policy",
        "ignore",
        "--output",
        text(&invalid)
    ])
    .success());
    assert!(!invalid.exists());
    let ignored = s.join("ignored.json");
    assert!(cli(&[
        "bgp",
        "associate",
        text(&left),
        "--with-store",
        text(&right),
        "--comparison-namespace",
        "explicit-shared-analysis",
        "--clock-policy",
        "ignore",
        "--clock-basis",
        "explicit-offline-spatial-only",
        "--output",
        text(&ignored)
    ])
    .success());
    assert!(!fs::read_to_string(ignored)
        .unwrap()
        .contains("unknown_clock"));
    assert_eq!(fs::read_dir(s.path()).unwrap().count(), 4);
    let store = VerifiedStore::load(
        &left,
        1024 * 1024,
        MrtLimits::default(),
        Limits::default(),
        MrtReplayOptions::default(),
    )
    .unwrap();
    let base = store.query(&Query::default(), &Limits::default()).unwrap();
    let mut l = Limits {
        output_bytes: base.len(),
        ..Limits::default()
    };
    assert_eq!(store.query(&Query::default(), &l).unwrap(), base);
    l.output_bytes -= 1;
    assert!(store.query(&Query::default(), &l).is_err());
}

fn assert_association_clock_report(
    path: &Path,
    left_namespace: u8,
    right_namespace: u8,
    status: &str,
    reason: &str,
) {
    let left = format!("capture:{}", sha256::hex(&[left_namespace; 32]));
    let right = format!("capture:{}", sha256::hex(&[right_namespace; 32]));
    let document = json::document(fs::read(path).unwrap());
    let report = document.at("association_report");
    let routes = report.array_at("route_evidence");
    let internal = report.array_at("internal_evidence");
    assert!(routes.len() == 2 && internal.len() == 2, "{report}");
    for (entries, expected, is_route) in [(routes, &left, true), (internal, &right, false)] {
        for entry in entries {
            let evidence = entry.at("evidence");
            let record = if is_route {
                evidence.at("record")
            } else {
                evidence
            };
            assert_eq!(record.at("coverage"), "unknown", "{record}");
            assert_eq!(record.at("time.observed_at_ns"), "100", "{record}");
            let clock = record.at("time.clock");
            assert!(
                clock.at("policy") == "source_label" && clock.at("clock_id") == expected.as_str(),
                "{clock}"
            );
            assert!(clock.at("reported_uncertainty_ns").is_null(), "{clock}");
            assert_eq!(clock.at("accuracy_verified"), &false, "{clock}");
        }
    }
    let pairs = report.array_at("associations");
    assert_eq!(pairs.len(), 4, "{pairs:?}");
    for pair in pairs {
        let has_reason = |wanted: &str| pair.array_at("reasons").iter().any(|r| r == wanted);
        assert_eq!(pair.at("status"), status, "{pair}");
        assert!(
            has_reason(reason) && has_reason("insufficient_coverage"),
            "{pair}"
        );
        assert!(!has_reason("unknown_clock"), "{pair}");
        let label = if status == "incompatible" {
            Value::Null
        } else {
            Value::String("0".into())
        };
        assert_eq!(pair.at("time.label_distance_ns"), &label, "{pair}");
        assert!(pair.at("time.minimum_distance_ns").is_null(), "{pair}");
        assert!(pair.at("time.maximum_distance_ns").is_null(), "{pair}");
        assert_eq!(pair.at("time.uncertainty_used"), &false, "{pair}");
        if status == "unresolved" {
            assert!(!has_reason("incompatible_clock"), "{pair}");
        }
    }
}

#[test]
fn multi_store_association_same_capture_clock_keeps_unknown_uncertainty() {
    let scratch = scratch!("bgp-persisted");
    let left = scratch.join("left.journal");
    let right = scratch.join("right.journal");
    capture(&left, 11, [0, 0], [65001, 65001]);
    capture(&right, 11, [0, 0], [65001, 65001]);
    let output = scratch.join("same-clock.json");
    let result = cli(&[
        "bgp",
        "associate",
        text(&left),
        "--with-store",
        text(&right),
        "--comparison-namespace",
        "explicit-shared-analysis",
        "--clock-policy",
        "same-clock",
        "--output",
        text(&output),
    ]);
    assert!(
        result.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_association_clock_report(&output, 11, 11, "unresolved", "unknown_uncertainty");
}

#[test]
fn captured_rejected_record_gaps_only_its_session_and_budget_failure_is_not_rejection() {
    use pcap_evidence_bgp::{rib::adj_rib_in::RouteStatus, store::captured as bgp_store};
    let scratch = scratch!("bgp-persisted");
    let path = scratch.join("gap.journal");
    let namespace = [21; 32];
    let mut writer = JournalWriter::create(
        &path,
        "capture-a".into(),
        namespace,
        1024 * 1024,
        Limits::default(),
    )
    .unwrap();
    open_session(&mut writer, namespace, 1);
    open_session(&mut writer, namespace, 2);
    for (session, record, bytes) in [
        (1, "first", wire(1, 65001)),
        (2, "sibling", wire(1, 65001)),
        (1, "bad", vec![0u8; 19]),
    ] {
        let evidence = EvidenceBytes::from_packet(
            &bytes,
            PacketId {
                capture: namespace,
                frame: if record == "bad" { 3 } else { session },
                record_offset: session * 100,
            },
            0,
        );
        writer
            .message(
                session,
                &evidence,
                &PcapMetadata {
                    source_id: "capture-a".into(),
                    record_id: record.into(),
                    observed_at_ns: Some(100),
                    session: Some(session),
                    direction: Some(0),
                    peer: Some(format!("192.0.2.{session}")),
                    local: Some("192.0.2.100".into()),
                },
            )
            .unwrap();
    }
    writer.seal().unwrap();
    let archive = bgp_store::replay(&path, 1024 * 1024, Limits::default()).unwrap();
    assert_eq!(archive.rejected_records, 1);
    assert_eq!(archive.route_entries.len(), 2);
    assert_eq!(
        archive
            .route_entries
            .iter()
            .find(|e| e.key.scope.session == "1")
            .unwrap()
            .status,
        RouteStatus::Unresolved
    );
    assert_eq!(
        archive
            .route_entries
            .iter()
            .find(|e| e.key.scope.session == "2")
            .unwrap()
            .status,
        RouteStatus::Active
    );
    assert_eq!(
        archive
            .sessions
            .iter()
            .find(|s| s.session == 1)
            .unwrap()
            .summary
            .gaps,
        1
    );
    assert_eq!(
        archive
            .sessions
            .iter()
            .find(|s| s.session == 2)
            .unwrap()
            .summary
            .gaps,
        0
    );
    let output = scratch.join("gap-policy.json");
    let profile_path = scratch.join("profile.txt");
    fs::write(&profile_path, profile("skip", "skip", true)).unwrap();
    assert!(cli(&[
        "bgp",
        "policy",
        text(&path),
        "--policy-profile",
        text(&profile_path),
        "--output",
        text(&output)
    ])
    .success());
    let policy = fs::read_to_string(output).unwrap();
    assert!(policy.contains("\"status\":\"unresolved\""));
    assert!(policy.contains("\"selected\":\"rib:1\""));
    let limits = Limits {
        retained_bytes: 1,
        ..Limits::default()
    };
    let error = bgp_store::replay(&path, 1024 * 1024, limits).unwrap_err();
    assert_eq!(error.code, pcap_evidence::ErrorCode::InvalidLength);
    assert_eq!(error.field, "bgp_journal_record");
    // The outer raw-record guard rejects before retaining a record. Find the exact configured retention boundary of this tiny actual replay.
    // This includes snapshots, typed entry copies and observation copies.
    let mut lo = 1usize;
    let mut hi = Limits::default().retained_bytes;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let l = Limits {
            retained_bytes: mid,
            ..Limits::default()
        };
        if bgp_store::replay(&path, 1024 * 1024, l).is_ok() {
            hi = mid
        } else {
            lo = mid + 1
        }
    }
    let mut exact = Limits {
        retained_bytes: lo,
        ..Limits::default()
    };
    let accepted = bgp_store::replay(&path, 1024 * 1024, exact.clone()).unwrap();
    assert_eq!(accepted.route_entries, archive.route_entries);
    exact.retained_bytes -= 1;
    let error = bgp_store::replay(&path, 1024 * 1024, exact).unwrap_err();
    assert_eq!(error.code, pcap_evidence::ErrorCode::LimitExceeded);
    assert!(
        lo > archive
            .observations
            .iter()
            .map(|o| o.normalized().encode().len())
            .sum::<usize>()
    );
}

#[test]
fn imported_collector_equivalence_keeps_checkpoints_and_never_invents_active_winner() {
    use pcap_evidence_bgp::{import::mrt::container::MrtSource, store::mrt_blob as bgp_mrt_store};
    // Independent finite TABLE_DUMP_V2 construction: one four-octet-AS IPv4
    // peer and two entries for the same prefix with distinct originated times.
    fn record(seconds: u32, subtype: u16, body: &[u8]) -> Vec<u8> {
        let mut out = seconds.to_be_bytes().to_vec();
        out.extend_from_slice(&13u16.to_be_bytes());
        out.extend_from_slice(&subtype.to_be_bytes());
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(body);
        out
    }
    let mut peers = vec![
        192, 0, 2, 1, 0, 1, b'v', 0, 1, 2, 192, 0, 2, 2, 203, 0, 113, 9,
    ];
    peers.extend_from_slice(&65551u32.to_be_bytes());
    let mut attributes = vec![0x40, 1, 1, 0, 0x40, 2, 6, 2, 1];
    attributes.extend_from_slice(&65551u32.to_be_bytes());
    attributes.extend_from_slice(&[0x40, 3, 4, 192, 0, 2, 9]);
    let mut rib = vec![0, 0, 0, 7, 24, 203, 0, 113, 0, 2];
    for originated in [10u32, 11u32] {
        rib.extend_from_slice(&0u16.to_be_bytes());
        rib.extend_from_slice(&originated.to_be_bytes());
        rib.extend_from_slice(&(attributes.len() as u16).to_be_bytes());
        rib.extend_from_slice(&attributes);
    }
    let bytes = [record(11, 1, &peers), record(12, 2, &rib)].concat();
    let scratch = scratch!("bgp-persisted");
    let left = scratch.join("left.mrt");
    let right = scratch.join("right.mrt");
    let mut archives = Vec::new();
    for (path, checkpoint) in [(&left, "checkpoint-left"), (&right, "checkpoint-right")] {
        archives.push(
            bgp_mrt_store::create(
                path,
                &bytes,
                MrtSource {
                    source_id: "collector-a".into(),
                    checkpoint_id: checkpoint.into(),
                },
                1024 * 1024,
                MrtLimits::default(),
                Limits::default(),
            )
            .unwrap(),
        );
    }
    assert_eq!(
        archives[0].receipt.source_sha256,
        archives[1].receipt.source_sha256
    );
    assert_ne!(
        archives[0].receipt.terminal_sha256,
        archives[1].receipt.terminal_sha256
    );
    assert_eq!(archives[0].candidates.len(), 2);
    assert_eq!(archives[1].candidates.len(), 2);
    let config = scratch.join("profile.txt");
    fs::write(&config, profile("skip", "skip", false)).unwrap();
    let policy = scratch.join("policy.json");
    let outcome = cli(&[
        "bgp",
        "policy",
        text(&left),
        "--policy-profile",
        text(&config),
        "--output",
        text(&policy),
    ]);
    assert!(
        outcome.success(),
        "{}",
        String::from_utf8_lossy(&outcome.stderr)
    );
    let policy = fs::read_to_string(policy).unwrap();
    assert!(policy.contains("\"selected\":null"));
    assert!(policy.contains("collector_candidate"));
    assert!(policy.contains("collector:1:0"));
    assert!(policy.contains("collector:1:1"));
    assert!(policy.contains("alternatives"));
    let output = scratch.join("association.json");
    let outcome = cli(&[
        "bgp",
        "associate",
        text(&left),
        "--with-store",
        text(&right),
        "--comparison-namespace",
        "declared-equivalence-study",
        "--clock-policy",
        "same-clock",
        "--output",
        text(&output),
    ]);
    assert!(
        outcome.success(),
        "{}",
        String::from_utf8_lossy(&outcome.stderr)
    );
    let association = fs::read_to_string(output).unwrap();
    assert!(association.contains("checkpoint-left"));
    assert!(association.contains("checkpoint-right"));
    assert!(association.contains(&sha256::hex(&archives[0].receipt.terminal_sha256)));
    assert!(association.contains(&sha256::hex(&archives[1].receipt.terminal_sha256)));
    assert!(association.contains("not_current_candidate"));
    assert!(association.contains("\"occurrences_merged\":false"));
    assert!(association.contains("\"endpoint_state_claimed\":false"));
}

#[test]
fn captured_end_clear_reuse_keeps_terminal_history_and_exact_occurrence_selection() {
    use pcap_evidence_bgp::store::captured as bgp_store;
    fn send(w: &mut JournalWriter, ns: [u8; 32], frame: u64, bytes: Vec<u8>) {
        let evidence = EvidenceBytes::from_packet(
            &bytes,
            PacketId {
                capture: ns,
                frame,
                record_offset: frame * 100,
            },
            0,
        );
        w.message(
            1,
            &evidence,
            &PcapMetadata {
                source_id: "capture-a".into(),
                record_id: if frame == 21 {
                    "withdraw-record"
                } else {
                    "reused-record"
                }
                .into(),
                observed_at_ns: Some(100),
                session: Some(1),
                direction: Some(0),
                peer: Some("192.0.2.1".into()),
                local: Some("192.0.2.100".into()),
            },
        )
        .unwrap();
    }
    let scratch = scratch!("bgp-persisted");
    let left = scratch.join("history.journal");
    let right = scratch.join("current.journal");
    let ns = [31; 32];
    let mut writer = JournalWriter::create(
        &left,
        "capture-a".into(),
        ns,
        1024 * 1024,
        Limits::default(),
    )
    .unwrap();
    open_session(&mut writer, ns, 1);
    send(&mut writer, ns, 10, wire(0, 65001));
    writer.end_session(1).unwrap();
    open_session(&mut writer, ns, 1);
    send(&mut writer, ns, 20, wire(0, 65001));
    send(&mut writer, ns, 21, {
        let mut v = vec![0xff; 16];
        v.extend_from_slice(&27u16.to_be_bytes());
        v.push(2);
        v.extend_from_slice(&[0, 4, 24, 203, 0, 113, 0, 0]);
        v
    });
    writer.clear().unwrap();
    open_session(&mut writer, ns, 1);
    send(&mut writer, ns, 30, wire(500, 65001));
    writer.seal().unwrap();
    let mut writer = JournalWriter::create(
        &right,
        "capture-a".into(),
        [32; 32],
        1024 * 1024,
        Limits::default(),
    )
    .unwrap();
    open_session(&mut writer, [32; 32], 1);
    send(&mut writer, [32; 32], 40, wire(500, 65001));
    writer.seal().unwrap();
    let archive = bgp_store::replay(&left, 1024 * 1024, Limits::default()).unwrap();
    assert_eq!(archive.route_entries.len(), 3);
    assert_eq!(
        archive.route_entries[1].status,
        pcap_evidence_bgp::rib::adj_rib_in::RouteStatus::Withdrawn
    );
    assert_eq!(archive.rejected_records, 0);
    assert_eq!(
        archive
            .route_entry_evidence
            .iter()
            .map(|e| e.current)
            .collect::<Vec<_>>(),
        vec![false, false, true]
    );
    assert_eq!(
        archive
            .route_entry_evidence
            .iter()
            .map(|e| e.lifecycle)
            .collect::<Vec<_>>(),
        vec![0, 1, 2]
    );
    let load = |p: &Path| {
        VerifiedStore::load(
            p,
            1024 * 1024,
            MrtLimits::default(),
            Limits::default(),
            MrtReplayOptions::default(),
        )
        .unwrap()
    };
    let a = load(&left);
    let b = load(&right);
    let prof = PolicyProfile::parse(
        profile("compare_all", "skip", true).as_bytes(),
        &Limits::default(),
    )
    .unwrap();
    let out = a
        .policy(&Query::default(), &prof, &Limits::default())
        .unwrap();
    assert!(out.contains("\"selected\":\"rib:2\""), "{out}");
    assert!(!out.contains("\"selected\":\"rib:0\""));
    assert!(!out.contains("\"selected\":\"rib:1\""));
    assert!(out.contains("original_partition_id"));
    use pcap_evidence_bgp::analysis::association::{
        DimensionRule, DirectionRule, Policy, SpatialRule, TimePolicy,
    };
    let policy = Policy {
        policy_id: "explicit-finite-native-selection".into(),
        session: DimensionRule::Ignore,
        generation: DimensionRule::Ignore,
        flow: DimensionRule::Ignore,
        direction: DirectionRule::Ignore,
        spatial: SpatialRule::EqualPrefix,
        time: TimePolicy::Ignore {
            reason: "explicit finite offline witness".into(),
        },
    };
    for out in [
        a.associate(&b, "shared", &policy, &Limits::default())
            .unwrap(),
        b.associate(&a, "shared", &policy, &Limits::default())
            .unwrap(),
    ] {
        assert!(out.contains("not_current_candidate"));
        assert!(!out.contains("multiple_candidates"), "{out}");
        assert!(!out.contains("changed_content_conflict"), "{out}");
        assert!(!out.contains("duplicate_identity"), "{out}");
        assert!(out.contains("native_disposition"));
    }
}

#[test]
fn lowered_consumer_limits_admit_complete_rows_before_projection_copies() {
    let scratch = scratch!("bgp-persisted");
    let path = scratch.join("two.journal");
    capture(&path, 41, [0, 0], [65001, 65001]);
    let store = VerifiedStore::load(
        &path,
        1024 * 1024,
        MrtLimits::default(),
        Limits::default(),
        MrtReplayOptions::default(),
    )
    .unwrap();
    let profile =
        PolicyProfile::parse(profile("skip", "skip", true).as_bytes(), &Limits::default()).unwrap();
    let mut l = Limits {
        elements: 1,
        ..Limits::default()
    };
    assert!(store.query(&Query::default(), &l).is_err());
    assert!(store.policy(&Query::default(), &profile, &l).is_err());
    l.elements = 2;
    assert!(store.query(&Query::default(), &l).is_ok());
    let base = store.query(&Query::default(), &Limits::default()).unwrap();
    l = Limits::default();
    l.output_bytes = base.len();
    assert_eq!(store.query(&Query::default(), &l).unwrap(), base);
    l.output_bytes -= 1;
    assert!(store.query(&Query::default(), &l).is_err());
    for (field, value) in [
        ("output", 1),
        ("retained", 1),
        ("work", 1),
        ("fields", 1),
        ("depth", 1),
    ] {
        let mut l = Limits::default();
        match field {
            "output" => l.output_bytes = value,
            "retained" => l.retained_bytes = value,
            "work" => l.work = value,
            "fields" => l.fields = value,
            _ => l.depth = value,
        }
        assert!(store.query(&Query::default(), &l).is_err());
        assert!(store.policy(&Query::default(), &profile, &l).is_err());
    }
    // A large supported attribute is admitted under ample replay limits, then
    // measured by the consumer by borrowing its stored subtree. Unknown
    // transitive semantics deliberately do not enter native candidate state.
    let opaque = scratch.join("opaque.journal");
    let ns = [42; 32];
    let mut writer = JournalWriter::create(
        &opaque,
        "capture-a".into(),
        ns,
        1024 * 1024,
        Limits::default(),
    )
    .unwrap();
    open_session(&mut writer, ns, 1);
    let mut bytes = wire(0, 65001);
    let attrs = u16::from_be_bytes([bytes[21], bytes[22]]) as usize;
    let mut attr = vec![0xc0, 8, 252];
    for community in 0..63u32 {
        attr.extend_from_slice(&(0xfde9_0000 + community).to_be_bytes());
    }
    bytes.splice(23 + attrs..23 + attrs, attr);
    bytes[21..23].copy_from_slice(&((attrs + 255) as u16).to_be_bytes());
    let length = bytes.len() as u16;
    bytes[16..18].copy_from_slice(&length.to_be_bytes());
    let evidence = EvidenceBytes::from_packet(
        &bytes,
        PacketId {
            capture: ns,
            frame: 3,
            record_offset: 300,
        },
        0,
    );
    writer
        .message(
            1,
            &evidence,
            &PcapMetadata {
                source_id: "capture-a".into(),
                record_id: "opaque".into(),
                observed_at_ns: Some(100),
                session: Some(1),
                direction: Some(0),
                peer: Some("192.0.2.1".into()),
                local: Some("192.0.2.100".into()),
            },
        )
        .unwrap();
    writer.seal().unwrap();
    let store = VerifiedStore::load(
        &opaque,
        1024 * 1024,
        MrtLimits::default(),
        Limits::default(),
        MrtReplayOptions::default(),
    )
    .unwrap();
    let baseline = store.query(&Query::default(), &Limits::default()).unwrap();
    assert!(baseline.contains("rib:0"));
    for field in ["output", "retained", "work"] {
        let mut l = Limits::default();
        match field {
            "output" => l.output_bytes = 1,
            "retained" => l.retained_bytes = 1,
            _ => l.work = 1,
        }
        assert!(store.query(&Query::default(), &l).is_err());
        assert!(store.policy(&Query::default(), &profile, &l).is_err());
    }
    let mut l = Limits {
        output_bytes: baseline.len(),
        ..Limits::default()
    };
    assert_eq!(store.query(&Query::default(), &l).unwrap(), baseline);
    l.output_bytes -= 1;
    assert!(store.query(&Query::default(), &l).is_err());
}

#[test]
fn bmp_pre_and_post_policy_native_scopes_remain_separate_decisions() {
    fn bgp(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![255; 16];
        v.extend_from_slice(&((19 + body.len()) as u16).to_be_bytes());
        v.push(kind);
        v.extend_from_slice(body);
        v
    }
    fn bmp(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![3];
        v.extend_from_slice(&((6 + body.len()) as u32).to_be_bytes());
        v.push(kind);
        v.extend_from_slice(body);
        v
    }
    fn peer(flags: u8, seconds: u32) -> Vec<u8> {
        let mut v = vec![0, flags];
        v.extend_from_slice(&[0; 20]);
        v.extend_from_slice(&[192, 0, 2, 1]);
        v.extend_from_slice(&65001u32.to_be_bytes());
        v.extend_from_slice(&[10, 0, 0, 1]);
        v.extend_from_slice(&seconds.to_be_bytes());
        v.extend_from_slice(&7u32.to_be_bytes());
        v
    }
    fn open(asn: u16, id: u8) -> Vec<u8> {
        let mut b = vec![4];
        b.extend_from_slice(&asn.to_be_bytes());
        b.extend_from_slice(&[0, 90, 10, 0, 0, id, 0]);
        bgp(1, &b)
    }
    let mut up = peer(0, 100);
    up.extend_from_slice(&[0; 12]);
    up.extend_from_slice(&[192, 0, 2, 254]);
    up.extend_from_slice(&[0, 179, 0x9c, 0x40]);
    up.extend(open(65000, 254));
    up.extend(open(65001, 1));
    let mut input = bmp(3, &up);
    for (flags, seconds, preference) in [(0u8, 101u32, 200u32), (0x40, 102, 100)] {
        let mut attrs = vec![0x40, 1, 1, 0, 0x40, 2, 6, 2, 1];
        attrs.extend_from_slice(&65001u32.to_be_bytes());
        attrs.extend_from_slice(&[0x40, 3, 4, 192, 0, 2, 1, 0x40, 5, 4]);
        attrs.extend_from_slice(&preference.to_be_bytes());
        let mut body = vec![0, 0];
        body.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
        body.extend(attrs);
        body.extend_from_slice(&[24, 198, 51, 100]);
        let mut rm = peer(flags, seconds);
        rm.extend(bgp(2, &body));
        input.extend(bmp(0, &rm));
    }
    let scratch = scratch!("bgp-persisted");
    let source = scratch.join("input.bmp");
    fs::write(&source, input).unwrap();
    let workspace = scratch.join("import");
    let result = cli(&[
        "bgp",
        "import-bmp",
        text(&source),
        "--workspace",
        text(&workspace),
        "--source-id",
        "bmp-a",
        "--checkpoint",
        "checkpoint-a",
        "--peer-relationship",
        "internal",
    ]);
    assert!(
        result.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let config = scratch.join("policy.txt");
    fs::write(&config, profile("skip", "skip", false)).unwrap();
    let output = scratch.join("policy.json");
    let result = cli(&[
        "bgp",
        "policy",
        text(&workspace.join("bgp.bmp")),
        "--peer-relationship",
        "internal",
        "--policy-profile",
        text(&config),
        "--output",
        text(&output),
    ]);
    assert!(
        result.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let out = fs::read_to_string(output).unwrap();
    assert!(out.contains("bmp:0:pre"), "{out}");
    assert!(out.contains("bmp:0:post"));
    assert_eq!(
        out.matches("\"schema\":\"pcap-evidence.bgp.policy-result.v1\"")
            .count(),
        2,
        "{out}"
    );
    assert_eq!(out.matches("\"selected\":\"rib:").count(), 2, "{out}");
    assert!(out.contains("\"local_preference\":200"));
    assert!(out.contains("\"local_preference\":100"));
    assert!(out.contains("\"comparisons\":[]"));
}

#[test]
fn complete_empty_and_populated_outputs_obey_exact_structural_limits() {
    /// (values, depth): every JSON value counts once; a scalar has depth 0 and a
    /// container one more than its deepest child.
    fn structure(encoded: &str) -> (usize, usize) {
        fn walk(value: &Value) -> (usize, usize) {
            let children: Vec<&Value> = match value {
                Value::Array(items) => items.iter().collect(),
                Value::Object(members) => members.iter().map(|(_, item)| item).collect(),
                _ => Vec::new(),
            };
            children.into_iter().fold((1, 0), |(count, depth), child| {
                let (child_count, child_depth) = walk(child);
                (count + child_count, depth.max(child_depth + 1))
            })
        }
        walk(&json::document(encoded))
    }
    let scratch = scratch!("bgp-persisted");
    let path = scratch.join("input.journal");
    capture(&path, 51, [0, 0], [65001, 65001]);
    let store = VerifiedStore::load(
        &path,
        1024 * 1024,
        MrtLimits::default(),
        Limits::default(),
        MrtReplayOptions::default(),
    )
    .unwrap();
    let profile =
        PolicyProfile::parse(profile("skip", "skip", true).as_bytes(), &Limits::default()).unwrap();
    for query in [
        Query {
            source: Some("absent-source".into()),
            ..Query::default()
        },
        Query::default(),
    ] {
        for policy in [false, true] {
            let render = |limits: &Limits| {
                if policy {
                    store.policy(&query, &profile, limits)
                } else {
                    store.query(&query, limits)
                }
            };
            let baseline = render(&Limits::default()).unwrap();
            let (nodes, depth) = structure(&baseline);
            let mut limits = Limits {
                fields: nodes,
                ..Limits::default()
            };
            assert_eq!(render(&limits).unwrap(), baseline);
            limits.fields -= 1;
            let error = render(&limits).unwrap_err();
            assert_eq!(error.code, pcap_evidence::ErrorCode::LimitExceeded);
            limits = Limits {
                depth,
                ..Limits::default()
            };
            assert_eq!(render(&limits).unwrap(), baseline);
            limits.depth -= 1;
            assert!(render(&limits).is_err());
        }
    }
}
