//! Independently built small RFC 7854/8671/9736 byte witnesses.
use crate::refusal::refusal;
use pcap_evidence_bgp::{
    import::bmp::container::{BmpBatch, BmpBody, BmpLimits, BmpSource},
    import::mrt::container::MrtLimits,
    persisted::{Query, VerifiedStore},
    rib::adj_rib_in::RouteStatus,
    rib::candidate_state::Observation,
    session::layout::SessionState,
    store::bmp_blob as bgp_bmp_store,
    store::mrt_blob::MrtReplayOptions,
    wire::PcapMetadata,
};
use pcap_evidence_core::depth::Limits;
use pcap_evidence_core::json::Integer;
use pcap_evidence_core::{
    json::Json,
    provenance::{EvidenceBytes, PacketId},
    sha256, ErrorCode,
};
use pcap_evidence_testkit::bgp::{
    self, as_path_segment, attribute, bmp, capability, prefix, Open, AS_PATH, AS_SEQUENCE,
    ATOMIC_AGGREGATE, CAPABILITY_MULTIPROTOCOL, LOCAL_PREF, MP_REACH_NLRI, MP_UNREACH_NLRI,
    NEXT_HOP, ORIGIN,
};
use pcap_evidence_testkit::json::{self, Value};
use pcap_evidence_testkit::{cli, scratch};
use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
};
struct Scratch(pcap_evidence_testkit::scratch::Scratch);
impl Scratch {
    fn new() -> Self {
        Self(scratch!("pcap-bmp"))
    }
    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}
fn source(label: &str) -> BmpSource {
    BmpSource {
        source_id: label.into(),
        checkpoint_id: "checkpoint-a".into(),
    }
}
fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    bmp::message(kind, body)
}
/// How many `native_current` members anywhere in a query document equal `value`.
fn native_current(query: &Value, value: bool) -> usize {
    json::count_members(std::slice::from_ref(query), "native_current", &value)
}
fn depth(arguments: &[OsString]) -> cli::Run {
    cli::run(env!("CARGO_BIN_EXE_pcap-depth"), arguments)
}
/// `pcap-depth bgp import-bmp INPUT --workspace WORKSPACE` with the fixture source labels.
fn import_bmp(input: &Path, workspace: &Path) -> cli::Run {
    depth(&[
        "bgp".into(),
        "import-bmp".into(),
        input.into(),
        "--workspace".into(),
        workspace.into(),
        "--source-id".into(),
        "fixture".into(),
        "--checkpoint".into(),
        "bmp-test".into(),
        "--max-bmp-bytes".into(),
        "65536".into(),
        "--max-journal-bytes".into(),
        "1000000".into(),
    ])
}
/// `pcap-depth bgp VERB STORE --output OUTPUT`.
fn verb_arguments(verb: &str, store: &Path, output: &Path) -> Vec<OsString> {
    vec![
        "bgp".into(),
        verb.into(),
        store.into(),
        "--output".into(),
        output.into(),
    ]
}
/// A stored-verb output file: newline-delimited for `export`, one document otherwise.
fn verb_output(verb: &str, text: &str) -> Vec<Value> {
    if verb == "export" {
        json::lines(text)
    } else {
        vec![json::document(text)]
    }
}
fn open(asn: u16, id: u8) -> Vec<u8> {
    Open::new(asn, [10, 0, 0, id]).message()
}
/// Peer `192.0.2.<peer>`, AS 65001, BGP ID `10.0.0.<peer>`, `seconds`.7 µs.
fn peer_header(peer: u8, flags: u8, seconds: u32) -> bmp::PeerHeader {
    bmp::PeerHeader::ipv4([192, 0, 2, peer], 65001, [10, 0, 0, peer])
        .flags(flags)
        .time(seconds, 7)
}
fn peer(peer: u8, flags: u8, seconds: u32) -> Vec<u8> {
    peer_header(peer, flags, seconds).bytes()
}
fn up(peer_id: u8) -> Vec<u8> {
    bmp::PeerUp {
        local_address: bmp::mapped([192, 0, 2, 254]),
        local_port: 179,
        remote_port: 40000,
        sent_open: open(65000, 254),
        received_open: open(65001, peer_id),
        information: Vec::new(),
    }
    .message(&peer_header(peer_id, 0, 100))
}
fn update(width: u8, announce: bool) -> Vec<u8> {
    if !announce {
        return bgp::update(&prefix(24, &[198, 51, 100]), &[], &[]);
    }
    update_with(width, &[], true)
}
/// ORIGIN, AS_PATH 65001 in `width` octets, NEXT_HOP 192.0.2.1, then `extra` attributes
/// as given; NLRI 198.51.100.0/24 when `nlri` is set.
fn update_with(width: u8, extra: &[u8], nlri: bool) -> Vec<u8> {
    let attrs = [
        attribute(0x40, ORIGIN, &[0]),
        attribute(
            0x40,
            AS_PATH,
            &as_path_segment(AS_SEQUENCE, width != 2, &[65001]),
        ),
        attribute(0x40, NEXT_HOP, &[192, 0, 2, 1]),
        extra.to_vec(),
    ]
    .concat();
    let nlri = if nlri {
        prefix(24, &[198, 51, 100])
    } else {
        Vec::new()
    };
    bgp::update(&[], &attrs, &nlri)
}
/// LOCAL_PREF 100.
fn local_pref_100() -> Vec<u8> {
    attribute(0x40, LOCAL_PREF, &100u32.to_be_bytes())
}
fn captured_update(message: &[u8]) -> Json {
    let mut session = SessionState::default();
    let decode = |bytes: &[u8], frame: u64, direction: u8, session: &mut SessionState| {
        pcap_evidence_bgp::session::decode::decode_pcap(
            &EvidenceBytes::from_packet(
                bytes,
                PacketId {
                    capture: sha256::digest(b"bmp-captured-parity"),
                    frame,
                    record_offset: frame * 128,
                },
                54,
            ),
            PcapMetadata {
                source_id: "capture-parity".into(),
                record_id: format!("frame:{frame}"),
                observed_at_ns: Some(frame as i64),
                session: Some(7),
                direction: Some(direction),
                peer: Some("192.0.2.1:179".into()),
                local: Some("192.0.2.254:40000".into()),
            },
            session,
            &Limits::default(),
        )
        .unwrap()
    };
    decode(&open(65000, 254), 1, 1, &mut session);
    decode(&open(65001, 1), 2, 0, &mut session);
    decode(message, 3, 0, &mut session)
}
fn rm(peer_id: u8, flags: u8, seconds: u32, announcement: bool) -> Vec<u8> {
    let width = if flags & 0x20 != 0 { 2 } else { 4 };
    bmp::route_monitoring(
        &peer_header(peer_id, flags, seconds),
        &update(width, announcement),
    )
}
fn down(peer_id: u8, reason: u8) -> Vec<u8> {
    bmp::peer_down(&peer_header(peer_id, 0, 10), reason, &[])
}
fn append(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.iter().flatten().copied().collect()
}
fn store(bytes: &[u8]) -> (Scratch, bgp_bmp_store::BmpReplayArchive) {
    let scratch = Scratch::new();
    let archive = bgp_bmp_store::create(
        &scratch.file("bgp.bmp"),
        bytes,
        source("collector-a"),
        1_000_000,
        BmpLimits::default(),
        Limits::default(),
    )
    .unwrap();
    (scratch, archive)
}
fn field<'a>(value: &'a Json, key: &str) -> &'a Json {
    let Json::Object(items) = value else {
        panic!("object required")
    };
    &items.iter().find(|(name, _)| *name == key).unwrap().1
}

// Literal MP_UNREACH-only EOR for AFI 25 / SAFI 70. This family is outside
// the native RIB profile, while the complete UPDATE remains journal evidence.
fn unsupported_family_eor(peer_id: u8, flags: u8) -> Vec<u8> {
    let unreach = attribute(0x80, MP_UNREACH_NLRI, &[0, 25, 70]);
    bmp::route_monitoring(
        &peer_header(peer_id, flags, 1),
        &bgp::update(&[], &unreach, &[]),
    )
}
fn supported_eor(peer_id: u8) -> Vec<u8> {
    bmp::route_monitoring(&peer_header(peer_id, 0, 1), &bgp::update(&[], &[], &[]))
}
fn assert_fresh_bmp_replay(scratch: &Scratch, archive: &bgp_bmp_store::BmpReplayArchive) {
    let path = scratch.file("bgp.bmp");
    let sealed = fs::read(&path).unwrap();
    let replay =
        bgp_bmp_store::replay(&path, 1_000_000, BmpLimits::default(), Limits::default()).unwrap();
    assert_eq!(archive.json(), replay.json());
    assert_eq!(archive.state.encode(), replay.state.encode());
    assert_eq!(sealed, fs::read(path).unwrap());
}

#[test]
fn unsupported_family_only_boundaries_preserve_journal_and_fresh_replay() {
    let unsupported = unsupported_family_eor(1, 0);
    assert_eq!(unsupported.len(), 77);
    assert_eq!(
        sha256::hex(&sha256::digest(&unsupported)),
        "4256b53a163424bfaf84771bc0cd6684b5618c27c3fb9c6b2553a78285f9bb46"
    );
    for boundary in [down(1, 4), message(5, &[0, 1, 0, 2, 0, 1]), up(1)] {
        let bytes = append(&[up(1), unsupported.clone(), boundary]);
        let parsed = BmpBatch::parse(&bytes, source("collector-a"), &BmpLimits::default()).unwrap();
        let BmpBody::RouteMonitoring { message } = &parsed.records[1].body else {
            panic!("complete Route Monitoring required")
        };
        assert_eq!(parsed.range_bytes(message).unwrap(), &unsupported[48..]);
        assert_eq!(
            parsed
                .range_bytes(&parsed.record_range(&parsed.records[1]))
                .unwrap(),
            unsupported
        );
        let (scratch, archive) = store(&bytes);
        assert_eq!(archive.state.observations().len(), 2);
        assert!(archive.state.observations()[0].routes().is_empty());
        assert!(archive.state.observations()[0].import_boundary().is_none());
        assert!(archive.state.observations()[1].import_boundary().is_some());
        assert!(archive.bmp_rib.entries().is_empty());
        assert!(archive.bmp_rib.eors().is_empty());
        assert!(archive.bmp_rib.events().is_empty());
        assert_fresh_bmp_replay(&scratch, &archive);
    }
    // Each recovery follows the actual reported context. Termination requires
    // a new Initiation; repeated Peer Up itself supplies the fresh OPENs.
    for (boundary, recovery, generation) in [
        (down(1, 4), vec![up(1)], 2),
        (
            message(5, &[0, 1, 0, 2, 0, 1]),
            vec![message(4, &[0, 1, 0, 1, b'd', 0, 2, 0, 1, b'n']), up(1)],
            2,
        ),
        (up(1), vec![], 1),
        (append(&[down(1, 4), down(1, 4)]), vec![up(1)], 3),
    ] {
        let mut parts = vec![up(1), unsupported.clone(), boundary];
        parts.extend(recovery);
        parts.push(rm(1, 0, 2, true));
        let (scratch, archive) = store(&append(&parts));
        assert!(archive.state.observations()[0].routes().is_empty());
        assert!(archive.bmp_rib.eors().is_empty());
        assert_eq!(archive.bmp_rib.entries().len(), 1);
        let entry = archive.bmp_rib.entries().values().next().unwrap();
        assert_eq!(entry.status, RouteStatus::Active);
        assert_eq!(entry.key.scope.generation, generation);
        assert_fresh_bmp_replay(&scratch, &archive);
    }
}

#[test]
fn route_free_boundaries_preserve_supported_eor_gap_and_later_native_admission() {
    let mut malformed_up = up(1);
    malformed_up.pop();
    let length = malformed_up.len() as u32;
    malformed_up[1..5].copy_from_slice(&length.to_be_bytes());
    for (middle, eors, gaps) in [
        (vec![supported_eor(1)], 1, 0),
        (vec![unsupported_family_eor(1, 0), malformed_up], 0, 1),
        (vec![unsupported_family_eor(1, 0), rm(1, 0, 2, true)], 0, 0),
    ] {
        let mut parts = vec![up(1)];
        parts.extend(middle);
        parts.extend([down(1, 4), up(1), rm(1, 0, 3, true)]);
        let (scratch, archive) = store(&append(&parts));
        assert_eq!(archive.bmp_rib.eors().len(), eors);
        assert_eq!(archive.bmp_rib.gaps().len(), gaps);
        assert!(archive
            .bmp_rib
            .entries()
            .values()
            .any(|entry| entry.status == RouteStatus::Active && entry.key.scope.generation == 2));
        assert_eq!(
            archive
                .bmp_rib
                .events()
                .iter()
                .filter(|event| matches!(
                    event.kind,
                    pcap_evidence_bgp::rib::adj_rib_in::RibEventKind::Reset { .. }
                ))
                .count(),
            2
        );
        assert_fresh_bmp_replay(&scratch, &archive);
    }
    // No journal/native publication before a boundary permits a later first
    // supported message to establish the reported nonzero generation.
    let (scratch, archive) = store(&append(&[up(1), down(1, 4), up(1), rm(1, 0, 3, true)]));
    assert_eq!(archive.state.observations().len(), 1);
    assert_eq!(
        archive
            .bmp_rib
            .entries()
            .values()
            .next()
            .unwrap()
            .key
            .scope
            .generation,
        1
    );
    assert_fresh_bmp_replay(&scratch, &archive);

    // The admitted sibling precedes the target, so closing the target must
    // inspect both a mismatching native scope and the matching predecessor.
    let bytes = append(&[
        up(1),
        up(2),
        rm(2, 0, 2, true),
        rm(1, 0, 3, true),
        down(1, 4),
    ]);
    let (_scratch, reference) = store(&bytes);
    let native = reference.bmp_rib.events();
    assert_eq!(native.len(), 3);
    assert_ne!(native[0].scope.session, native[2].scope.session);
    assert_eq!(native[1].scope.session, native[2].scope.session);
    assert_ne!(native[0].scope.source, native[2].scope.source);
    assert_eq!(native[1].scope.source, native[2].scope.source);
    assert!(matches!(
        native[2].kind,
        pcap_evidence_bgp::rib::adj_rib_in::RibEventKind::Reset { .. }
    ));
    assert!(reference
        .state
        .observations()
        .last()
        .unwrap()
        .import_boundary()
        .is_some());

    // Search the actual parser/store boundary without reproducing its byte-cost
    // formula. Every probe has a new tiny file namespace, removed on return.
    let probe = |work| {
        let scratch = Scratch::new();
        let path = scratch.file("probe.bmp");
        match bgp_bmp_store::create(
            &path,
            &bytes,
            source("collector-a"),
            1_000_000,
            BmpLimits::default(),
            Limits {
                work,
                ..Limits::default()
            },
        ) {
            Ok(_) => {
                assert!(path.is_file());
                true
            }
            Err(error) => {
                assert_eq!(error.code, ErrorCode::LimitExceeded);
                assert!(!path.exists(), "failed probe published a source store");
                false
            }
        }
    };
    let mut below = 1;
    let mut exact = Limits::default().work;
    assert!(!probe(below));
    assert!(probe(exact));
    let mut probes = 2;
    while exact - below > 1 {
        let middle = below + (exact - below) / 2;
        if probe(middle) {
            exact = middle;
        } else {
            below = middle;
        }
        probes += 1;
        assert!(probes <= usize::BITS as usize + 2);
    }
    assert_eq!(below, exact - 1);
    let scratch = Scratch::new();
    let path = scratch.file("exact.bmp");
    let limits = Limits {
        work: exact,
        ..Limits::default()
    };
    let accepted = bgp_bmp_store::create(
        &path,
        &bytes,
        source("collector-a"),
        1_000_000,
        BmpLimits::default(),
        limits.clone(),
    )
    .unwrap();
    assert_eq!(accepted.json(), reference.json());
    let sealed = fs::read(&path).unwrap();
    let replayed = bgp_bmp_store::replay(&path, 1_000_000, BmpLimits::default(), limits).unwrap();
    assert_eq!(accepted.json(), replayed.json());
    assert_eq!(accepted.state.encode(), replayed.state.encode());
    let rejected = scratch.file("below.bmp");
    let Err(error) = bgp_bmp_store::create(
        &rejected,
        &bytes,
        source("collector-a"),
        1_000_000,
        BmpLimits::default(),
        Limits {
            work: below,
            ..Limits::default()
        },
    ) else {
        panic!("one-below work budget must reject")
    };
    assert_eq!(error.code, ErrorCode::LimitExceeded);
    assert!(!rejected.exists());
    let Err(error) = bgp_bmp_store::replay(
        &path,
        1_000_000,
        BmpLimits::default(),
        Limits {
            work: below,
            ..Limits::default()
        },
    ) else {
        panic!("one-below fresh replay must reject")
    };
    assert_eq!(error.code, ErrorCode::LimitExceeded);
    assert_eq!(fs::read(path).unwrap(), sealed);
}

#[test]
fn unsupported_family_recovery_preserves_persisted_peer_and_policy_currency() {
    let bytes = append(&[
        up(1),
        up(2),
        unsupported_family_eor(1, 0),
        rm(1, 0x40, 2, true),
        rm(2, 0, 2, true),
        down(1, 4),
        up(1),
        rm(1, 0, 3, true),
        rm(1, 0x40, 3, true),
        rm(1, 0, 4, false),
    ]);
    let (scratch, archive) = store(&bytes);
    assert_eq!(archive.bmp_rib.entries().len(), 4);
    assert_eq!(
        archive
            .bmp_rib
            .entries()
            .values()
            .filter(|entry| entry.status == RouteStatus::Active)
            .count(),
        2
    );
    assert_eq!(
        archive
            .bmp_rib
            .entries()
            .values()
            .filter(|entry| entry.status == RouteStatus::Superseded)
            .count(),
        1
    );
    assert_eq!(
        archive
            .bmp_rib
            .entries()
            .values()
            .filter(|entry| entry.status == RouteStatus::Withdrawn)
            .count(),
        1
    );
    assert!(archive.state.observations()[0].routes().is_empty());
    assert_fresh_bmp_replay(&scratch, &archive);
    let verified = VerifiedStore::load(
        &scratch.file("bgp.bmp"),
        1_000_000,
        MrtLimits::default(),
        Limits::default(),
        MrtReplayOptions::default(),
    )
    .unwrap();
    for (session, current, generation) in [
        ("bmp:0:post", 1, 2u64),
        ("bmp:1:pre", 1, 0),
        ("bmp:0:pre", 0, 2),
    ] {
        let query = Query {
            session: Some(session.into()),
            status: Some("active".into()),
            ..Query::default()
        };
        let output = verified.query(&query, &Limits::default()).unwrap();
        let parsed = json::document(&output);
        assert_eq!(native_current(&parsed, true), current, "{output}");
        if current != 0 {
            assert!(
                parsed.any_member("generation", &json::dec(generation)),
                "{output}"
            );
        } else {
            assert!(parsed.array_at("routes").is_empty(), "{output}");
        }
    }
    let output = json::document(
        verified
            .query(&Query::default(), &Limits::default())
            .unwrap(),
    );
    assert_eq!(native_current(&output, true), 2);
    assert_eq!(native_current(&output, false), 2);
}

#[test]
fn cli_unsupported_family_boundary_recovery_uses_sealed_fresh_consumers() {
    let scratch = Scratch::new();
    let input = scratch.file("input.bmp");
    let bytes = append(&[
        up(1),
        unsupported_family_eor(1, 0),
        down(1, 4),
        up(1),
        rm(1, 0, 3, true),
    ]);
    fs::write(&input, &bytes).unwrap();
    let workspace = scratch.file("run");
    import_bmp(&input, &workspace).expect_success();
    assert_eq!(fs::read(&input).unwrap(), bytes);
    let path = workspace.join("bgp.bmp");
    let sealed = fs::read(&path).unwrap();
    for verb in ["query", "state", "export"] {
        let output = scratch.file(&format!("{verb}.json"));
        let mut arguments = verb_arguments(verb, &path, &output);
        if verb == "query" {
            arguments.extend(["--session", "bmp:0:pre", "--status", "active"].map(OsString::from));
        }
        let result = depth(&arguments);
        assert!(
            result.success(),
            "{verb}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        let text = fs::read_to_string(output).unwrap();
        let documents = verb_output(verb, &text);
        if verb == "query" {
            assert_eq!(
                json::count_members(&documents, "native_current", &true),
                1,
                "{text}"
            );
            assert!(
                documents[0].any_member("generation", &json::dec(2)),
                "{text}"
            );
        } else {
            assert!(
                documents
                    .iter()
                    .any(|document| !document.find_all("import_boundary").is_empty()),
                "{text}"
            );
            assert!(
                text.contains("e430357032ab5f98b51a71a31a9b6f66ca4cc70bc74bc24e8d7ebcf65421016d"),
                "{text}"
            );
        }
    }
    assert_eq!(fs::read(path).unwrap(), sealed);
}

#[test]
fn common_and_peer_offsets_match_independent_byte_arithmetic() {
    let bytes = up(1);
    assert_eq!(bytes.len(), 126);
    assert_eq!(&bytes[1..5], &126u32.to_be_bytes());
    let batch = BmpBatch::parse(&bytes, source("collector-a"), &BmpLimits::default()).unwrap();
    let record = &batch.records[0];
    assert_eq!(record.offset, 0);
    assert_eq!(record.length, 126);
    let BmpBody::PeerUp {
        sent_open,
        received_open,
        ..
    } = &record.body
    else {
        panic!("peer up")
    };
    assert_eq!((sent_open.start, sent_open.end), (68, 97));
    assert_eq!((received_open.start, received_open.end), (97, 126));
    assert_eq!(batch.range_bytes(sent_open).unwrap(), open(65000, 254));
    assert_eq!(
        sent_open.sha256.as_deref(),
        Some(sha256::hex(&sha256::digest(&bytes[68..97])).as_str())
    );
}
#[test]
fn original_declared_frame_truncates_at_every_byte_boundary() {
    let bytes = up(1);
    for end in 0..bytes.len() {
        assert!(
            BmpBatch::parse(&bytes[..end], source("collector-a"), &BmpLimits::default()).is_err(),
            "cut={end}"
        );
    }
    let mut trailing = bytes.clone();
    trailing.push(3);
    assert_eq!(
        refusal(BmpBatch::parse(
            &trailing,
            source("collector-a"),
            &BmpLimits::default()
        )),
        (ErrorCode::Truncated, "bmp_common")
    );
    let mut invalid = bytes.clone();
    invalid[0] = 2;
    assert_eq!(
        refusal(BmpBatch::parse(
            &invalid,
            source("collector-a"),
            &BmpLimits::default()
        )),
        (ErrorCode::UnsupportedVersion, "bmp_version")
    );
    invalid = bytes;
    invalid[1..5].copy_from_slice(&5u32.to_be_bytes());
    assert_eq!(
        refusal(BmpBatch::parse(
            &invalid,
            source("collector-a"),
            &BmpLimits::default()
        )),
        (ErrorCode::ProtocolFraming, "bmp_length")
    );
}
#[test]
fn malformed_complete_known_record_retains_exact_range_and_neighbors() {
    let mut malformed = up(1);
    malformed[68] = 0;
    let unknown = message(251, &[8, 9]);
    let bytes = append(&[unknown.clone(), malformed.clone(), up(2)]);
    let batch = BmpBatch::parse(&bytes, source("collector-a"), &BmpLimits::default()).unwrap();
    assert_eq!(batch.records.len(), 3);
    assert!(matches!(
        batch.records[0].body,
        BmpBody::Opaque {
            reason: "unknown_message_type",
            ..
        }
    ));
    assert!(matches!(
        batch.records[1].body,
        BmpBody::Opaque {
            reason: "malformed_known_record",
            ..
        }
    ));
    assert_eq!(
        batch
            .range_bytes(&batch.record_range(&batch.records[1]))
            .unwrap(),
        malformed
    );
    assert!(matches!(batch.records[2].body, BmpBody::PeerUp { .. }));
    let (_, archive) = store(&bytes);
    assert_eq!(archive.state.observations().len(), 0);
    assert_eq!(archive.bmp_events.len(), 3);
}
#[test]
fn exact_framing_charges_and_one_unit_below_are_atomic() {
    let bytes = up(1);
    let defaults = BmpLimits::default();
    let batch = BmpBatch::parse(&bytes, source("collector-a"), &defaults).unwrap();
    for cap in ["input", "record", "retained", "work", "output"] {
        let mut limits = defaults.clone();
        match cap {
            "input" => {
                limits.input_bytes = bytes.len();
                limits.record_bytes = bytes.len();
            }
            "record" => limits.record_bytes = bytes.len(),
            "retained" => limits.retained_bytes = batch.retained_charge,
            "work" => limits.work = batch.work_charge,
            _ => limits.output_bytes = batch.output_charge,
        }
        assert!(
            BmpBatch::parse(&bytes, source("collector-a"), &limits).is_ok(),
            "exact {cap}"
        );
        match cap {
            "input" => {
                limits.input_bytes -= 1;
                limits.record_bytes -= 1;
            }
            "record" => limits.record_bytes -= 1,
            "retained" => limits.retained_bytes -= 1,
            "work" => limits.work -= 1,
            _ => limits.output_bytes -= 1,
        }
        assert!(
            BmpBatch::parse(&bytes, source("collector-a"), &limits).is_err(),
            "one below {cap}"
        );
    }
    let bytes = append(&[up(1), up(2)]);
    let mut limits = defaults.clone();
    limits.peers = 1;
    assert_eq!(
        refusal(BmpBatch::parse(&bytes, source("collector-a"), &limits)),
        (ErrorCode::LimitExceeded, "bmp_peers")
    );
    limits.peers = 2;
    limits.records = 1;
    assert_eq!(
        refusal(BmpBatch::parse(&bytes, source("collector-a"), &limits)),
        (ErrorCode::LimitExceeded, "bmp_records")
    );
    limits.records = 2;
    assert!(BmpBatch::parse(&bytes, source("collector-a"), &limits).is_ok());
}
#[test]
fn peer_up_namespace_and_repeated_tlv_order_are_preserved() {
    let mut up_body = up(1)[6..].to_vec();
    up_body.extend_from_slice(&[
        0, 0, 0, 1, b'a', 0, 0, 0, 1, b'b', 0, 3, 0, 3, b'v', b'r', b'f',
    ]);
    let batch = BmpBatch::parse(
        &message(3, &up_body),
        source("collector-a"),
        &BmpLimits::default(),
    )
    .unwrap();
    let BmpBody::PeerUp { information, .. } = &batch.records[0].body else {
        panic!("peer up")
    };
    assert_eq!(
        information.iter().map(|t| t.kind).collect::<Vec<_>>(),
        vec![0, 0, 3]
    );
    assert_eq!(batch.range_bytes(&information[0].value).unwrap(), b"a");
    assert_eq!(batch.range_bytes(&information[1].value).unwrap(), b"b");
    let limits = BmpLimits {
        tlvs: 2,
        ..BmpLimits::default()
    };
    assert_eq!(
        refusal(BmpBatch::parse(
            &message(3, &up_body),
            source("collector-a"),
            &limits
        )),
        (ErrorCode::LimitExceeded, "bmp_tlvs")
    );
    up_body.extend_from_slice(&[0, 4, 0, 2, 255, 255]);
    let batch = BmpBatch::parse(
        &message(3, &up_body),
        source("collector-a"),
        &BmpLimits::default(),
    )
    .unwrap();
    assert!(matches!(
        batch.records[0].body,
        BmpBody::Opaque {
            reason: "malformed_known_record",
            ..
        }
    ));
}
#[test]
fn unsupported_extensions_do_not_enter_candidate_state() {
    let outbound = rm(1, 0x10, 99, true);
    let mut loc = rm(1, 0, 98, true);
    loc[6] = 3;
    let mut unknownpeer = rm(1, 0, 98, true);
    unknownpeer[6] = 250;
    let bytes = append(&[
        up(1),
        message(1, &[]),
        outbound,
        loc,
        unknownpeer,
        message(6, &[1]),
        message(252, &[7]),
        rm(1, 0, 1, true),
    ]);
    let (_, archive) = store(&bytes);
    assert_eq!(archive.state.observations().len(), 1);
    assert_eq!(archive.bmp_rib.entries().len(), 1);
    assert!(archive
        .bmp_rib
        .entries()
        .values()
        .all(|e| e.status == RouteStatus::Active));
}
#[test]
fn reported_clock_regression_never_reorders_announce_and_withdraw() {
    let bytes = append(&[up(1), rm(1, 0x20, 200, true), rm(1, 0x20, 1, false)]);
    let (_, archive) = store(&bytes);
    assert_eq!(archive.state.observations().len(), 2);
    assert!(archive
        .bmp_rib
        .entries()
        .values()
        .all(|e| e.status == RouteStatus::Withdrawn));
    assert_eq!(
        archive.state.observations()[0].source().observed_at_ns,
        Some(200_000_007_000)
    );
    assert_eq!(
        archive.state.observations()[1].source().observed_at_ns,
        Some(1_000_007_000)
    );
}
#[test]
fn a_flag_rewrites_wire_format_without_inventing_negotiation() {
    // Both reported OPENs lack AS4 capability; BMP still legitimately reformats AS_PATH to four octets.
    let (_, archive) = store(&append(&[up(1), rm(1, 0, 1, true)]));
    assert_eq!(archive.bmp_rib.entries().len(), 1);
    let normalized = archive.state.observations()[0].normalized();
    assert_eq!(
        field(
            field(normalized, "message_detail"),
            "negotiation_established"
        ),
        &Json::Bool(false)
    );
    assert!(archive
        .bmp_rib
        .entries()
        .values()
        .all(|e| e.status == RouteStatus::Active));
    let captured = captured_update(&update(2, true));
    let captured = Observation::from_normalized(&captured, None, &Limits::default()).unwrap();
    let imported_identity = archive.state.observations()[0].routes()[0].semantic_identity();
    let captured_identity = captured.routes()[0].semantic_identity();
    assert_eq!(
        field(imported_identity, "completeness"),
        &Json::String("complete".into())
    );
    assert_eq!(
        field(imported_identity, "fingerprint_sha256"),
        field(captured_identity, "fingerprint_sha256")
    );
    assert_ne!(
        archive.state.observations()[0].source().source_id,
        captured.source().source_id
    );
    assert_eq!(field(normalized, "evidence"), &Json::Null);
    // An unsupported optional transitive attribute cannot acquire a complete identity.
    let unsupported = update_with(4, &attribute(0xC0, 99, &[7]), true);
    let mut body = peer(1, 0, 2);
    body.extend_from_slice(&unsupported);
    let (_, unsupported) = store(&append(&[up(1), message(0, &body)]));
    let identity = unsupported.state.observations()[0].routes()[0].semantic_identity();
    assert_eq!(
        field(identity, "completeness"),
        &Json::String("incomplete".into())
    );
    assert_eq!(field(identity, "fingerprint_sha256"), &Json::Null);
    let mut malformed = rm(1, 0, 1, true);
    malformed[48] = 0; // Exact outer framing, invalid embedded BGP marker.
    let (_, malformed) = store(&append(&[up(1), malformed]));
    assert!(malformed.state.observations().is_empty());
    assert!(malformed.bmp_rib.entries().is_empty());
    let (_, without) = store(&rm(1, 0, 1, true));
    assert!(without.state.observations().is_empty());
}
#[test]
fn policy_stream_peer_distinguisher_and_source_partitions_never_collapse() {
    let mut vrf_up = up(1);
    vrf_up[6] = 1;
    vrf_up[8..16].copy_from_slice(&1u64.to_be_bytes());
    let mut vrf_rm = rm(1, 0, 3, true);
    vrf_rm[6] = 1;
    vrf_rm[8..16].copy_from_slice(&1u64.to_be_bytes());
    let bytes = append(&[
        up(1),
        rm(1, 0, 5, true),
        rm(1, 0x40, 4, true),
        vrf_up,
        vrf_rm,
    ]);
    let (scratch, archive) = store(&bytes);
    assert_eq!(archive.bmp_rib.entries().len(), 3);
    let other = bgp_bmp_store::create(
        &scratch.file("other.bmp"),
        &bytes,
        source("collector-b"),
        1_000_000,
        BmpLimits::default(),
        Limits::default(),
    )
    .unwrap();
    let mut joined =
        pcap_evidence_bgp::rib::candidate_state::CandidateState::new(Limits::default()).unwrap();
    joined
        .apply_batch(
            archive
                .state
                .observations()
                .iter()
                .cloned()
                .chain(other.state.observations().iter().cloned()),
        )
        .unwrap();
    assert_eq!(joined.routes().len(), 6);
    let ids = archive
        .state
        .observations()
        .iter()
        .map(|o| o.source().session.clone().unwrap())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(ids.len(), 3);
}
#[test]
fn peer_down_closes_only_its_peer_and_reason_five_reports_coverage() {
    let bytes = append(&[
        up(1),
        up(2),
        rm(1, 0, 10, true),
        rm(1, 0x40, 9, true),
        rm(2, 0, 8, true),
        down(1, 5),
    ]);
    let (_, archive) = store(&bytes);
    let mut active = 0;
    let mut superseded = 0;
    for entry in archive.bmp_rib.entries().values() {
        match entry.status {
            RouteStatus::Active => active += 1,
            RouteStatus::Superseded => superseded += 1,
            _ => panic!("unexpected status"),
        }
    }
    assert_eq!((active, superseded), (1, 2));
    let last = archive.bmp_events.last().unwrap().json();
    assert_eq!(
        field(last, "status"),
        &Json::String("reported_coverage_close".into())
    );
    assert_eq!(
        field(field(last, "detail"), "reported_bgp_down"),
        &Json::Bool(false)
    );
}
#[test]
fn malformed_final_attribute_envelope_quarantines_the_update_not_the_archive() {
    // Flags and code with no length: the decoder retains this tail by hash only.
    let malformed = bmp::route_monitoring(
        &peer_header(1, 0, 11),
        &update_with(4, &[0x40, LOCAL_PREF], true),
    );
    let bytes = append(&[
        up(1),
        up(2),
        rm(1, 0, 10, true),
        rm(2, 0, 10, true),
        malformed,
    ]);
    let (scratch, archive) = store(&bytes);
    let last = archive.bmp_events.last().unwrap().json();
    assert_eq!(
        field(last, "status"),
        &Json::String("quarantined_malformed_update".into())
    );
    let entries = archive.bmp_rib.entries().values().collect::<Vec<_>>();
    let count = |status| entries.iter().filter(|e| e.status == status).count();
    assert_eq!(count(RouteStatus::Unresolved), 1);
    assert_eq!(count(RouteStatus::Active), 1);
    assert_fresh_bmp_replay(&scratch, &archive);
}

#[test]
fn malformed_peer_context_gaps_old_routes_until_valid_peer_up() {
    let mut malformed = up(1);
    malformed[68] = 0;
    let bytes = append(&[
        up(1),
        up(2),
        rm(1, 0, 10, true),
        rm(2, 0, 10, true),
        malformed,
        rm(1, 0, 9, true),
    ]);
    let (_, archive) = store(&bytes);
    assert_eq!(archive.state.observations().len(), 2);
    let entries = archive.bmp_rib.entries().values().collect::<Vec<_>>();
    assert_eq!(
        entries
            .iter()
            .filter(|e| e.status == RouteStatus::Unresolved)
            .count(),
        1
    );
    assert_eq!(
        entries
            .iter()
            .filter(|e| e.status == RouteStatus::Active)
            .count(),
        1
    );
    let mut repaired = bytes;
    repaired.extend_from_slice(&up(1));
    repaired.extend_from_slice(&rm(1, 0, 8, true));
    let (_, archive) = store(&repaired);
    assert_eq!(
        archive
            .bmp_rib
            .entries()
            .values()
            .filter(|e| e.status == RouteStatus::Active)
            .count(),
        2
    );
}
#[test]
fn missing_peer_identity_marks_monitor_uncertainty_without_fabricated_reset() {
    let malformed = message(3, &[0; 4]);
    let bytes = append(&[
        up(1),
        up(2),
        rm(1, 0, 10, true),
        rm(2, 0, 10, true),
        malformed,
        rm(1, 0, 9, true),
    ]);
    let (_, archive) = store(&bytes);
    assert_eq!(archive.state.observations().len(), 2);
    assert!(archive
        .bmp_rib
        .entries()
        .values()
        .all(|e| e.status == RouteStatus::Unresolved));
    assert_eq!(
        field(
            archive.bmp_events.last().unwrap().json(),
            "monitor_coverage_uncertain"
        ),
        &Json::Bool(true)
    );
    assert!(archive.bmp_rib.events().iter().all(|event| !matches!(
        event.kind,
        pcap_evidence_bgp::rib::adj_rib_in::RibEventKind::Reset { .. }
    )));
}
#[test]
fn sealed_restart_corruption_no_overwrite_and_exact_output_budget() {
    let bytes = append(&[up(1), rm(1, 0, 5, true), down(1, 4)]);
    let (scratch, archive) = store(&bytes);
    let path = scratch.file("bgp.bmp");
    let replay =
        bgp_bmp_store::replay(&path, 1_000_000, BmpLimits::default(), Limits::default()).unwrap();
    assert_eq!(archive.json(), replay.json());
    let old = fs::read(&path).unwrap();
    assert_eq!(
        refusal(bgp_bmp_store::create(
            &path,
            &bytes,
            source("new"),
            1_000_000,
            BmpLimits::default(),
            Limits::default()
        )),
        (ErrorCode::Io, "io")
    );
    assert_eq!(old, fs::read(&path).unwrap());
    let mut corrupted = old.clone();
    let middle = corrupted.len() / 2;
    corrupted[middle] ^= 1;
    fs::write(scratch.file("bad.bmp"), corrupted).unwrap();
    assert_eq!(
        refusal(bgp_bmp_store::replay(
            &scratch.file("bad.bmp"),
            1_000_000,
            BmpLimits::default(),
            Limits::default()
        )),
        (ErrorCode::SourceMismatch, "bmp_store_seal")
    );
    let output = archive.export_ndjson(1_000_000).unwrap();
    assert_eq!(archive.export_ndjson(output.len()).unwrap(), output);
    let mut writer = Vec::new();
    assert_eq!(
        refusal(archive.write_export_ndjson(&mut writer, output.len() - 1)),
        (ErrorCode::LimitExceeded, "report_bytes")
    );
    assert!(writer.is_empty());
    let rejected = scratch.file("rejected.bmp");
    let mut short = bytes;
    short.pop();
    assert_eq!(
        refusal(bgp_bmp_store::create(
            &rejected,
            &short,
            source("bad"),
            1_000_000,
            BmpLimits::default(),
            Limits::default()
        )),
        (ErrorCode::Truncated, "bmp_record")
    );
    assert!(!rejected.exists());
}
#[test]
fn cli_import_and_fresh_state_query_export_use_normal_bgp_verbs() {
    let scratch = Scratch::new();
    let input = scratch.file("input.bmp");
    fs::write(&input, append(&[up(1), rm(1, 0, 5, true)])).unwrap();
    let workspace = scratch.file("run");
    import_bmp(&input, &workspace).expect_success();
    let path = workspace.join("bgp.bmp");
    assert!(path.is_file());
    for verb in ["state", "query", "export"] {
        let output = scratch.file(&format!("{verb}.json"));
        let mut arguments = verb_arguments(verb, &path, &output);
        if verb == "query" {
            arguments.extend(["--session", "bmp:0:pre"].map(OsString::from));
        }
        let result = depth(&arguments);
        assert!(
            result.success(),
            "{verb}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        let text = fs::read_to_string(&output).unwrap();
        verb_output(verb, &text);
        assert!(text.contains("bmp"));
        assert!(text.contains("198.51.100.0") || text.contains("198.51.100"));
    }
}

#[test]
fn known_structural_cuts_quarantine_without_losing_original_bytes() {
    let complete = up(1);
    // Keep common framing valid while cutting every per-peer, local-session,
    // first OPEN, and second OPEN byte. Empty optional TLVs is a valid boundary.
    for end in 6..complete.len() {
        let mut cut = complete[..end].to_vec();
        cut[1..5].copy_from_slice(&(end as u32).to_be_bytes());
        let batch = BmpBatch::parse(&cut, source("collector-a"), &BmpLimits::default()).unwrap();
        assert!(
            matches!(
                batch.records[0].body,
                BmpBody::Opaque {
                    reason: "malformed_known_record",
                    ..
                }
            ),
            "cut={end}"
        );
        assert_eq!(
            batch
                .range_bytes(&batch.record_range(&batch.records[0]))
                .unwrap(),
            cut
        );
    }
    // One unit beyond the trustworthy length remains fatal outer framing.
    let mut invalid = complete;
    invalid[1..5].copy_from_slice(&127u32.to_be_bytes());
    assert_eq!(
        refusal(BmpBatch::parse(
            &invalid,
            source("collector-a"),
            &BmpLimits::default()
        )),
        (ErrorCode::Truncated, "bmp_record")
    );
}

#[test]
fn eor_zero_clock_and_monitor_termination_have_explicit_semantics() {
    // An IPv4 End-of-RIB stamped 0.000000 s.
    let eor = bmp::route_monitoring(
        &peer_header(1, 0, 0).time(0, 0),
        &bgp::update(&[], &[], &[]),
    );
    let bytes = append(&[
        up(1),
        rm(1, 0, 5, true),
        eor,
        message(5, &[0, 1, 0, 2, 0, 1]),
        rm(1, 0, 4, true),
    ]);
    let (_, archive) = store(&bytes);
    assert_eq!(archive.bmp_rib.eors().len(), 1);
    assert_eq!(
        archive.bmp_rib.eors()[0].record_id,
        archive.state.observations()[1].source().record_id
    );
    assert_eq!(
        archive.state.observations()[1].source().observed_at_ns,
        None
    );
    assert!(archive
        .bmp_rib
        .entries()
        .values()
        .all(|entry| entry.status == RouteStatus::Superseded));
    assert_eq!(
        field(archive.bmp_events.last().unwrap().json(), "status"),
        &Json::String("quarantined_route_monitoring".into())
    );
}

#[test]
fn initiation_metadata_and_reserved_peer_bits_do_not_reset_context() {
    let mut initiation = vec![0, 1, 0, 1, b'd', 0, 2, 0, 1, b'n'];
    initiation.extend_from_slice(&[0, 0, 0, 1, b'a', 0, 0, 0, 1, b'b']);
    let bytes = append(&[
        up(1),
        rm(1, 0, 5, true),
        message(4, &initiation),
        rm(1, 0x0F, 4, false),
    ]);
    let (_, archive) = store(&bytes);
    assert!(archive
        .bmp_rib
        .entries()
        .values()
        .all(|entry| entry.status == RouteStatus::Withdrawn));
    assert!(archive
        .state
        .observations()
        .iter()
        .all(|observation| observation.import_context().unwrap().generation == 0));
    let batch = BmpBatch::parse(
        &message(4, &[0, 3, 0, 1, b'x', 0, 4, 0, 1, b'y']),
        source("collector-a"),
        &BmpLimits::default(),
    )
    .unwrap();
    assert!(matches!(
        batch.records[0].body,
        BmpBody::Opaque {
            reason: "malformed_known_record",
            ..
        }
    ));
}

#[test]
fn borrowed_output_matches_convenience_and_preflights_every_writer() {
    let (_, archive) = store(&append(&[up(1), rm(1, 0, 5, true)]));
    assert_eq!(
        field(archive.state.observations()[0].normalized(), "source_kind"),
        &Json::String("imported".into())
    );
    assert_eq!(
        field(archive.state.observations()[0].normalized(), "message_type"),
        &Json::Number(0)
    );
    let expected = archive.json().encode();
    assert_eq!(
        archive.encoded_len_bounded(expected.len()).unwrap(),
        expected.len()
    );
    assert_eq!(archive.encode_json(expected.len()).unwrap(), expected);
    let mut bytes = Vec::new();
    archive.write_json(&mut bytes, expected.len()).unwrap();
    assert_eq!(bytes, expected.as_bytes());
    bytes.clear();
    assert_eq!(
        refusal(archive.write_json(&mut bytes, expected.len() - 1)),
        (ErrorCode::LimitExceeded, "report_bytes")
    );
    assert!(bytes.is_empty());
    archive
        .write_bounded_line(&mut bytes, expected.len() + 1)
        .unwrap();
    assert_eq!(bytes, format!("{expected}\n").as_bytes());
    bytes.clear();
    assert_eq!(
        refusal(archive.write_bounded_line(&mut bytes, expected.len())),
        (ErrorCode::LimitExceeded, "report_bytes")
    );
    assert!(bytes.is_empty());
    let expected_query = archive.session_query_json("bmp:0:pre").unwrap().encode();
    assert_eq!(
        archive
            .encode_session_query_bounded("bmp:0:pre", expected_query.len())
            .unwrap(),
        expected_query
    );
    archive
        .write_session_query_bounded_line("bmp:0:pre", &mut bytes, expected_query.len() + 1)
        .unwrap();
    assert_eq!(bytes, format!("{expected_query}\n").as_bytes());
    bytes.clear();
    assert_eq!(
        refusal(archive.write_session_query_bounded_line(
            "bmp:0:pre",
            &mut bytes,
            expected_query.len()
        )),
        (ErrorCode::LimitExceeded, "report_bytes")
    );
    assert!(bytes.is_empty());
    let expected_rib = archive.bmp_rib_json(None).encode();
    archive
        .write_bmp_rib_bounded_line(None, &mut bytes, expected_rib.len() + 1)
        .unwrap();
    assert_eq!(bytes, format!("{expected_rib}\n").as_bytes());
    bytes.clear();
    assert_eq!(
        refusal(archive.write_bmp_rib_bounded_line(None, &mut bytes, expected_rib.len())),
        (ErrorCode::LimitExceeded, "report_bytes")
    );
    assert!(bytes.is_empty());
    let export = archive.export_ndjson(1_000_000).unwrap();
    archive
        .write_export_ndjson(&mut bytes, export.len())
        .unwrap();
    assert_eq!(bytes, export.as_bytes());
    bytes.clear();
    assert_eq!(
        refusal(archive.write_export_ndjson(&mut bytes, export.len() - 1)),
        (ErrorCode::LimitExceeded, "report_bytes")
    );
    assert!(bytes.is_empty());
    assert_eq!(
        export.lines().last().unwrap(),
        Json::object([
            ("schema", "pcap-evidence.bgp.bmp-rib-export.v1".into()),
            ("bmp_rib", archive.bmp_rib_json(None)),
        ])
        .encode()
    );
    let scratch = Scratch::new();
    let rejected = scratch.file("rejected.bmp");
    let limits = Limits {
        output_bytes: 1,
        ..Limits::default()
    };
    assert_eq!(
        refusal(bgp_bmp_store::create(
            &rejected,
            &up(1),
            source("a"),
            1_000_000,
            BmpLimits::default(),
            limits
        )),
        (ErrorCode::LimitExceeded, "report_bytes")
    );
    assert!(!rejected.exists());
}

#[test]
fn malformed_termination_requires_reason_gaps_context_and_valid_up_recovers() {
    let malformed = [
        vec![],                                   // Required Reason absent.
        vec![0, 0, 0, 1, b'x'],                   // String does not replace Reason.
        vec![0, 1, 0, 1, 0],                      // Reason value must be exactly two octets.
        vec![0, 1, 0, 2, 0, 0, 0, 1, 0, 2, 0, 1], // Contradictory reasons.
    ];
    for body in malformed {
        let bytes = append(&[
            up(1),
            rm(1, 0, 5, true),
            message(5, &body),
            rm(1, 0, 4, true),
        ]);
        let (_, archive) = store(&bytes);
        assert!(matches!(
            archive.batch().records[2].body,
            BmpBody::Opaque {
                reason: "malformed_known_record",
                ..
            }
        ));
        assert_eq!(
            archive
                .batch()
                .range_bytes(&archive.batch().record_range(&archive.batch().records[2]))
                .unwrap(),
            message(5, &body)
        );
        assert!(archive
            .bmp_rib
            .entries()
            .values()
            .all(|entry| entry.status == RouteStatus::Unresolved));
        assert_eq!(
            field(archive.bmp_events[2].json(), "monitor_coverage_uncertain"),
            &Json::Bool(true)
        );
        assert_eq!(
            field(archive.bmp_events[3].json(), "status"),
            &Json::String("quarantined_route_monitoring".into())
        );
        assert!(archive
            .state
            .observations()
            .iter()
            .all(|o| o.import_boundary().is_none()));
        let recovered = append(&[bytes, up(1), rm(1, 0, 3, true)]);
        let (_, archive) = store(&recovered);
        assert_eq!(
            field(archive.bmp_events.last().unwrap().json(), "status"),
            &Json::String("decoded_route_monitoring_candidate".into())
        );
        assert!(archive
            .bmp_rib
            .entries()
            .values()
            .any(|entry| entry.key.scope.generation == 1 && entry.status == RouteStatus::Active));
    }
    // RFC 7854 Reason = 1 (unspecified), with the required two-byte value.
    let (_, valid) = store(&append(&[
        up(1),
        rm(1, 0, 5, true),
        message(5, &[0, 1, 0, 2, 0, 1]),
        rm(1, 0, 4, true),
    ]));
    assert_eq!(
        field(valid.bmp_events[2].json(), "status"),
        &Json::String("reported_monitor_termination".into())
    );
    assert!(valid
        .bmp_rib
        .entries()
        .values()
        .all(|entry| entry.status == RouteStatus::Superseded));
    // Identical repeated reason values are unambiguous; unknown values stay opaque.
    let repeated = message(5, &[0, 1, 0, 2, 0, 1, 0, 1, 0, 2, 0, 1]);
    assert!(matches!(
        BmpBatch::parse(&repeated, source("a"), &BmpLimits::default())
            .unwrap()
            .records[0]
            .body,
        BmpBody::Termination { .. }
    ));
    let (_, unknown) = store(&append(&[
        up(1),
        rm(1, 0, 5, true),
        message(5, &[0, 1, 0, 2, 0, 5]),
        rm(1, 0, 4, false),
    ]));
    assert!(matches!(
        unknown.batch().records[2].body,
        BmpBody::Opaque {
            reason: "unsupported_termination_reason",
            ..
        }
    ));
    assert!(unknown
        .bmp_rib
        .entries()
        .values()
        .all(|entry| entry.status == RouteStatus::Unresolved));
    assert_eq!(
        field(unknown.bmp_events[2].json(), "monitor_coverage_uncertain"),
        &Json::Bool(true)
    );
    assert_eq!(
        field(unknown.bmp_events[3].json(), "status"),
        &Json::String("quarantined_route_monitoring".into())
    );
    assert!(unknown
        .state
        .observations()
        .iter()
        .all(|o| o.import_boundary().is_none()));
    let (_, recovered) = store(&append(&[
        up(1),
        rm(1, 0, 5, true),
        message(5, &[0, 1, 0, 2, 0, 5]),
        rm(1, 0, 4, false),
        up(1),
        rm(1, 0, 3, true),
        rm(1, 0, 2, false),
    ]));
    assert_eq!(
        field(recovered.bmp_events.last().unwrap().json(), "status"),
        &Json::String("decoded_route_monitoring_candidate".into())
    );
    assert!(recovered
        .bmp_rib
        .entries()
        .values()
        .any(|entry| entry.key.scope.generation == 1 && entry.status == RouteStatus::Withdrawn));
}

// Independent inventory of the typed source carrier's documented logical
// units. Do not call archive.retained_charge or the producer's private helpers.
fn imported_context_logical_units(c: &pcap_evidence_bgp::model::source::ImportContext) -> usize {
    1024 + [
        Some(c.source_id.as_str()),
        Some(c.source_schema.as_str()),
        c.source_version.as_deref(),
        c.clock.clock_id.as_deref(),
        c.batch.batch_id.as_deref(),
        c.batch.sha256.as_deref(),
        Some(c.checkpoint_id.as_str()),
        Some(c.session.as_str()),
        c.peer.as_deref(),
        c.local.as_deref(),
    ]
    .into_iter()
    .flatten()
    .map(str::len)
    .sum::<usize>()
        + c.provenance
            .iter()
            .map(|r| 128 + r.sha256.as_ref().map_or(0, String::len))
            .sum::<usize>()
}
fn typed_source_logical_units(archive: &bgp_bmp_store::BmpReplayArchive) -> usize {
    archive
        .source_events
        .iter()
        .map(|e| {
            let context = e.context.as_ref().map_or(0, imported_context_logical_units);
            let cuts = e
                .continuity_cuts
                .iter()
                .map(|c| {
                    imported_context_logical_units(&c.context)
                        + c.record_id.len()
                        + c.reason.len()
                        + 128
                })
                .sum::<usize>();
            let native = e
                .native_continuity
                .iter()
                .map(|effect| {
                    std::mem::size_of_val(effect)
                        + effect.scope.source.source_id.len()
                        + effect.scope.source.partition_id.len()
                        + effect.scope.session.len()
                        + effect.scope.peer.as_ref().map_or(0, String::len)
                        + effect.record_id.len()
                        + effect.reason.len()
                })
                .sum::<usize>();
            6 * (512
                + e.reference.encode().len()
                + e.source_id.len()
                + e.checkpoint_id.len()
                + context
                + cuts
                + native)
        })
        .sum()
}
#[test]
fn final_combined_retention_exact_floor_and_one_below_are_atomic() {
    let bytes = up(1);
    let (scratch, archive) = store(&bytes);
    let event_bytes = archive
        .bmp_events
        .iter()
        .map(|e| e.json())
        .map(|e| e.encode().len())
        .sum::<usize>();
    let typed_bytes = typed_source_logical_units(&archive);
    assert_eq!(archive.source_events.len(), 1);
    assert!(archive.state.observations().is_empty());
    assert!(archive.bmp_rib.events().is_empty());
    let exact = archive.state.retained_bytes()
        + archive.bmp_rib.retained_bytes()
        + archive.batch().retained_charge
        + event_bytes
        + typed_bytes
        + archive.receipt.json().encode().len();
    assert_eq!(archive.retained_charge().unwrap(), exact);
    // Original defect: separate event/state admission passed at this cap,
    // although the archive retains both representations concurrently.
    let old_piecemeal_cap = archive.batch().retained_charge
        + archive.bmp_rib.retained_bytes()
        + event_bytes.max(archive.state.retained_bytes());
    assert!(old_piecemeal_cap < exact);
    let witness_path = scratch.file("piecemeal.bmp");
    assert_eq!(
        refusal(bgp_bmp_store::create(
            &witness_path,
            &bytes,
            source("collector-a"),
            1_000_000,
            BmpLimits::default(),
            Limits {
                retained_bytes: old_piecemeal_cap,
                ..Limits::default()
            }
        )),
        (ErrorCode::LimitExceeded, "bmp_source_event_retained")
    );
    assert!(!witness_path.exists());
    let exact_limits = Limits {
        retained_bytes: exact,
        ..Limits::default()
    };
    let path = scratch.file("exact.bmp");
    let accepted = bgp_bmp_store::create(
        &path,
        &bytes,
        source("collector-a"),
        1_000_000,
        BmpLimits::default(),
        exact_limits.clone(),
    )
    .unwrap();
    assert_eq!(accepted.retained_charge().unwrap(), exact);
    let replayed =
        bgp_bmp_store::replay(&path, 1_000_000, BmpLimits::default(), exact_limits).unwrap();
    assert_eq!(replayed.retained_charge().unwrap(), exact);
    let one_below = Limits {
        retained_bytes: exact - 1,
        ..Limits::default()
    };
    let rejected = scratch.file("below.bmp");
    assert_eq!(
        refusal(bgp_bmp_store::create(
            &rejected,
            &bytes,
            source("collector-a"),
            1_000_000,
            BmpLimits::default(),
            one_below.clone()
        )),
        (ErrorCode::LimitExceeded, "bmp_replay_retained")
    );
    assert!(!rejected.exists());
    assert_eq!(
        refusal(bgp_bmp_store::replay(
            &path,
            1_000_000,
            BmpLimits::default(),
            one_below
        )),
        (ErrorCode::LimitExceeded, "bmp_replay_retained")
    );
    let exact_work = archive.batch().work_charge
        + typed_bytes
        + event_bytes
        + archive.bmp_rib.accounted_work()
        + archive.encoded_len_bounded(1_000_000).unwrap();
    let work_path = scratch.file("work-exact.bmp");
    bgp_bmp_store::create(
        &work_path,
        &bytes,
        source("collector-a"),
        1_000_000,
        BmpLimits::default(),
        Limits {
            work: exact_work,
            ..Limits::default()
        },
    )
    .unwrap();
    let work_below = scratch.file("work-below.bmp");
    assert_eq!(
        refusal(bgp_bmp_store::create(
            &work_below,
            &bytes,
            source("collector-a"),
            1_000_000,
            BmpLimits::default(),
            Limits {
                work: exact_work - 1,
                ..Limits::default()
            }
        )),
        (ErrorCode::LimitExceeded, "bmp_replay_work")
    );
    assert!(!work_below.exists());
}

#[test]
fn unknown_peer_down_gaps_matching_streams_until_fresh_peer_up() {
    for continuation in [vec![], rm(1, 0, 8, false), rm(1, 0x40, 8, true)] {
        let unknown = down(1, 255);
        assert_eq!(unknown.len(), 49);
        let bytes = append(&[
            up(1),
            up(2),
            rm(1, 0, 10, true),
            rm(1, 0x40, 10, true),
            rm(2, 0, 10, true),
            unknown.clone(),
            continuation,
        ]);
        let (scratch, archive) = store(&bytes);
        assert!(matches!(
            archive.batch().records[5].body,
            BmpBody::Opaque {
                reason: "unsupported_peer_down_reason",
                ..
            }
        ));
        assert_eq!(
            archive
                .batch()
                .range_bytes(&archive.batch().record_range(&archive.batch().records[5]))
                .unwrap(),
            unknown
        );
        assert_eq!(archive.state.observations().len(), 3);
        for entry in archive.bmp_rib.entries().values() {
            assert_eq!(
                entry.status,
                if entry.key.scope.session.starts_with("bmp:0:") {
                    RouteStatus::Unresolved
                } else {
                    RouteStatus::Active
                }
            );
        }
        assert_eq!(archive.bmp_rib.gaps().len(), 2);
        assert!(archive.bmp_rib.events().iter().all(|event| !matches!(
            event.kind,
            pcap_evidence_bgp::rib::adj_rib_in::RibEventKind::Reset { .. }
        )));
        assert_fresh_bmp_replay(&scratch, &archive);
        let verified = VerifiedStore::load(
            &scratch.file("bgp.bmp"),
            1_000_000,
            MrtLimits::default(),
            Limits::default(),
            MrtReplayOptions::default(),
        )
        .unwrap();
        for (session, active) in [("bmp:0:pre", 0), ("bmp:0:post", 0), ("bmp:1:pre", 1)] {
            let result = verified
                .query(
                    &Query {
                        session: Some(session.into()),
                        status: Some("active".into()),
                        ..Query::default()
                    },
                    &Limits::default(),
                )
                .unwrap();
            assert_eq!(
                native_current(&json::document(&result), true),
                active,
                "{result}"
            );
        }
        let recovered = append(&[bytes, up(1), rm(1, 0, 7, true), rm(1, 0x40, 7, true)]);
        let (scratch, archive) = store(&recovered);
        assert_eq!(
            archive
                .bmp_rib
                .entries()
                .values()
                .filter(|entry| entry.status == RouteStatus::Active)
                .count(),
            3
        );
        assert!(archive
            .bmp_rib
            .entries()
            .values()
            .filter(|entry| entry.status == RouteStatus::Active
                && entry.key.scope.session.starts_with("bmp:0:"))
            .all(|entry| entry.key.scope.generation == 1));
        assert_fresh_bmp_replay(&scratch, &archive);
    }
}

fn assert_session_retains_bmp_event(
    archive: &bgp_bmp_store::BmpReplayArchive,
    session: &str,
    index: usize,
    expected: bool,
) {
    let query = archive.session_query_json(session).unwrap();
    let Json::Array(events) = field(&query, "bmp_events") else {
        panic!("events array")
    };
    assert_eq!(
        events
            .iter()
            .any(|event| event == archive.bmp_events[index].json()),
        expected,
        "{session}: {}",
        query.encode()
    );
    let text = query.encode();
    assert_eq!(
        archive
            .encode_session_query_bounded(session, text.len())
            .unwrap(),
        text
    );
    assert_eq!(
        refusal(archive.encode_session_query_bounded(session, text.len() - 1)),
        (ErrorCode::LimitExceeded, "report_bytes")
    );
    let mut output = Vec::new();
    archive
        .write_session_query_bounded_line(session, &mut output, text.len() + 1)
        .unwrap();
    assert_eq!(output, format!("{text}\n").as_bytes());
    output.clear();
    assert_eq!(
        refusal(archive.write_session_query_bounded_line(session, &mut output, text.len())),
        (ErrorCode::LimitExceeded, "report_bytes")
    );
    assert!(output.is_empty());
}

#[test]
fn malformed_peer_and_monitor_events_retain_actual_affected_session_queries() {
    let mut malformed_up = up(1);
    malformed_up[68] = 0;
    let malformed_rm = message(0, &peer(1, 0, 10));
    for malformed in [
        malformed_up,
        malformed_rm,
        message(5, &[]),
        message(3, &[0; 4]),
        message(5, &[0, 1, 0, 2, 0, 5]),
    ] {
        let sourcewide = malformed[5] == 5 || malformed.len() < 48;
        let bytes = append(&[
            up(1),
            up(2),
            up(3),
            rm(1, 0, 10, true),
            rm(1, 0x40, 10, true),
            rm(2, 0, 10, true),
            malformed.clone(),
        ]);
        let (scratch, archive) = store(&bytes);
        let event = archive.bmp_events[6].json();
        assert_eq!(field(event, "record_index"), &6u64.json());
        let range = archive.batch().record_range(&archive.batch().records[6]);
        assert_eq!(
            field(event, "record_range"),
            &Json::object([
                ("start", range.start.json()),
                ("end", range.end.json()),
                ("sha256", range.sha256.unwrap().into()),
            ])
        );
        assert_eq!(
            field(event, "issues"),
            &Json::array([if malformed[5] == 5 && malformed.len() > 6 {
                "unsupported_termination_reason".into()
            } else {
                "malformed_known_record".into()
            }])
        );
        for (session, expected) in [
            ("bmp:0:pre", true),
            ("bmp:0:post", true),
            ("bmp:1:pre", sourcewide),
            ("bmp:1:post", false),
            ("bmp:2:pre", false),
            ("bmp:99:pre", false),
        ] {
            assert_session_retains_bmp_event(&archive, session, 6, expected);
        }
        if sourcewide {
            assert_eq!(field(event, "session"), &Json::Null);
            assert_eq!(
                field(field(event, "detail"), "affected_scopes"),
                &Json::array([
                    Json::object([("session", "bmp:0:pre".into()), ("generation", 0u64.json())]),
                    Json::object([
                        ("session", "bmp:0:post".into()),
                        ("generation", 0u64.json())
                    ]),
                    Json::object([("session", "bmp:1:pre".into()), ("generation", 0u64.json())]),
                ])
            );
        } else {
            assert_eq!(field(event, "session"), &Json::String("bmp:0".into()));
            assert_eq!(field(event, "generation"), &0u64.json());
        }
        assert_fresh_bmp_replay(&scratch, &archive);
        let output = scratch.file("session-query.json");
        depth(&[
            "bgp".into(),
            "query".into(),
            scratch.file("bgp.bmp").into(),
            "--session".into(),
            "bmp:0:pre".into(),
            "--output".into(),
            (&output).into(),
        ])
        .expect_success();
        assert_eq!(
            fs::read_to_string(output).unwrap(),
            format!(
                "{}\n",
                archive.session_query_json("bmp:0:pre").unwrap().encode()
            )
        );
    }
}

#[test]
fn lifecycle_event_scope_inventory_excludes_untouched_and_future_policy_streams() {
    for boundary in [
        down(1, 255),
        message(0, &peer(1, 0, 10)),
        message(5, &[]),
        message(5, &[0, 1, 0, 2, 0, 1]),
    ] {
        let bytes = append(&[
            up(1),
            up(2),
            rm(1, 0, 10, true),
            boundary,
            up(1),
            rm(1, 0x40, 9, true),
            up(2),
            rm(2, 0, 9, true),
        ]);
        let (scratch, archive) = store(&bytes);
        assert_session_retains_bmp_event(&archive, "bmp:0:pre", 3, true);
        assert_session_retains_bmp_event(&archive, "bmp:0:post", 3, false);
        assert_session_retains_bmp_event(&archive, "bmp:1:pre", 3, false);
        assert_eq!(
            field(
                field(archive.bmp_events[3].json(), "detail"),
                "affected_scopes"
            ),
            &Json::array([Json::object([
                ("session", "bmp:0:pre".into()),
                ("generation", 0u64.json())
            ])])
        );
        assert_fresh_bmp_replay(&scratch, &archive);
    }
}

#[test]
fn harmless_opaque_records_preserve_peer_continuity_and_future_admission() {
    let mut local_rib = rm(1, 0, 9, false);
    local_rib[6] = 3;
    for opaque in [
        message(1, &peer(1, 0, 9)),
        message(6, &peer(1, 0, 9)),
        local_rib,
        rm(1, 0x10, 9, false),
        message(251, &[8, 9]),
    ] {
        let (scratch, archive) = store(&append(&[
            up(1),
            rm(1, 0, 10, true),
            opaque,
            rm(1, 0x40, 8, true),
        ]));
        assert!(matches!(
            archive.batch().records[2].body,
            BmpBody::Opaque { .. }
        ));
        assert!(archive.bmp_rib.gaps().is_empty());
        assert_eq!(archive.state.observations().len(), 2);
        assert_eq!(archive.bmp_rib.entries().len(), 2);
        assert!(archive
            .bmp_rib
            .entries()
            .values()
            .all(|entry| entry.status == RouteStatus::Active && entry.key.scope.generation == 0));
        for session in ["bmp:0:pre", "bmp:0:post"] {
            assert_session_retains_bmp_event(&archive, session, 2, false);
        }
        assert_fresh_bmp_replay(&scratch, &archive);
    }
}

#[test]
fn scoped_opaque_event_retains_nonzero_generation_and_unmatched_peer_isolation() {
    let (scratch, archive) = store(&append(&[
        up(1),
        rm(1, 0, 10, true),
        up(1),
        rm(1, 0, 9, true),
        down(2, 255),
        down(1, 255),
        rm(1, 0, 8, false),
    ]));
    assert_eq!(
        field(archive.bmp_events[5].json(), "session"),
        &Json::String("bmp:0".into())
    );
    assert_eq!(
        field(archive.bmp_events[5].json(), "generation"),
        &1u64.json()
    );
    assert_eq!(
        field(
            field(archive.bmp_events[5].json(), "detail"),
            "affected_scopes"
        ),
        &Json::array([Json::object([
            ("session", "bmp:0:pre".into()),
            ("generation", 1u64.json())
        ])])
    );
    assert_eq!(archive.bmp_rib.gaps().len(), 1);
    assert_session_retains_bmp_event(&archive, "bmp:0:pre", 4, false);
    assert_session_retains_bmp_event(&archive, "bmp:0:pre", 5, true);
    assert_session_retains_bmp_event(&archive, "bmp:0:post", 5, false);
    assert_eq!(
        field(archive.bmp_events.last().unwrap().json(), "status"),
        &Json::String("quarantined_route_monitoring".into())
    );
    assert_fresh_bmp_replay(&scratch, &archive);
}

#[test]
fn fresh_peer_up_open_context_remains_visible_in_later_policy_stream() {
    let (scratch, archive) = store(&append(&[
        up(1),
        rm(1, 0, 10, true),
        up(1),
        rm(1, 0x40, 9, true),
    ]));
    assert_session_retains_bmp_event(&archive, "bmp:0:pre", 2, true);
    assert_session_retains_bmp_event(&archive, "bmp:0:post", 2, true);
    assert_eq!(
        field(
            field(archive.bmp_events[2].json(), "detail"),
            "context_basis"
        ),
        &Json::String("bmp_reported_peer_up_opens".into())
    );
    assert_fresh_bmp_replay(&scratch, &archive);
}

#[test]
fn empty_context_gap_inventory_does_not_claim_future_streams() {
    let mut typed_malformed_up = up(1);
    // Framing is complete, but the OPEN version is invalid. This reaches the
    // typed PeerUp replay parser rather than outer structural quarantine.
    typed_malformed_up[87] = 3;
    for malformed in [typed_malformed_up, message(0, &peer(1, 0, 10))] {
        let typed_peer_up = malformed[5] == 3;
        let (scratch, archive) = store(&append(&[
            up(1),
            malformed,
            up(1),
            rm(1, 0, 9, true),
            rm(1, 0x40, 9, true),
        ]));
        if typed_peer_up {
            assert!(matches!(
                archive.batch().records[1].body,
                BmpBody::PeerUp { .. }
            ));
            assert_eq!(
                field(archive.bmp_events[1].json(), "status"),
                &Json::String("quarantined_peer_up".into())
            );
        }
        assert!(archive.bmp_rib.gaps().is_empty());
        assert_eq!(
            field(
                field(archive.bmp_events[1].json(), "detail"),
                "affected_scopes"
            ),
            &Json::array([])
        );
        assert_session_retains_bmp_event(&archive, "bmp:0:pre", 1, false);
        assert_session_retains_bmp_event(&archive, "bmp:0:post", 1, false);
        assert_eq!(
            archive
                .bmp_rib
                .entries()
                .values()
                .filter(|entry| entry.status == RouteStatus::Active)
                .count(),
            2
        );
        assert_fresh_bmp_replay(&scratch, &archive);
    }
}

#[test]
fn unknown_peer_down_reason_six_blocks_first_update_until_fresh_peer_up() {
    // An unsupported lifecycle reason cuts the old OPEN context even when no
    // native stream was previously observed; it remains opaque raw evidence.
    let bytes = append(&[up(1), down(1, 6), rm(1, 0, 9, true)]);
    let (scratch, archive) = store(&bytes);
    assert!(matches!(
        archive.batch().records[1].body,
        BmpBody::Opaque {
            reason: "unsupported_peer_down_reason",
            ..
        }
    ));
    assert!(archive.state.observations().is_empty());
    assert!(archive.bmp_rib.entries().is_empty());
    assert!(archive.bmp_rib.gaps().is_empty());
    assert_eq!(
        field(
            field(archive.bmp_events[1].json(), "detail"),
            "affected_scopes"
        ),
        &Json::array([])
    );
    assert_eq!(
        field(archive.bmp_events[2].json(), "status"),
        &Json::String("quarantined_route_monitoring".into())
    );
    assert_fresh_bmp_replay(&scratch, &archive);
    let (scratch, recovered) = store(&append(&[bytes, up(1), rm(1, 0, 8, true)]));
    assert_eq!(recovered.bmp_rib.entries().len(), 1);
    assert!(recovered
        .bmp_rib
        .entries()
        .values()
        .all(|entry| entry.status == RouteStatus::Active && entry.key.scope.generation == 1));
    assert_fresh_bmp_replay(&scratch, &recovered);
}

fn continuity_rm(peer_id: u8, flags: u8, local_pref: bool) -> Vec<u8> {
    let extra = if local_pref {
        local_pref_100()
    } else {
        Vec::new()
    };
    let update = update_with(4, &extra, true);
    let mut body = peer(peer_id, flags, 2);
    body.extend(update);
    message(0, &body)
}

#[test]
fn opaque_internal_update_gaps_only_its_stream_before_and_after_first_route() {
    use pcap_evidence_bgp::{persisted::PolicyProfile, wire::PeerRelationship};
    let options = bgp_bmp_store::BmpReplayOptions {
        peer_relationship: Some(PeerRelationship::Internal),
    };
    for prior in [false, true] {
        for recover in [false, true] {
            let scratch = Scratch::new();
            let path = scratch.file("opaque.bmp");
            let mut parts = vec![up(1), up(2)];
            if prior {
                parts.push(continuity_rm(1, 0, true));
            }
            parts.extend([
                continuity_rm(1, 0x40, true),
                continuity_rm(2, 0, true),
                continuity_rm(1, 0, false),
                continuity_rm(1, 0, true),
            ]);
            if recover {
                parts.extend([
                    up(1),
                    continuity_rm(1, 0, true),
                    continuity_rm(1, 0x40, true),
                ]);
            }
            let bytes = append(&parts);
            let archive = bgp_bmp_store::create_with_options(
                &path,
                &bytes,
                source("collector-a"),
                1_000_000,
                BmpLimits::default(),
                Limits::default(),
                options,
            )
            .unwrap();
            assert_eq!(
                archive.bmp_rib.gaps().len(),
                1,
                "prior={prior} recover={recover}"
            );
            assert_eq!(archive.bmp_rib.gaps()[0].0.session, "bmp:0:pre");
            assert!(archive
                .bmp_rib
                .entries()
                .values()
                .all(|e| e.status != RouteStatus::Withdrawn));
            let opaque = archive
                .state
                .observations()
                .iter()
                .find(|o| {
                    o.normalized()
                        .encode()
                        .contains("internal_local_pref_missing_route")
                })
                .expect("opaque UPDATE remains journal evidence");
            assert!(opaque.routes().is_empty());
            assert_eq!(
                field(
                    field(opaque.normalized(), "message_detail"),
                    "internal_local_pref_missing"
                ),
                &Json::Bool(true)
            );
            let replay = bgp_bmp_store::replay_with_options(
                &path,
                1_000_000,
                BmpLimits::default(),
                Limits::default(),
                options,
            )
            .unwrap();
            assert_eq!(archive.json(), replay.json());
            let verified = VerifiedStore::load(
                &path,
                1_000_000,
                MrtLimits::default(),
                Limits::default(),
                MrtReplayOptions {
                    peer_relationship: options.peer_relationship,
                    ..Default::default()
                },
            )
            .unwrap();
            for (session, count) in [
                ("bmp:0:pre", usize::from(recover)),
                ("bmp:0:post", 1),
                ("bmp:1:pre", 1),
            ] {
                let query = Query {
                    session: Some(session.into()),
                    status: Some("active".into()),
                    ..Query::default()
                };
                let output = verified.query(&query, &Limits::default()).unwrap();
                assert_eq!(
                    native_current(&json::document(&output), true),
                    count,
                    "{output}"
                );
            }
            let profile = PolicyProfile::parse(b"schema=pcap-evidence.bgp.persisted-policy.v1\nprovenance=synthetic-owner\ncomparison_context=fixture\nmissing_local_preference=100\nmed_rule=skip\nage_rule=skip\n", &Limits::default()).unwrap();
            let policy = verified
                .policy(
                    &Query {
                        session: Some("bmp:0:pre".into()),
                        ..Query::default()
                    },
                    &profile,
                    &Limits::default(),
                )
                .unwrap();
            // Some `selected` member names a route exactly when the stream recovered.
            let selected = json::document(&policy)
                .find_all("selected")
                .into_iter()
                .any(|value| value.as_str().is_some());
            assert_eq!(selected, recover, "{policy}");
        }
    }
}

#[test]
fn opaque_multiprotocol_payload_gaps_but_empty_eor_and_treat_as_withdraw_preserve_progress() {
    use pcap_evidence_bgp::wire::PeerRelationship;
    let options = bgp_bmp_store::BmpReplayOptions {
        peer_relationship: Some(PeerRelationship::Internal),
    };
    // MP_UNREACH_NLRI for AFI 25 / SAFI 70: an empty End-of-RIB, then one with an
    // unparsed withdrawn-route byte.
    for (unreach, expected_gap, expected_status) in [
        (vec![0, 25, 70], 0, RouteStatus::Active),
        (vec![0, 25, 70, 0], 1, RouteStatus::Unresolved),
    ] {
        let scratch = Scratch::new();
        let attributes = attribute(0x80, MP_UNREACH_NLRI, &unreach);
        let bytes = append(&[
            up(1),
            continuity_rm(1, 0, true),
            bmp::route_monitoring(&peer_header(1, 0, 2), &bgp::update(&[], &attributes, &[])),
            continuity_rm(1, 0, true),
        ]);
        let archive = bgp_bmp_store::create_with_options(
            &scratch.file("mp.bmp"),
            &bytes,
            source("collector-a"),
            1_000_000,
            BmpLimits::default(),
            Limits::default(),
            options,
        )
        .unwrap();
        assert_eq!(archive.bmp_rib.gaps().len(), expected_gap);
        assert_eq!(
            archive.bmp_rib.entries().values().next().unwrap().status,
            expected_status
        );
    }
    for conventional in [false, true] {
        let scratch = Scratch::new();
        let mut body = peer(1, 0, 2);
        body.extend(continuity_opaque_mp_reach(conventional));
        let bytes = append(&[
            up(1),
            continuity_rm(1, 0, true),
            message(0, &body),
            continuity_rm(1, 0, true),
        ]);
        let archive = bgp_bmp_store::create_with_options(
            &scratch.file("mixed.bmp"),
            &bytes,
            source("collector-a"),
            1_000_000,
            BmpLimits::default(),
            Limits::default(),
            options,
        )
        .unwrap();
        assert_eq!(archive.bmp_rib.gaps().len(), 1);
        assert_eq!(
            archive.bmp_rib.entries().values().next().unwrap().status,
            RouteStatus::Unresolved
        );
    }
    let scratch = Scratch::new();
    let mut malformed = update(4, true);
    malformed[26] = 3; // Invalid ORIGIN, with known announcement NLRI: TAW wins.
    let mut body = peer(1, 0, 2);
    body.extend(malformed);
    let bytes = append(&[up(1), continuity_rm(1, 0, true), message(0, &body)]);
    let archive = bgp_bmp_store::create_with_options(
        &scratch.file("taw.bmp"),
        &bytes,
        source("collector-a"),
        1_000_000,
        BmpLimits::default(),
        Limits::default(),
        options,
    )
    .unwrap();
    assert!(archive.bmp_rib.gaps().is_empty());
    assert_eq!(
        archive.bmp_rib.entries().values().next().unwrap().status,
        RouteStatus::Withdrawn
    );
}

fn continuity_opaque_mp_reach(conventional: bool) -> Vec<u8> {
    // Keep LOCAL_PREF present so only the unresolved MP payload owns this gap.
    // MP_REACH_NLRI: IPv4 unicast, next hop 192.0.2.9, 198.51.100.0/24.
    let mp = attribute(
        0x80,
        MP_REACH_NLRI,
        &[0, 1, 1, 4, 192, 0, 2, 9, 0, 24, 198, 51, 100],
    );
    update_with(4, &[local_pref_100(), mp].concat(), conventional)
}

#[test]
fn reported_open_nonzero_integer_ids_survive_shared_parser_and_sealed_replay() {
    use pcap_evidence_bgp::wire::PeerRelationship;
    let options = bgp_bmp_store::BmpReplayOptions {
        peer_relationship: Some(PeerRelationship::External),
    };
    for (id, text) in [([224, 0, 0, 1], "224.0.0.1"), ([255; 4], "255.255.255.255")] {
        let mut peer_up = up(1);
        // Common header6 + peer(type/flags2 + distinguisher8 + address16 + ASN4).
        peer_up[36..40].copy_from_slice(&id);
        peer_up[68 + 24..68 + 28].copy_from_slice(&id);
        peer_up[97 + 24..97 + 28].copy_from_slice(&id);
        let mut monitored = rm(1, 0, 101, true);
        monitored[36..40].copy_from_slice(&id);
        let raw = append(&[peer_up, monitored]);
        let scratch = Scratch::new();
        // External announcements carry mandatory ORIGIN, AS_PATH and NEXT_HOP.
        let archive = bgp_bmp_store::create_with_options(
            &scratch.file("bgp.bmp"),
            &raw,
            source("collector-a"),
            1_000_000,
            BmpLimits::default(),
            Limits::default(),
            options,
        )
        .unwrap();
        assert_eq!(
            field(archive.bmp_events[0].json(), "status"),
            &Json::from("reported_peer_up")
        );
        let detail = field(archive.bmp_events[0].json(), "detail");
        for key in ["sent_open", "received_open"] {
            assert_eq!(
                field(field(field(detail, key), "open"), "identifier"),
                &Json::from(text)
            );
        }
        assert_eq!(
            field(field(field(detail, "received_open"), "open"), "ambiguous"),
            &Json::Bool(false)
        );
        assert_eq!(archive.bmp_rib.entries().len(), 1);
        assert!(archive
            .bmp_rib
            .entries()
            .values()
            .all(|entry| entry.status == RouteStatus::Active));
        let fresh = bgp_bmp_store::replay_with_options(
            &scratch.file("bgp.bmp"),
            1_000_000,
            BmpLimits::default(),
            Limits::default(),
            options,
        )
        .unwrap();
        assert_eq!(archive.bmp_events, fresh.bmp_events);
        assert_eq!(archive.state.encode(), fresh.state.encode());
    }
    let mut zero = up(1);
    zero[68 + 24..68 + 28].fill(0);
    let (_, rejected) = store(&zero);
    assert_eq!(
        field(rejected.bmp_events[0].json(), "status"),
        &Json::from("quarantined_peer_up")
    );
}

#[test]
fn imported_invalid_ipv4_next_hop_retains_occurrence_and_withdrawal_on_fresh_replay() {
    for address in [[0; 4], [224, 0, 0, 1], [255; 4]] {
        let mut raw_message = update(4, true);
        // ORIGIN (4) + four-octet AS_PATH (9) put NEXT_HOP value at 39.
        assert_eq!(&raw_message[36..39], &[0x40, 3, 4]);
        raw_message[39..43].copy_from_slice(&address);
        let mut body = peer(1, 0, 101);
        body.extend_from_slice(&raw_message);
        let raw = append(&[up(1), message(0, &body)]);
        let (scratch, archive) = store(&raw);
        let normalized = archive.state.observations()[0].normalized();
        let Json::Array(ranges) = field(field(normalized, "message_detail"), "attribute_ranges")
        else {
            panic!("ranges")
        };
        let occurrence = &ranges[2];
        assert_eq!(
            field(occurrence, "sha256"),
            &Json::from(sha256::hex(&sha256::digest(&address)))
        );
        assert_eq!(
            field(occurrence, "disposition"),
            &Json::from("treat_as_withdraw")
        );
        assert_eq!(field(occurrence, "decoded"), &Json::Null);
        assert_eq!(archive.bmp_rib.entries().len(), 1);
        assert!(archive
            .bmp_rib
            .entries()
            .values()
            .all(|entry| entry.status == RouteStatus::Withdrawn));
        let fresh = bgp_bmp_store::replay(
            &scratch.file("bgp.bmp"),
            1_000_000,
            BmpLimits::default(),
            Limits::default(),
        )
        .unwrap();
        assert_eq!(archive.state.encode(), fresh.state.encode());
        assert_eq!(archive.bmp_events, fresh.bmp_events);
        assert!(fresh
            .bmp_rib
            .entries()
            .values()
            .all(|entry| entry.status == RouteStatus::Withdrawn));
    }
}

#[test]
fn imported_unsupported_ipv6_next_hop_layout_cuts_continuity_on_sealed_replay() {
    let with_caps = |asn, id, cap77: bool| {
        let mut caps = capability(CAPABILITY_MULTIPROTOCOL, &[0, 2, 0, 1]); // MP IPv6 unicast.
        if cap77 {
            caps.extend(capability(77, &[]));
        }
        Open::new(asn, [10, 0, 0, id]).capabilities(&caps).message()
    };
    for receiver_cap77 in [false, true] {
        let peer_up = bmp::PeerUp {
            local_address: bmp::mapped([192, 0, 2, 254]),
            local_port: 179,
            remote_port: 40000,
            sent_open: with_caps(65000, 254, receiver_cap77),
            received_open: with_caps(65001, 1, true),
            information: Vec::new(),
        }
        .message(&peer_header(1, 0, 100));
        // MP_REACH_NLRI: IPv6 unicast, link-local next hop fe80::1, 2001:db8::/32.
        let mut mp = vec![0, 2, 1, 16];
        mp.extend([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        mp.extend([0, 32, 0x20, 1, 0x0d, 0xb8]);
        let attrs = [
            attribute(0x40, ORIGIN, &[0]),
            attribute(0x40, AS_PATH, &as_path_segment(AS_SEQUENCE, true, &[65001])),
            attribute(0x80, MP_REACH_NLRI, &mp),
        ]
        .concat();
        let monitored =
            bmp::route_monitoring(&peer_header(1, 0, 102), &bgp::update(&[], &attrs, &[]));
        let raw = append(&[peer_up, rm(1, 0, 101, true), monitored]);
        let (scratch, archive) = store(&raw);
        assert_eq!(
            field(archive.bmp_events.last().unwrap().json(), "status"),
            &Json::from("opaque_route_monitoring_continuity_gap")
        );
        assert_eq!(archive.bmp_rib.entries().len(), 1);
        assert!(archive
            .bmp_rib
            .entries()
            .values()
            .all(|entry| entry.status == RouteStatus::Unresolved));
        let fresh = bgp_bmp_store::replay(
            &scratch.file("bgp.bmp"),
            1_000_000,
            BmpLimits::default(),
            Limits::default(),
        )
        .unwrap();
        assert_eq!(archive.bmp_events, fresh.bmp_events);
        assert_eq!(archive.state.encode(), fresh.state.encode());
        assert!(fresh
            .bmp_rib
            .entries()
            .values()
            .all(|entry| entry.status == RouteStatus::Unresolved));
    }
}

#[test]
fn atomic_aggregate_uses_first_accepted_occurrence_on_fresh_replay() {
    // ATOMIC_AGGREGATE is valid only with an empty value.
    let valid = attribute(0x40, ATOMIC_AGGREGATE, &[]);
    let invalid = attribute(0x40, ATOMIC_AGGREGATE, &[0]);
    for (extra, expected) in [
        (vec![], false),
        (valid.clone(), true),
        (invalid.clone(), false),
        ([invalid.clone(), valid.clone()].concat(), false),
        ([valid.clone(), invalid.clone()].concat(), true),
    ] {
        let raw = update_with(4, &extra, true);
        let mut body = peer(1, 0, 101);
        body.extend(&raw);
        let (scratch, archive) = store(&append(&[up(1), message(0, &body)]));
        let normalized = archive.state.observations()[0].normalized();
        let Json::Array(routes) = field(normalized, "routes") else {
            panic!("routes")
        };
        assert_eq!(
            field(field(&routes[0], "attributes"), "atomic_aggregate"),
            &Json::from(expected)
        );
        let Json::Array(ranges) = field(field(normalized, "message_detail"), "attribute_ranges")
        else {
            panic!("ranges")
        };
        assert_eq!(
            ranges
                .iter()
                .filter(|r| field(r, "type") == &Json::from(6u8))
                .count(),
            extra.iter().filter(|b| **b == 6).count()
        );
        assert_fresh_bmp_replay(&scratch, &archive);
    }
}
