//! Independent wire fixtures for the MRT admission/projection changes.
//! Synthetic local contracts, not corpus, endpoint, or throughput qualification.
use crate::refusal::refusal;
use pcap_evidence_bgp::{
    import::context::ImportedSourceEvent, model::source::ImportContext,
    model::source::ImportedSourceEventKind,
};
use pcap_evidence_bgp::{
    import::mrt::container::{Bgp4mpPayload, MrtBatch, MrtBody, MrtLimits, MrtSource},
    rib::candidate_state::{ApplyStatus, CandidateState, Observation},
    store::mrt_blob as bgp_mrt_store,
};
use pcap_evidence_core::depth::Limits;
use pcap_evidence_core::{json::Json, sha256, ErrorCode};
use pcap_evidence_testkit::bgp::{
    self, as_path_segment, attribute, mrt, prefix, AS_PATH, AS_SEQUENCE, NEXT_HOP, ORIGIN,
};
use pcap_evidence_testkit::scratch;
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

struct Scratch(pcap_evidence_testkit::scratch::Scratch);
impl Scratch {
    fn new() -> Self {
        Self(scratch!("pcap-mrt-contract"))
    }
    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

fn limits() -> Limits {
    Limits {
        work: 128 * 1024 * 1024,
        retained_bytes: 128 * 1024 * 1024,
        output_bytes: 128 * 1024 * 1024,
        ..Limits::default()
    }
}
fn source() -> MrtSource {
    MrtSource {
        source_id: "collector-a".into(),
        checkpoint_id: "snapshot-7".into(),
    }
}
fn record(seconds: u32, kind: u16, subtype: u16, body: &[u8]) -> Vec<u8> {
    mrt::record(seconds, kind, subtype, body)
}
fn table() -> Vec<u8> {
    // Collector ID; UTF-8 view name; one IPv4, four-octet-ASN peer.
    let peer = mrt::peer_entry(mrt::PEER_AS4, [192, 0, 2, 2], &[203, 0, 113, 9], 65551);
    let body = mrt::peer_index_table([192, 0, 2, 1], b"v", &[peer]);
    record(11, mrt::TABLE_DUMP_V2, mrt::PEER_INDEX_TABLE, &body)
}
fn rib(index: usize) -> Vec<u8> {
    // ORIGIN=IGP, AS_SEQUENCE=[65551], NEXT_HOP=192.0.2.9.
    let attrs = [
        attribute(0x40, ORIGIN, &[0]),
        attribute(0x40, AS_PATH, &as_path_segment(AS_SEQUENCE, true, &[65551])),
        attribute(0x40, NEXT_HOP, &[192, 0, 2, 9]),
    ]
    .concat();
    let address = [198, 18, (index >> 8) as u8, index as u8];
    let entry = mrt::rib_entry(0, 10 + index as u32, &attrs);
    let body = mrt::rib(index as u32, &prefix(32, &address), &[entry]);
    record(12, mrt::TABLE_DUMP_V2, mrt::RIB_IPV4_UNICAST, &body)
}
fn mrt(count: usize, many_tables: bool) -> Vec<u8> {
    let mut out = table();
    for index in 0..count {
        if many_tables && index != 0 {
            out.extend(table());
        }
        out.extend(rib(index));
    }
    out
}
fn observations(count: usize, many_tables: bool) -> Vec<Observation> {
    let batch = MrtBatch::parse(&mrt(count, many_tables), source(), &MrtLimits::default()).unwrap();
    let mut out = Vec::new();
    for (index, record) in batch.records.iter().enumerate() {
        if let MrtBody::Rib(rib) = &record.body {
            for entry in 0..rib.entries.len() {
                let normalized = batch
                    .normalize_rib_entry(index, entry, &limits())
                    .unwrap()
                    .unwrap();
                out.push(Observation::from_normalized(&normalized, None, &limits()).unwrap());
            }
        }
    }
    out
}
fn build(path: &Path, bytes: &[u8], l: Limits) -> bgp_mrt_store::MrtReplayArchive {
    bgp_mrt_store::create(
        path,
        bytes,
        source(),
        4 * 1024 * 1024,
        MrtLimits::default(),
        l,
    )
    .unwrap()
}

#[test]
fn collector_batch_matches_sequential_state_byte_for_byte() {
    for many_tables in [false, true] {
        let values = observations(24, many_tables);
        let mut sequential = CandidateState::new(limits()).unwrap();
        for value in &values {
            sequential.apply(value.clone()).unwrap();
        }
        let mut batch = CandidateState::new(limits()).unwrap();
        let receipts = batch.apply_batch(values).unwrap();
        assert_eq!(batch.encode(), sequential.encode());
        assert_eq!(batch.retained_bytes(), sequential.retained_bytes());
        assert!(batch.routes().is_empty());
        assert_eq!(receipts.len(), 24);
        assert_eq!(batch.observations().len(), 24);
    }
}

#[test]
fn exact_replays_and_conflicting_identities_preserve_quarantine_semantics() {
    let original = observations(1, false).remove(0);
    let mut changed = original.normalized().clone();
    let Json::Object(fields) = &mut changed else {
        panic!("object");
    };
    // Same record identity, different content: one more issue string.
    let Some((_, Json::Array(issues))) = fields.iter_mut().find(|(key, _)| *key == "issues") else {
        panic!("issues");
    };
    issues.push("different record content".into());
    let conflict = Observation::from_normalized(&changed, None, &limits()).unwrap();
    let values = vec![original.clone(), original.clone(), conflict, original];
    let mut sequential = CandidateState::new(limits()).unwrap();
    for value in &values {
        sequential.apply(value.clone()).unwrap();
    }
    let mut batch = CandidateState::new(limits()).unwrap();
    let receipts = batch.apply_batch(values).unwrap();
    assert_eq!(batch.encode(), sequential.encode());
    assert_eq!(
        receipts
            .iter()
            .filter(|o| o.status == ApplyStatus::IdenticalReplay)
            .count(),
        2
    );
    assert_eq!(batch.observations().len(), 2);
    assert_eq!(batch.sessions().len(), 1);
    assert!(batch.sessions()[0].identity_conflict);
    assert!(batch.routes().is_empty());
}

#[test]
fn unscoped_collector_batch_does_not_invent_direction_or_endpoint_routes() {
    let mut state = CandidateState::new(limits()).unwrap();
    state.apply_batch(observations(4, false)).unwrap();
    assert!(state.routes().is_empty());
    for observation in state.observations() {
        assert_eq!(observation.source().direction, None);
        assert_eq!(observation.source().generation, Some(0));
        assert!(observation.import_boundary().is_none());
    }
    assert!(state
        .outcomes()
        .iter()
        .all(|o| o.status == ApplyStatus::MissingScope));
}

#[test]
fn legacy_imports_are_not_silently_upgraded_to_contextual_collector_snapshots() {
    let mut value = observations(1, false).remove(0).normalized().clone();
    let Json::Object(fields) = &mut value else {
        panic!("object");
    };
    fields.retain(|(key, _)| *key != "import_context");
    let legacy = Observation::from_normalized(&value, None, &limits()).unwrap();
    let mut state = CandidateState::new(limits()).unwrap();
    state.apply_batch([legacy]).unwrap();
    assert!(state.observations()[0].import_context().is_none());
    assert_eq!(state.observations()[0].source().generation, None);
    assert!(state.routes().is_empty());
}

#[test]
fn batch_budget_failures_leave_committed_state_and_diagnostics_unchanged() {
    let values = observations(4, false);
    let mut state = CandidateState::new(limits()).unwrap();
    state.apply_batch(values.clone()).unwrap();
    // The retention cap also bounds the encoded state, which it reaches first.
    for (narrow, field) in [
        (
            Limits {
                output_bytes: state.encode().len() - 1,
                ..limits()
            },
            "report_bytes",
        ),
        (
            Limits {
                retained_bytes: state.retained_bytes() - 1,
                ..limits()
            },
            "report_bytes",
        ),
        (
            Limits {
                elements: 3,
                ..limits()
            },
            "bgp_state_batch",
        ),
        (
            Limits {
                spans: 3,
                ..limits()
            },
            "bgp_state_retention",
        ),
        (
            Limits {
                work: 1,
                ..limits()
            },
            "bgp_state_work",
        ),
    ] {
        let mut bounded = CandidateState::new(narrow).unwrap();
        let before = bounded.encode().to_owned();
        let work = bounded.last_work();
        assert_eq!(
            refusal(bounded.apply_batch(values.clone())),
            (ErrorCode::LimitExceeded, field)
        );
        assert_eq!(bounded.encode(), before);
        assert_eq!(bounded.last_work(), work);
    }
    let mut empty = CandidateState::new(limits()).unwrap();
    assert!(empty.apply_batch(std::iter::empty()).unwrap().is_empty());
    assert_eq!(empty.last_work(), 0);
}

#[test]
fn deterministic_logical_work_grows_near_linearly_without_timing_claims() {
    let run = |count| {
        let mut state = CandidateState::new(limits()).unwrap();
        state.apply_batch(observations(count, true)).unwrap();
        state
    };
    let small = run(64);
    let large = run(128);
    assert_eq!(
        (small.observations().len(), large.observations().len()),
        (64, 128)
    );
    assert!(large.last_work() > small.last_work());
    assert!(large.last_work() < small.last_work() * 3);
    assert!(large.retained_bytes() < small.retained_bytes() * 3);
    let repeated = run(128);
    assert_eq!(large.last_work(), repeated.last_work());
    assert_eq!(large.encode(), repeated.encode());
}

#[test]
fn many_table_store_replays_with_distinct_bindings_and_exact_v3_json() {
    let temp = Scratch::new();
    let raw = mrt(24, true);
    let archive = build(&temp.file("source.mrt-store"), &raw, limits());
    assert_eq!(archive.candidates.len(), 24);
    let sessions: std::collections::BTreeSet<_> =
        archive.candidates.iter().map(|c| &c.session).collect();
    assert_eq!(sessions.len(), 24);
    let replayed = bgp_mrt_store::replay(
        &temp.file("source.mrt-store"),
        4 * 1024 * 1024,
        MrtLimits::default(),
        limits(),
    )
    .unwrap();
    let created_state = archive.state.encode().as_bytes();
    let replayed_state = replayed.state.encode().as_bytes();
    if created_state != replayed_state {
        let offset = created_state
            .iter()
            .zip(replayed_state)
            .position(|(created, replayed)| created != replayed)
            .unwrap_or(created_state.len().min(replayed_state.len()));
        let start = offset.saturating_sub(48);
        let created_end = (offset + 96).min(created_state.len());
        let replayed_end = (offset + 96).min(replayed_state.len());
        panic!(
            "created/replayed state differs at byte {offset} (lengths {} and {}): created={:?}; replayed={:?}",
            created_state.len(),
            replayed_state.len(),
            &created_state[start..created_end],
            &replayed_state[start..replayed_end],
        );
    }
    let legacy = archive
        .json()
        .encode_bounded(limits().output_bytes)
        .unwrap();
    assert_eq!(archive.encode_bounded(legacy.len()).unwrap(), legacy);
    assert_eq!(
        archive.encoded_len_bounded(legacy.len()).unwrap(),
        legacy.len()
    );
    assert_eq!(
        refusal(archive.encoded_len_bounded(legacy.len() - 1)),
        (ErrorCode::LimitExceeded, "report_bytes")
    );
    let mut line = Vec::new();
    assert_eq!(
        archive
            .write_bounded_line(&mut line, legacy.len() + 1)
            .unwrap(),
        legacy.len() + 1
    );
    assert_eq!(line, format!("{legacy}\n").as_bytes());
    let mut untouched = Vec::new();
    assert_eq!(
        refusal(archive.write_bounded_line(&mut untouched, legacy.len())),
        (ErrorCode::LimitExceeded, "report_bytes")
    );
    assert!(untouched.is_empty());
}

#[test]
fn session_query_preserves_schema_and_preflights_before_writing() {
    let temp = Scratch::new();
    let archive = build(&temp.file("store"), &mrt(3, false), limits());
    let id = archive.candidates[0].session.clone();
    let expected = Json::object([
        (
            "schema",
            "pcap-evidence.bgp.imported-session-query.v5".into(),
        ),
        ("session", id.clone().into()),
        (
            "observations",
            archive
                .observations_for_candidates(&archive.session_candidates(&id))
                .unwrap(),
        ),
        (
            "candidates",
            Json::array(
                archive
                    .session_candidates(&id)
                    .into_iter()
                    .map(|c| c.json()),
            ),
        ),
        ("bgp4mp_candidates", Json::array([])),
        ("bgp4mp_events", Json::array([])),
        ("endpoint_state_claimed", false.into()),
        ("bgp4mp_adj_rib_in", archive.bgp4mp_rib_json(Some(&id))),
    ])
    .encode_bounded_line(limits().output_bytes)
    .unwrap();
    let mut bytes = Vec::new();
    archive
        .write_session_query_bounded_line(&id, &mut bytes, expected.len())
        .unwrap();
    assert_eq!(bytes, expected.as_bytes());
    for (session, limit, expected) in [
        (
            id.as_str(),
            expected.len() - 1,
            (ErrorCode::LimitExceeded, "report_bytes"),
        ),
        (
            "absent",
            expected.len(),
            (ErrorCode::InvalidIndex, "bgp_session"),
        ),
    ] {
        let mut out = Vec::new();
        assert_eq!(
            refusal(archive.write_session_query_bounded_line(session, &mut out, limit)),
            expected
        );
        assert!(out.is_empty());
    }
}

#[test]
fn v1_sealed_bytes_remain_exact_and_disk_rejection_leaves_no_destination() {
    let temp = Scratch::new();
    let raw = mrt(2, false);
    let archive = build(&temp.file("accepted"), &raw, limits());
    let labels = source();
    let mut expected = b"PCBMRT01".to_vec();
    expected.extend_from_slice(&1u16.to_le_bytes());
    for label in [&labels.source_id, &labels.checkpoint_id] {
        expected.extend_from_slice(&(label.len() as u32).to_le_bytes());
        expected.extend_from_slice(label.as_bytes());
    }
    expected.extend_from_slice(&(raw.len() as u64).to_le_bytes());
    expected.extend_from_slice(&sha256::digest(&raw));
    expected.extend_from_slice(&raw);
    let mut seal = sha256::Sha256::new();
    seal.update(b"pcap-evidence/bgp-mrt-source-store/v1\0");
    seal.update(&expected);
    expected.extend_from_slice(&seal.finalize());
    assert_eq!(fs::read(temp.file("accepted")).unwrap(), expected);
    assert_eq!(archive.receipt.source_bytes as usize, raw.len());
    assert_eq!(
        refusal(bgp_mrt_store::create(
            &temp.file("too-small"),
            &raw,
            labels,
            expected.len() as u64 - 1,
            MrtLimits::default(),
            limits()
        )),
        (ErrorCode::LimitExceeded, "bgp_mrt_store_disk")
    );
    assert!(!temp.file("too-small").exists());
}

// Independent logical inventory: fixed context/range units are the public
// imported-carrier contract, not allocator estimates or producer charge calls.
fn imported_context_units(context: &ImportContext) -> usize {
    1024 + [
        Some(context.source_id.as_str()),
        Some(context.source_schema.as_str()),
        context.source_version.as_deref(),
        context.clock.clock_id.as_deref(),
        context.batch.batch_id.as_deref(),
        context.batch.sha256.as_deref(),
        Some(context.checkpoint_id.as_str()),
        Some(context.session.as_str()),
        context.peer.as_deref(),
        context.local.as_deref(),
    ]
    .into_iter()
    .flatten()
    .map(str::len)
    .sum::<usize>()
        + context
            .provenance
            .iter()
            .map(|range| 128 + range.sha256.as_ref().map_or(0, String::len))
            .sum::<usize>()
}

fn json_allocation_units(value: &Json) -> usize {
    fn heap(value: &Json) -> usize {
        match value {
            Json::String(text) => text.capacity(),
            Json::Array(items) => {
                items.capacity() * std::mem::size_of::<Json>()
                    + items.iter().map(heap).sum::<usize>()
            }
            Json::Object(fields) => {
                fields.capacity() * std::mem::size_of::<(&str, Json)>()
                    + fields.iter().map(|(_, value)| heap(value)).sum::<usize>()
            }
            Json::Null | Json::Bool(_) | Json::Number(_) => 0,
        }
    }
    std::mem::size_of::<Json>() + heap(value)
}

// Reconstruct this fixture's source witness from its literal wire contract.
// The charge is for the original reference before clone: cloned String/Vec
// capacities can be smaller, so measuring an archived clone is insufficient.
fn table_fixture_reference(record_index: usize, rib_index: usize, raw: &[u8]) -> Json {
    let peer_index = record_index % 2 == 0;
    let offset = if peer_index {
        rib_index * 85
    } else {
        rib_index * 85 + 34
    };
    let length = if peer_index { 22 } else { 39 };
    let record_bytes = &raw[offset..offset + 12 + length];
    let body = if peer_index {
        Json::object([
            ("kind", "peer_index".into()),
            ("peers", 1usize.to_string().into()),
        ])
    } else {
        Json::object([
            ("kind", "rib".into()),
            ("sequence", Json::from(u32::try_from(rib_index).unwrap())),
            (
                "prefix",
                Json::object([
                    ("afi", 1u16.into()),
                    ("safi", 1u8.into()),
                    ("length", 32u8.into()),
                    (
                        "address",
                        std::net::Ipv4Addr::new(198, 18, 0, rib_index as u8)
                            .to_string()
                            .into(),
                    ),
                ]),
            ),
            ("entries", 1usize.to_string().into()),
            (
                "peer_table_offset",
                ((rib_index * 85) as u64).to_string().into(),
            ),
        ])
    };
    Json::object([
        ("schema", "pcap-evidence.bgp.mrt-record-summary.v1".into()),
        ("offset", (offset as u64).to_string().into()),
        ("length", Json::from(u32::try_from(length).unwrap())),
        ("record_type", 13u16.into()),
        ("subtype", (if peer_index { 1u16 } else { 2u16 }).into()),
        ("seconds", (if peer_index { 11u32 } else { 12u32 }).into()),
        ("microseconds", Json::Null),
        ("sha256", sha256::hex(&sha256::digest(record_bytes)).into()),
        ("body", body),
    ])
}

fn source_event_units(event: &ImportedSourceEvent, original_reference: &Json) -> usize {
    std::mem::size_of::<ImportedSourceEvent>()
        + json_allocation_units(original_reference)
        + event.source_id.len()
        + event.checkpoint_id.len()
        + event
            .native_continuity
            .iter()
            .map(|e| {
                std::mem::size_of_val(e)
                    + e.scope.source.source_id.len()
                    + e.scope.source.partition_id.len()
                    + e.scope.session.len()
                    + e.scope.peer.as_ref().map_or(0, String::len)
                    + e.record_id.len()
                    + e.reason.len()
            })
            .sum::<usize>()
        + event.context.as_ref().map_or(0, imported_context_units)
        + event
            .continuity_cuts
            .iter()
            .map(|cut| {
                imported_context_units(&cut.context) + cut.record_id.len() + cut.reason.len()
            })
            .sum::<usize>()
}

#[test]
fn output_and_combined_retention_failures_precede_destination_creation() {
    let temp = Scratch::new();
    let raw = mrt(4, true);
    assert_eq!(raw.len(), 4 * (34 + 51));
    let archive = build(&temp.file("reference"), &raw, limits());
    let output_size = archive.encoded_len_bounded(limits().output_bytes).unwrap();
    assert_eq!(output_size, archive.json().encode().len());
    // The fixture has eight containers and four bound observations. All other
    // variable retained archive members are explicitly inventoried below.
    assert_eq!(archive.batch().records.len(), 8);
    assert_eq!(archive.state.observations().len(), 4);
    assert_eq!(archive.candidates.len(), 4);
    assert!(archive.bgp4mp_candidates.is_empty());
    assert!(archive.bgp4mp_events.is_empty());
    assert_eq!(archive.bgp4mp_messages, 0);
    assert_eq!(archive.bgp4mp_state_changes, 0);
    assert_eq!(archive.opaque_records, 0);
    assert_eq!(archive.unsupported_rib_entries, 0);
    assert_eq!(archive.peer_relationship, None);
    assert_eq!(archive.source_events.len(), 12);
    assert_eq!(
        archive
            .source_events
            .iter()
            .filter(|event| event.context.is_some())
            .count(),
        4
    );
    let source_units = archive
        .source_events
        .iter()
        .map(|event| {
            let record_index = event.source_record_index;
            assert!(record_index < 8);
            assert!(event.continuity_cuts.is_empty());
            let peer_index = record_index % 2 == 0;
            assert_eq!(
                event.kind,
                if peer_index {
                    ImportedSourceEventKind::SessionMetadata
                } else {
                    ImportedSourceEventKind::Update
                }
            );
            if let Some(observation_index) = event.observation_index {
                assert!(!peer_index);
                assert_eq!(observation_index, record_index / 2);
                assert_eq!(
                    event.context.as_ref(),
                    archive.state.observations()[observation_index].import_context()
                );
            } else {
                assert!(event.context.is_none());
            }
            let reference = table_fixture_reference(record_index, record_index / 2, &raw);
            assert_eq!(event.reference, reference);
            source_event_units(event, &reference)
        })
        .sum::<usize>();
    let old_piecemeal = archive.state.retained_bytes()
        + archive.bgp4mp_rib.retained_bytes()
        + archive.batch().retained_bytes
        + archive
            .candidates
            .iter()
            .map(|c| c.json().encode().len())
            .sum::<usize>()
        + archive
            .bgp4mp_candidates
            .iter()
            .map(|c| c.json().encode().len())
            .sum::<usize>()
        + archive
            .bgp4mp_events
            .iter()
            .map(|e| e.json())
            .map(|event| event.encode().len())
            .sum::<usize>();
    // Unsupported evidence is an empty JSON array for this wholly normalized
    // TDv2 fixture and contributes no additional retained projection units.
    let Json::Object(fields) = archive.json() else {
        panic!("archive object required")
    };
    assert_eq!(
        fields
            .iter()
            .find(|(key, _)| *key == "unsupported_rib_entry_evidence")
            .unwrap()
            .1,
        Json::Array(Vec::new())
    );
    let final_retained_floor = old_piecemeal + source_units;
    // Pre-reduction peak keeps the normalized observations and parsed batch,
    // alongside the same source references. There are no BGP4MP sessions/cuts
    // in this fixture; their transient charge is zero. It is a separate cap
    // obligation, never padding added to the final archive floor.
    let observation_units = observations(4, true)
        .iter()
        .map(|observation| {
            std::mem::size_of::<Observation>()
                + json_allocation_units(observation.normalized())
                + observation
                    .import_context()
                    .map_or(0, imported_context_units)
        })
        .sum::<usize>();
    let precopy_peak = archive.batch().retained_bytes
        + archive.bgp4mp_rib.retained_bytes()
        + source_units
        + observation_units;
    assert!(
        precopy_peak > final_retained_floor,
        "fixture must isolate transient peak {precopy_peak} from final floor {final_retained_floor}"
    );
    // The shared cap must admit both inventories; exact final-only retention
    // is insufficient for this fixture. No producer charge/helper supplies
    // either independent inventory or their maximum.
    let retained = final_retained_floor.max(precopy_peak);
    for (name, l, field) in [
        (
            "output",
            Limits {
                output_bytes: output_size - 1,
                ..limits()
            },
            "report_bytes",
        ),
        (
            "retention",
            Limits {
                retained_bytes: retained - 1,
                ..limits()
            },
            "bgp_mrt_source_events",
        ),
        (
            "final-only",
            Limits {
                retained_bytes: final_retained_floor,
                ..limits()
            },
            "bgp_mrt_source_events",
        ),
        (
            "old-piecemeal",
            Limits {
                retained_bytes: old_piecemeal,
                ..limits()
            },
            "bgp_mrt_source_events",
        ),
    ] {
        assert_eq!(
            refusal(bgp_mrt_store::create(
                &temp.file(name),
                &raw,
                source(),
                4 * 1024 * 1024,
                MrtLimits::default(),
                l
            )),
            (ErrorCode::LimitExceeded, field)
        );
        assert!(!temp.file(name).exists());
    }
    let exact_limits = Limits {
        retained_bytes: retained,
        output_bytes: output_size,
        ..limits()
    };
    let exact = build(&temp.file("exact-retention"), &raw, exact_limits.clone());
    let replayed = bgp_mrt_store::replay(
        &temp.file("exact-retention"),
        4 * 1024 * 1024,
        MrtLimits::default(),
        exact_limits,
    )
    .unwrap();
    assert_eq!(exact.json(), archive.json());
    assert_eq!(replayed.json(), archive.json());
    // Legacy archive JSON omits the additive typed carriers; verify their
    // complete source bindings separately through exact-cap create and replay.
    for result in [&exact, &replayed] {
        assert_eq!(result.source_events.len(), archive.source_events.len());
        for (actual, expected) in result.source_events.iter().zip(&archive.source_events) {
            assert_eq!(actual.source_record_index, expected.source_record_index);
            assert_eq!(actual.observation_index, expected.observation_index);
            assert_eq!(actual.kind, expected.kind);
            assert_eq!(actual.source_id, expected.source_id);
            assert_eq!(actual.checkpoint_id, expected.checkpoint_id);
            assert_eq!(actual.native_continuity, expected.native_continuity);
            assert_eq!(actual.context, expected.context);
            assert_eq!(actual.continuity_cuts, expected.continuity_cuts);
            assert_eq!(actual.reference, expected.reference);
        }
    }
    for (l, field) in [
        (
            Limits {
                retained_bytes: final_retained_floor,
                ..limits()
            },
            "bgp_mrt_source_events",
        ),
        (
            Limits {
                retained_bytes: retained - 1,
                ..limits()
            },
            "bgp_mrt_source_events",
        ),
        (
            Limits {
                output_bytes: output_size - 1,
                ..limits()
            },
            "report_bytes",
        ),
    ] {
        assert_eq!(
            refusal(bgp_mrt_store::replay(
                &temp.file("exact-retention"),
                4 * 1024 * 1024,
                MrtLimits::default(),
                l
            )),
            (ErrorCode::LimitExceeded, field)
        );
    }
}

#[test]
fn no_overwrite_and_source_admission_are_preserved() {
    let temp = Scratch::new();
    let raw = mrt(1, false);
    fs::write(temp.file("occupied"), b"owner-data").unwrap();
    assert_eq!(
        refusal(bgp_mrt_store::create(
            &temp.file("occupied"),
            &raw,
            source(),
            4 * 1024 * 1024,
            MrtLimits::default(),
            limits()
        )),
        (ErrorCode::Io, "io")
    );
    assert_eq!(fs::read(temp.file("occupied")).unwrap(), b"owner-data");
    fs::write(temp.file("source"), &raw).unwrap();
    assert_eq!(
        bgp_mrt_store::read_source(&temp.file("source"), raw.len() as u64).unwrap(),
        raw
    );
    assert_eq!(
        refusal(bgp_mrt_store::read_source(
            &temp.file("source"),
            raw.len() as u64 - 1
        )),
        (ErrorCode::LimitExceeded, "bgp_mrt_input")
    );
    let sparse = fs::File::create(temp.file("oversized-store")).unwrap();
    sparse.set_len(2 * 1024 * 1024).unwrap();
    assert_eq!(
        refusal(bgp_mrt_store::replay(
            &temp.file("oversized-store"),
            8 * 1024 * 1024,
            MrtLimits::default(),
            limits()
        )),
        (ErrorCode::LimitExceeded, "bgp_mrt_store_disk")
    );
}

struct FailWriter;
impl Write for FailWriter {
    fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
        Err(io::Error::from(io::ErrorKind::BrokenPipe))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
#[test]
fn output_io_errors_are_not_reported_as_success() {
    let temp = Scratch::new();
    let archive = build(&temp.file("store"), &mrt(1, false), limits());
    assert_eq!(
        refusal(archive.write_bounded_line(&mut FailWriter, limits().output_bytes)),
        (ErrorCode::Io, "io")
    );
}

fn bgp4mp(subtype: u16, extended: bool, ipv6: bool) -> Vec<u8> {
    let four = matches!(subtype, 4 | 7 | 9 | 11);
    let header = if ipv6 {
        let mut peer = [0; 16];
        peer[..4].copy_from_slice(&[0x20, 1, 0x0d, 0xb8]);
        let mut local = peer;
        peer[15] = 1;
        local[15] = 2;
        mrt::Bgp4mp::ipv6(65001, 65002, peer, local)
    } else {
        mrt::Bgp4mp::ipv4(65001, 65002, [203, 0, 113, 9], [192, 0, 2, 1])
    };
    let header = if four {
        mrt::Bgp4mp {
            peer_as: 65551,
            local_as: 65552,
            ..header.as4()
        }
    } else {
        header
    };
    let body = header.interface(2).message(&bgp::keepalive());
    if extended {
        mrt::record_et(21, 123_456, mrt::BGP4MP_ET, subtype, &body)
    } else {
        record(21, mrt::BGP4MP, subtype, &body)
    }
}

#[test]
fn source_ranges_cover_all_message_subtypes_et_and_address_families() {
    for subtype in [1, 4, 6, 7, 8, 9, 10, 11] {
        for extended in [false, true] {
            for ipv6 in [false, true] {
                let leading = record(1, 99, 0, &[7, 8]);
                let raw = [leading.clone(), bgp4mp(subtype, extended, ipv6)].concat();
                let batch = MrtBatch::parse(&raw, source(), &MrtLimits::default()).unwrap();
                assert!(batch.bgp4mp_message_source_range(0).unwrap().is_none());
                let span = batch.bgp4mp_message_source_range(1).unwrap().unwrap();
                assert_eq!(
                    batch
                        .verified_bgp4mp_message_source_range(1, &raw)
                        .unwrap()
                        .unwrap(),
                    span
                );
                let asn_bytes = if matches!(subtype, 4 | 7 | 9 | 11) {
                    8
                } else {
                    4
                };
                let expected_start = leading.len()
                    + 12
                    + usize::from(extended) * 4
                    + asn_bytes
                    + 4
                    + if ipv6 { 32 } else { 8 };
                assert_eq!(span.start as usize, expected_start);
                assert_eq!(span.end - span.start, 19);
                let slice = &raw[span.start as usize..span.end as usize];
                assert_eq!(span.sha256.unwrap(), sha256::hex(&sha256::digest(slice)));
                let MrtBody::Bgp4mp(message) = &batch.records[1].body else {
                    panic!("BGP4MP");
                };
                let Bgp4mpPayload::Message(bytes) = &message.payload else {
                    panic!("message");
                };
                assert_eq!(slice, bytes);
                assert!(!batch.source_authenticated);
            }
        }
    }
}

#[test]
fn inconsistent_message_metadata_and_ranges_fail_closed() {
    let batch = MrtBatch::parse(&bgp4mp(4, false, false), source(), &MrtLimits::default()).unwrap();
    let mut changed = batch.clone();
    changed.records[0].length += 1;
    assert_eq!(
        refusal(changed.bgp4mp_message_source_range(0)),
        (ErrorCode::ProtocolFraming, "mrt_message_range")
    );
    let mut changed = batch.clone();
    changed.records[0].offset = u64::MAX;
    assert_eq!(
        refusal(changed.bgp4mp_message_source_range(0)),
        (ErrorCode::LimitExceeded, "mrt_message_range")
    );
    let mut changed = batch.clone();
    changed.records[0].time.microseconds = Some(0);
    assert_eq!(
        refusal(changed.bgp4mp_message_source_range(0)),
        (ErrorCode::ProtocolFraming, "mrt_message_range")
    );
    let mut changed = batch.clone();
    changed.byte_length -= 1;
    assert_eq!(
        refusal(changed.bgp4mp_message_source_range(0)),
        (ErrorCode::LimitExceeded, "mrt_message_range")
    );
    let mut changed = batch.clone();
    let MrtBody::Bgp4mp(message) = &mut changed.records[0].body else {
        panic!("BGP4MP");
    };
    message.asn_width = 2;
    assert_eq!(
        refusal(changed.bgp4mp_message_source_range(0)),
        (ErrorCode::ProtocolFraming, "mrt_message_range")
    );
    let mut changed = batch;
    let MrtBody::Bgp4mp(message) = &mut changed.records[0].body else {
        panic!("BGP4MP");
    };
    let Bgp4mpPayload::Message(bytes) = &mut message.payload else {
        panic!("message");
    };
    bytes.pop();
    assert_eq!(
        refusal(changed.bgp4mp_message_source_range(0)),
        (ErrorCode::ProtocolFraming, "mrt_message_range")
    );
}

#[test]
fn unsupported_attributes_and_bgp4mp_remain_distinct_non_authoritative_evidence() {
    let temp = Scratch::new();
    let mut raw = mrt(1, false);
    let code = raw.len() - 6;
    assert_eq!(raw[code], 3); // NEXT_HOP type octet, not a length or data byte.
    raw[code] = 99;
    raw.extend(bgp4mp(4, false, false));
    raw.extend(record(30, 99, 1, &[1, 2, 3]));
    let archive = build(&temp.file("unsupported"), &raw, limits());
    assert_eq!(archive.unsupported_rib_entries, 1);
    assert_eq!(archive.bgp4mp_messages, 1);
    assert_eq!(archive.opaque_records, 1);
    assert!(archive.candidates.is_empty());
    assert!(archive.state.observations().is_empty());
    assert!(archive.state.routes().is_empty());
    assert_eq!(
        archive.encode_bounded(limits().output_bytes).unwrap(),
        archive.json().encode()
    );
}

fn cli(args: &[&std::ffi::OsStr]) -> pcap_evidence_testkit::cli::Run {
    pcap_evidence_testkit::cli::run(env!("CARGO_BIN_EXE_pcap-depth"), args)
}

#[test]
fn fresh_cli_import_state_query_export_and_failed_publication_contracts() {
    let temp = Scratch::new();
    let input = temp.file("source.mrt");
    let workspace = temp.file("workspace");
    let raw = mrt(3, false);
    fs::write(&input, &raw).unwrap();
    let imported = cli(&[
        "bgp".as_ref(),
        "import-mrt".as_ref(),
        input.as_os_str(),
        "--workspace".as_ref(),
        workspace.as_os_str(),
        "--source-id".as_ref(),
        "collector-a".as_ref(),
        "--checkpoint".as_ref(),
        "snapshot-7".as_ref(),
        "--max-mrt-bytes".as_ref(),
        "1048576".as_ref(),
    ]);
    assert!(
        imported.success(),
        "{}",
        String::from_utf8_lossy(&imported.stderr)
    );
    let store = workspace.join("bgp.mrt");
    assert!(store.is_file());
    assert!(workspace.join("receipt.json").is_file());
    let archive =
        bgp_mrt_store::replay(&store, 4 * 1024 * 1024, MrtLimits::default(), limits()).unwrap();
    for command in ["state", "replay", "query", "export"] {
        let output = temp.file(&format!("{command}.json"));
        let mut args = vec![
            "bgp".as_ref(),
            command.as_ref(),
            store.as_os_str(),
            "--output".as_ref(),
            output.as_os_str(),
        ];
        if command == "query" {
            args.extend([
                std::ffi::OsStr::new("--session"),
                std::ffi::OsStr::new("mrt:0:0"),
            ]);
        }
        let result = cli(&args);
        assert!(
            result.success(),
            "{command}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        let actual = fs::read(&output).unwrap();
        if matches!(command, "state" | "replay") {
            assert_eq!(actual, format!("{}\n", archive.json().encode()).as_bytes());
        } else if command == "query" {
            let mut expected = Vec::new();
            archive
                .write_session_query_bounded_line("mrt:0:0", &mut expected, limits().output_bytes)
                .unwrap();
            assert_eq!(actual, expected);
        } else {
            let actual = String::from_utf8(actual).unwrap();
            assert!(actual
                .lines()
                .next()
                .unwrap()
                .contains("pcap-evidence.bgp.export-header.v4"));
            assert_eq!(
                actual.lines().nth(1),
                Some(archive.bgp4mp_rib_json(None).encode().as_str())
            );
            assert_eq!(
                actual.lines().count(),
                2 + archive.batch().records.len()
                    + archive.state.observations().len()
                    + archive.candidates.len()
            );
        }
    }
    let failed_output = temp.file("quota-failure.json");
    let result = cli(&[
        "bgp".as_ref(),
        "state".as_ref(),
        store.as_os_str(),
        "--output".as_ref(),
        failed_output.as_os_str(),
        "--max-output-bytes".as_ref(),
        "1".as_ref(),
    ]);
    assert!(!result.success());
    assert!(!failed_output.exists());
    let occupied = temp.file("occupied.json");
    fs::write(&occupied, b"do-not-replace").unwrap();
    let result = cli(&[
        "bgp".as_ref(),
        "state".as_ref(),
        store.as_os_str(),
        "--output".as_ref(),
        occupied.as_os_str(),
    ]);
    assert!(!result.success());
    assert_eq!(fs::read(&occupied).unwrap(), b"do-not-replace");
}

#[test]
fn rust_wire_fixture_matches_independent_python_oracle() {
    let raw = mrt(1, false);
    assert_eq!(raw.len(), 85);
    assert_eq!(
        sha256::hex(&sha256::digest(&raw)),
        "61c2248cd8ebe37435b950981f06b50c36781666c24e0b240638d39a710d29f3"
    );
}

#[test]
fn mixed_batch_receipts_use_final_conflict_classification_but_keep_replay_status() {
    let original = observations(1, false).remove(0);
    let mut changed = original.normalized().clone();
    let Json::Object(fields) = &mut changed else {
        panic!("object");
    };
    // Same record identity, different content: one more issue string.
    let Some((_, Json::Array(issues))) = fields.iter_mut().find(|(key, _)| *key == "issues") else {
        panic!("issues");
    };
    issues.push("conflicting content".into());
    let conflict = Observation::from_normalized(&changed, None, &limits()).unwrap();
    let mut legacy = observations(2, false).remove(1).normalized().clone();
    let Json::Object(fields) = &mut legacy else {
        panic!("object");
    };
    fields.retain(|(key, _)| *key != "import_context");
    let legacy = Observation::from_normalized(&legacy, None, &limits()).unwrap();
    let mut state = CandidateState::new(limits()).unwrap();
    let receipts = state
        .apply_batch([original.clone(), original, conflict, legacy])
        .unwrap();
    assert_eq!(receipts[0].status, ApplyStatus::RecordIdentityConflict);
    assert_eq!(receipts[1].status, ApplyStatus::IdenticalReplay);
    assert_eq!(receipts[2].status, ApplyStatus::RecordIdentityConflict);
    for (index, receipt) in receipts.iter().enumerate() {
        if index != 1 {
            assert_eq!(receipt, &state.outcomes()[receipt.observation]);
        }
    }
}

#[test]
fn compact_candidate_references_reject_wrong_digest_route_and_source_bindings() {
    let temp = Scratch::new();
    let archive = build(&temp.file("references"), &mrt(2, false), limits());
    let good = archive.candidates[0].clone();
    assert!(archive.candidate_observation(&good).is_ok());
    let mut mutants = Vec::new();
    let mut bad = good.clone();
    bad.observation_index = usize::MAX;
    mutants.push((bad, "bgp_mrt_observation_ref"));
    let mut bad = good.clone();
    bad.observation_index = 1;
    mutants.push((bad, "bgp_mrt_candidate_binding"));
    let mut bad = good.clone();
    bad.route_index = usize::MAX;
    mutants.push((bad, "bgp_mrt_route_ref"));
    let mut bad = good.clone();
    bad.record_index = 0;
    mutants.push((bad, "bgp_mrt_record_ref"));
    let mut bad = good.clone();
    bad.entry_index = usize::MAX;
    mutants.push((bad, "bgp_mrt_entry_ref"));
    let mut bad = good.clone();
    bad.observation_sha256[0] ^= 1;
    mutants.push((bad, "bgp_mrt_candidate_binding"));
    let mut bad = good.clone();
    bad.source_id = "foreign".into();
    mutants.push((bad, "bgp_mrt_candidate_binding"));
    let mut bad = good.clone();
    bad.checkpoint_id = "foreign".into();
    mutants.push((bad, "bgp_mrt_candidate_binding"));
    let mut bad = good.clone();
    bad.record_id = "foreign".into();
    mutants.push((bad, "bgp_mrt_candidate_binding"));
    let mut bad = good.clone();
    bad.session = "foreign".into();
    mutants.push((bad, "bgp_mrt_candidate_binding"));
    let mut bad = good.clone();
    bad.peer = Some("foreign".into());
    mutants.push((bad, "bgp_mrt_candidate_binding"));
    let mut bad = good.clone();
    bad.observed_at_ns = None;
    mutants.push((bad, "bgp_mrt_candidate_binding"));
    let mut bad = good.clone();
    bad.prefix.address = "203.0.113.0".into();
    mutants.push((bad, "bgp_mrt_candidate_binding"));
    let mut bad = good;
    bad.ambiguous_attributes = !bad.ambiguous_attributes;
    mutants.push((bad, "bgp_mrt_candidate_binding"));
    for (bad, field) in mutants {
        assert_eq!(
            refusal(archive.candidate_observation(&bad)),
            (ErrorCode::ProtocolFraming, field)
        );
    }
}

#[test]
fn duplicate_indices_cannot_hide_an_invalid_second_candidate() {
    let temp = Scratch::new();
    let archive = build(&temp.file("duplicates"), &mrt(1, false), limits());
    let good = &archive.candidates[0];
    let mut bad = good.clone();
    bad.observation_sha256[0] ^= 1;
    assert_eq!(
        refusal(archive.observations_for_candidates(&[good, &bad])),
        (ErrorCode::ProtocolFraming, "bgp_mrt_candidate_binding")
    );
    let deduplicated = archive.observations_for_candidates(&[good, good]).unwrap();
    let Json::Array(items) = deduplicated else {
        panic!("array");
    };
    assert_eq!(items.len(), 1);
}

#[test]
fn foreign_archive_candidates_do_not_resolve_by_coincident_numeric_index() {
    let temp = Scratch::new();
    let a = build(&temp.file("archive-a"), &mrt(1, false), limits());
    let b = build(&temp.file("archive-b"), &mrt(2, false), limits());
    assert_eq!(
        a.candidates[0].observation_index,
        b.candidates[0].observation_index
    );
    assert_eq!(
        refusal(a.candidate_observation(&b.candidates[0])),
        (ErrorCode::ProtocolFraming, "bgp_mrt_candidate_binding")
    );
    assert_eq!(
        refusal(b.candidate_observation(&a.candidates[0])),
        (ErrorCode::ProtocolFraming, "bgp_mrt_candidate_binding")
    );
}

#[test]
fn original_byte_verification_rejects_mutated_source_record_or_payload() {
    let source_bytes = bgp4mp(4, true, false);
    let batch = MrtBatch::parse(&source_bytes, source(), &MrtLimits::default()).unwrap();
    assert!(batch
        .verified_bgp4mp_message_source_range(0, &source_bytes)
        .unwrap()
        .is_some());
    let mut bytes = source_bytes.clone();
    bytes[0] ^= 1;
    assert_eq!(
        refusal(batch.verified_bgp4mp_message_source_range(0, &bytes)),
        (ErrorCode::ProtocolFraming, "mrt_message_source")
    );
    assert_eq!(
        refusal(
            batch.verified_bgp4mp_message_source_range(0, &source_bytes[..source_bytes.len() - 1])
        ),
        (ErrorCode::LimitExceeded, "mrt_message_source")
    );
    let mut changed = batch.clone();
    changed.records[0].sha256 = "00".repeat(32);
    assert_eq!(
        refusal(changed.verified_bgp4mp_message_source_range(0, &source_bytes)),
        (ErrorCode::ProtocolFraming, "mrt_message_source")
    );
    let mut changed = batch.clone();
    changed.records[0].time.seconds += 1;
    assert_eq!(
        refusal(changed.verified_bgp4mp_message_source_range(0, &source_bytes)),
        (ErrorCode::ProtocolFraming, "mrt_message_source")
    );
    let mut changed = batch.clone();
    changed.records[0].body = MrtBody::Opaque {
        reason: "fixture",
        bytes: Vec::new(),
    };
    assert_eq!(
        refusal(changed.verified_bgp4mp_message_source_range(0, &source_bytes)),
        (ErrorCode::ProtocolFraming, "mrt_message_source")
    );
    let mut changed = batch;
    let MrtBody::Bgp4mp(message) = &mut changed.records[0].body else {
        panic!("BGP4MP");
    };
    let Bgp4mpPayload::Message(bytes) = &mut message.payload else {
        panic!("message");
    };
    bytes[18] = 2; // Same frame size; exact payload verification must still fail.
    assert_eq!(
        refusal(changed.verified_bgp4mp_message_source_range(0, &source_bytes)),
        (ErrorCode::ProtocolFraming, "mrt_message_source")
    );
}

#[test]
fn invalid_projection_references_fail_before_writing_any_output() {
    let temp = Scratch::new();
    let mut archive = build(&temp.file("invalid-projection"), &mrt(2, false), limits());
    let session = archive.candidates[0].session.clone();
    archive.candidates[1].observation_sha256[0] ^= 1;
    let mut bytes = Vec::new();
    assert_eq!(
        refusal(archive.write_bounded_line(&mut bytes, limits().output_bytes)),
        (ErrorCode::ProtocolFraming, "bgp_mrt_candidate_binding")
    );
    assert!(bytes.is_empty());
    assert_eq!(
        refusal(archive.write_session_query_bounded_line(
            &session,
            &mut bytes,
            limits().output_bytes
        )),
        (ErrorCode::ProtocolFraming, "bgp_mrt_candidate_binding")
    );
    assert!(bytes.is_empty());
}
