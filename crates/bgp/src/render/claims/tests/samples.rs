//! Sample outputs for the object kinds the golden cases do not render: an
//! UPDATE decoded before any OPEN, a captured session query, MRT with a
//! TABLE_DUMP_V2 RIB and a ROUTE-REFRESH, BMP with a peer down, the MRT
//! stream's record events, the feed replay's receipts, three persisted
//! projections rendered on their own and the depth sink's pipeline receipts.
use crate::analysis::association::{Coverage, RouteContext};
use crate::analysis::replay::{Completion, FeedEnvelope, FeedRecord, FeedReplay};
use crate::budget::Profile;
use crate::import::bmp::container::BmpSource;
use crate::import::mrt::container::MrtSource;
use crate::model::source::{
    ClockPolicy, ImportContext, ObservationClock, SourceBatch, SourceRange,
};
use crate::persisted::analysis::ExpectationProfile;
use crate::persisted::evidence::{ClockScope, TimeBasis, WindowQuery};
use crate::persisted::{AttributeScope, Query, VerifiedStore};
use crate::render::claims::{self, Claims};
use crate::session::decode::decode_message;
use crate::session::layout::SessionState;
use crate::store::open::{Output, ReplayOptions};
use crate::store::{bmp_blob, captured, mrt_blob, mrt_stream, mrt_stream_visit};
use crate::store::{open, ReplayLimits, SourceReplay};
use crate::wire::{ImportedRouteObservation, PathAttributes, PcapMetadata, Prefix, RouteAction};
use pcap_evidence_core::depth::Limits;
use pcap_evidence_core::json::Json;
use pcap_evidence_core::provenance::{EvidenceBytes, PacketId};
use pcap_evidence_core::sha256;
use pcap_evidence_testkit::json::{self as tjson, Value};
use pcap_evidence_testkit::scratch::Scratch;

#[derive(Default)]
pub(in crate::render::claims) struct Samples {
    /// Rendered output: one JSON document per line.
    pub(in crate::render::claims) documents: Vec<(String, String)>,
    /// Objects rendered on their own, with the table they must carry.
    pub(in crate::render::claims) objects: Vec<(String, &'static Claims, Json)>,
}

impl Samples {
    fn text(&mut self, origin: &str, bytes: Vec<u8>) {
        self.documents
            .push((origin.to_owned(), String::from_utf8(bytes).unwrap()));
    }
    fn json(&mut self, origin: &str, value: &Json) {
        self.documents.push((origin.to_owned(), value.encode()));
    }
    fn object(&mut self, origin: &str, table: &'static Claims, value: Json) {
        self.objects.push((origin.to_owned(), table, value));
    }
}

pub(in crate::render::claims) fn render() -> Samples {
    let mut samples = Samples::default();
    captured(&mut samples);
    mrt(&mut samples);
    bmp(&mut samples);
    replay(&mut samples);
    persisted(&mut samples);
    pipeline(&mut samples);
    samples
}

/// The depth sink's boundary receipts, accepted and rejected, and its
/// unscoped and rejected record receipts.
fn pipeline(samples: &mut Samples) {
    use crate::model::status::ApplyStatus;
    use crate::pipeline::captured::BoundaryReceipt;
    use crate::render::pipeline;
    let error = pcap_evidence_core::Error::limit("bgp_sample");
    let accepted = BoundaryReceipt {
        session_status: ApplyStatus::Applied,
        rib_status: None,
        previous_generation: 1,
        generation: 2,
        replayed: false,
    };
    samples.json(
        "pipeline boundary",
        &pipeline::boundary_receipt("b", Ok(accepted)),
    );
    samples.json(
        "pipeline boundary rejected",
        &pipeline::boundary_receipt("b", Err(error.clone())),
    );
    samples.json("pipeline unscoped", &pipeline::unscoped_receipt("r"));
    samples.json(
        "pipeline rejected",
        &pipeline::rejected_receipt("r", &error),
    );
}

const OUTPUT: Output = Output {
    line: 1 << 22,
    document: 1 << 22,
    total: 1 << 24,
};

fn bgp(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut message = vec![0xff; 16];
    message.extend_from_slice(&u16::try_from(19 + body.len()).unwrap().to_be_bytes());
    message.push(kind);
    message.extend_from_slice(body);
    message
}

fn open_message(asn: u16, router: u8) -> Vec<u8> {
    let mut body = vec![4];
    body.extend_from_slice(&asn.to_be_bytes());
    body.extend_from_slice(&[0, 90, 192, 0, 2, router, 0]);
    bgp(1, &body)
}

/// ORIGIN, a one-ASN AS_SEQUENCE of the given width, NEXT_HOP and
/// LOCAL_PREF, announcing 198.51.100.0/24.
fn update(width: usize) -> Vec<u8> {
    let mut attributes = vec![
        0x40,
        1,
        1,
        0,
        0x40,
        2,
        u8::try_from(width + 2).unwrap(),
        2,
        1,
    ];
    if width == 2 {
        attributes.extend_from_slice(&65001u16.to_be_bytes());
    } else {
        attributes.extend_from_slice(&65001u32.to_be_bytes());
    }
    attributes.extend_from_slice(&[0x40, 3, 4, 192, 0, 2, 1, 0x40, 5, 4]);
    attributes.extend_from_slice(&200u32.to_be_bytes());
    let mut body = vec![0, 0];
    body.extend_from_slice(&u16::try_from(attributes.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&attributes);
    body.extend_from_slice(&[24, 198, 51, 100]);
    bgp(2, &body)
}

fn evidence(data: &[u8]) -> EvidenceBytes {
    EvidenceBytes::from_packet(
        data,
        PacketId {
            capture: [3; 32],
            frame: 7,
            record_offset: 91,
        },
        40,
    )
}

fn metadata(record: &str) -> PcapMetadata {
    PcapMetadata {
        source_id: "capture-a".into(),
        record_id: record.into(),
        observed_at_ns: Some(17),
        session: Some(9),
        direction: Some(0),
        peer: None,
        local: None,
    }
}

fn captured(samples: &mut Samples) {
    // Before any OPEN the ASN width is unknown: the AS_PATH has alternatives.
    let mut state = SessionState::default();
    let message = decode_message(
        &evidence(&update(4)),
        metadata("update"),
        &mut state,
        &Limits::default(),
    )
    .unwrap();
    samples.json("captured UPDATE", message.route_evidence_v2());

    let scratch = Scratch::new("bgp-claims-captured");
    let path = scratch.path().join("captured.journal");
    let mut writer = captured::JournalWriter::create(
        &path,
        "capture-a".into(),
        [3; 32],
        1 << 20,
        Limits::default(),
    )
    .unwrap();
    let keepalive = bgp(4, &[]);
    writer
        .message(9, &evidence(&keepalive), &metadata("keepalive"))
        .unwrap();
    writer.end_session(9).unwrap();
    writer.seal().unwrap();
    let limits = ReplayLimits::of(&Profile::default()).unwrap();
    let replayed = open(&path, 1 << 20, &limits, ReplayOptions::default()).unwrap();
    let mut out = Vec::new();
    replayed
        .source()
        .write_session_query("9", &mut out, OUTPUT)
        .unwrap();
    samples.text("captured session query", out);
}

fn mrt_record(seconds: u32, kind: u16, subtype: u16, body: &[u8]) -> Vec<u8> {
    let mut record = Vec::new();
    record.extend_from_slice(&seconds.to_be_bytes());
    record.extend_from_slice(&kind.to_be_bytes());
    record.extend_from_slice(&subtype.to_be_bytes());
    record.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes());
    record.extend_from_slice(body);
    record
}

/// A TABLE_DUMP_V2 peer table and RIB entry, then one BGP4MP session up to
/// Established with an UPDATE and a ROUTE-REFRESH.
fn mrt_source() -> Vec<u8> {
    let mut table = vec![
        192, 0, 2, 1, 0, 1, b'v', 0, 1, 2, 192, 0, 2, 2, 203, 0, 113, 9,
    ];
    table.extend_from_slice(&65551u32.to_be_bytes());
    let mut attributes = vec![0x40, 1, 1, 0, 0x40, 2, 6, 2, 1];
    attributes.extend_from_slice(&65551u32.to_be_bytes());
    attributes.extend_from_slice(&[0x40, 3, 4, 192, 0, 2, 9]);
    let mut rib = vec![0, 0, 0, 7, 24, 203, 0, 113, 0, 1, 0, 0];
    rib.extend_from_slice(&10u32.to_be_bytes());
    rib.extend_from_slice(&u16::try_from(attributes.len()).unwrap().to_be_bytes());
    rib.extend_from_slice(&attributes);
    let bgp4mp = |subtype: u16, payload: &[u8]| {
        let mut body = vec![
            0xFD, 0xE9, 0xFD, 0xE8, 0, 7, 0, 1, 192, 0, 2, 1, 192, 0, 2, 254,
        ];
        body.extend_from_slice(payload);
        mrt_record(100, 16, subtype, &body)
    };
    [
        mrt_record(11, 13, 1, &table),
        mrt_record(12, 13, 2, &rib),
        bgp4mp(0, &[0, 3, 0, 4]),
        bgp4mp(1, &open_message(65001, 1)),
        bgp4mp(6, &open_message(65000, 254)),
        bgp4mp(0, &[0, 4, 0, 5]),
        bgp4mp(0, &[0, 5, 0, 6]),
        bgp4mp(1, &update(2)),
        bgp4mp(1, &bgp(5, &[0, 1, 0, 1])),
    ]
    .concat()
}

/// Every session label a replay document's events and candidates name.
fn sessions(text: &str) -> Vec<String> {
    let document = tjson::document(text.trim_end());
    let mut labels: Vec<String> = document
        .find_all("session")
        .into_iter()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    labels.sort();
    labels.dedup();
    labels
}

fn mrt(samples: &mut Samples) {
    let source = mrt_source();
    let profile = Profile::default();
    let prepared = mrt_blob::prepare(
        &source,
        MrtSource {
            source_id: "collector-a".into(),
            checkpoint_id: "dump-7".into(),
        },
        1 << 20,
        profile.mrt().unwrap(),
        profile.state().unwrap(),
        ReplayOptions::default(),
    )
    .unwrap();
    let archive = prepared.archive();
    samples.json("MRT replay tree", &archive.json());
    for candidate in &archive.candidates {
        samples.json("MRT collector candidate", &candidate.json());
    }
    let mut replay = Vec::new();
    archive.write_replay(&mut replay, OUTPUT).unwrap();
    let replay = String::from_utf8(replay).unwrap();
    for session in sessions(&replay) {
        let mut out = Vec::new();
        if archive
            .write_session_query(&session, &mut out, OUTPUT)
            .is_ok()
        {
            samples.text("MRT session query", out);
        }
    }
    samples.documents.push(("MRT replay".to_owned(), replay));

    let limits = mrt_stream::MrtStreamLimits::default();
    let mut store = Vec::new();
    mrt_stream::write_stream(
        &mut source.as_slice(),
        &mut store,
        u64::try_from(source.len()).unwrap(),
        MrtSource {
            source_id: "collector-a".into(),
            checkpoint_id: "dump-7".into(),
        },
        &limits,
    )
    .unwrap();
    let mut events = Vec::new();
    mrt_stream_visit::visit_verified(
        &mut std::io::Cursor::new(store),
        &limits,
        &profile.state().unwrap(),
        &ReplayOptions::default(),
        |event| {
            events.push(event.event.clone());
            Ok(())
        },
    )
    .unwrap();
    for event in &events {
        samples.json("MRT stream event", event);
    }
}

/// A peer up, a route monitoring UPDATE and a peer down for one peer.
fn bmp_source() -> Vec<u8> {
    let mut peer = vec![0; 22];
    peer.extend_from_slice(&[192, 0, 2, 1]);
    peer.extend_from_slice(&65001u32.to_be_bytes());
    peer.extend_from_slice(&[192, 0, 2, 1]);
    peer.extend_from_slice(&100u32.to_be_bytes());
    peer.extend_from_slice(&0u32.to_be_bytes());
    let record = |kind: u8, body: &[u8]| {
        let mut record = vec![3];
        record.extend_from_slice(&u32::try_from(6 + body.len()).unwrap().to_be_bytes());
        record.push(kind);
        record.extend_from_slice(body);
        record
    };
    let mut up = peer.clone();
    up.extend_from_slice(&[0; 12]);
    up.extend_from_slice(&[192, 0, 2, 254, 0, 179, 0x9C, 0x40]);
    up.extend_from_slice(&open_message(65000, 254));
    up.extend_from_slice(&open_message(65001, 1));
    let mut monitoring = peer.clone();
    monitoring.extend_from_slice(&update(4));
    let mut down = peer;
    down.push(4);
    [record(3, &up), record(0, &monitoring), record(2, &down)].concat()
}

fn bmp(samples: &mut Samples) {
    let source = bmp_source();
    let profile = Profile::default();
    let prepared = bmp_blob::prepare(
        &source,
        BmpSource {
            source_id: "monitor-a".into(),
            checkpoint_id: "dump-7".into(),
        },
        1 << 20,
        profile.bmp().unwrap(),
        profile.state().unwrap(),
        bmp_blob::BmpReplayOptions::default(),
    )
    .unwrap();
    let archive = prepared.archive();
    let tree = archive.json();
    samples.json("BMP replay tree", &tree);
    let mut replay = Vec::new();
    archive.write_replay(&mut replay, OUTPUT).unwrap();
    let replay = String::from_utf8(replay).unwrap();
    for session in sessions(&replay) {
        if let Ok(query) = archive.session_query_json(&session) {
            samples.json("BMP session query tree", &query);
        }
        let mut out = Vec::new();
        if archive
            .write_session_query(&session, &mut out, OUTPUT)
            .is_ok()
        {
            samples.text("BMP session query", out);
        }
    }
    samples.documents.push(("BMP replay".to_owned(), replay));
    // A peer up's and a route monitoring UPDATE's details carry the same
    // claims at the same location; each is checked on its own.
    for event in &archive.bmp_events {
        let rendered = event.json();
        let Some(Json::String(status)) = crate::util::value_at(rendered, "status") else {
            continue;
        };
        let table = match status.as_str() {
            "reported_peer_up" => &claims::BMP_PEER_UP_DETAIL,
            "reported_peer_down" | "reported_coverage_close" => &claims::BMP_PEER_DOWN_DETAIL,
            _ if crate::util::value_at(rendered, "message_type") == Some(&Json::Number(0)) => {
                &claims::BMP_UPDATE_DETAIL
            }
            _ => continue,
        };
        let detail = crate::util::value_at(rendered, "detail").unwrap().clone();
        samples.object(&format!("BMP {status} detail"), table, detail);
    }
}

pub(in crate::render::claims) fn declaration() -> ImportContext {
    ImportContext {
        source_id: "route-source".into(),
        source_schema: "synthetic-route-sequence".into(),
        source_version: Some("1".into()),
        clock: ObservationClock {
            policy: ClockPolicy::SourceLabel,
            clock_id: Some("clock-a".into()),
            reported_uncertainty_ns: None,
        },
        batch: SourceBatch {
            batch_id: Some("batch-a".into()),
            sha256: Some(sha256::hex(&sha256::digest(b"synthetic batch"))),
            byte_length: Some(512),
        },
        checkpoint_id: "checkpoint-a".into(),
        session: "session-a".into(),
        generation: 7,
        direction: None,
        peer: Some("peer-a".into()),
        local: Some("local-a".into()),
        provenance: vec![SourceRange {
            start: 0,
            end: 512,
            sha256: None,
        }],
    }
}

/// An imported route-evidence document in `declaration()`'s context.
pub(in crate::render::claims) fn imported_route_evidence() -> Json {
    let mut context = declaration();
    context.direction = Some(0);
    context.provenance = vec![SourceRange {
        start: 10,
        end: 20,
        sha256: Some(sha256::hex(&sha256::digest(b"record"))),
    }];
    crate::import::context::normalize_with_context(
        ImportedRouteObservation {
            source_id: context.source_id.clone(),
            record_id: "record-1".into(),
            observed_at_ns: Some(100),
            session: Some(context.session.clone()),
            peer: context.peer.clone(),
            local: context.local.clone(),
            action: RouteAction::Announce,
            prefix: Prefix::ipv4([203, 0, 113, 0], 24).unwrap(),
            attributes: PathAttributes::default(),
        },
        context,
        &Limits::default(),
    )
    .unwrap()
}

fn replay(samples: &mut Samples) {
    let value = imported_route_evidence();
    let record =
        FeedRecord::from_normalized(0, &value, Coverage::DeclaredComplete, &Limits::default())
            .unwrap();
    let mut replay = FeedReplay::new(declaration(), Limits::default()).unwrap();
    let envelope = FeedEnvelope::new(
        declaration(),
        replay.cursor().clone(),
        vec![record],
        Completion::Final,
        &Limits::default(),
    )
    .unwrap();
    replay.apply(&envelope).unwrap();
    samples.json("feed replay receipt", replay.receipt().json());
    let association = replay
        .association_receipt(
            &RouteContext {
                namespace: Some("explicit-test-namespace".into()),
                flow_id: None,
                captured_or_legacy_clock: None,
                coverage: Coverage::DeclaredComplete,
            },
            &Limits::default(),
        )
        .unwrap();
    samples.documents.push((
        "feed replay association".to_owned(),
        association.encode().to_owned(),
    ));
}

fn persisted(samples: &mut Samples) {
    let scratch = Scratch::new("bgp-claims-persisted");
    let path = scratch.path().join("bgp.mrt");
    let profile = Profile::default();
    mrt_blob::create(
        &path,
        &mrt_source(),
        MrtSource {
            source_id: "collector-a".into(),
            checkpoint_id: "dump-7".into(),
        },
        1 << 20,
        profile.mrt().unwrap(),
        profile.state().unwrap(),
    )
    .unwrap();
    let store = VerifiedStore::load(
        &path,
        1 << 20,
        profile.mrt().unwrap(),
        Limits::default(),
        ReplayOptions::default(),
    )
    .unwrap();
    let expectations = ExpectationProfile::parse(
        b"schema=pcap-evidence.bgp.expectation-profile.v1\n\
          provenance=explicit-synthetic-caller\n\
          time_basis=source_occurrence_order\n\
          coverage=unknown\n\
          expectation=row-1|present|collector-a|partition-a|session-a|0|0|192.0.2.1|dump-7|absent|1|1|198.51.100.0/24|absent|origin:65001|unknown|unknown|unknown|unknown\n",
        &Limits::default(),
    )
    .unwrap();
    let observation_events = Query {
        attribute_scope: Some(AttributeScope::ObservationEvent),
        ..Query::default()
    };
    samples.text(
        "persisted observation query",
        store
            .query(&observation_events, &Limits::default())
            .unwrap()
            .into_bytes(),
    );
    samples.text(
        "persisted expectations",
        store
            .expectations(&expectations, &Limits::default())
            .unwrap()
            .into_bytes(),
    );
    samples.object(
        "persisted observation match",
        &claims::OBSERVATION_MATCH,
        crate::render::persisted::query::observation_match(None, false),
    );
    samples.object(
        "evidence window",
        &claims::EVIDENCE_WINDOW,
        WindowQuery {
            asn: None,
            time_basis: TimeBasis::MrtRecordTime,
            clock_scope: ClockScope::AllSourceClocks,
            start_ns: 0,
            end_ns: 1,
        }
        .json(),
    );
}
