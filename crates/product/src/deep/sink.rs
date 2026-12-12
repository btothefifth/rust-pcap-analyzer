//! Integration with the existing typed event pipeline. A disk-backed packet map
//! permits late message witnesses without a capture-sized RAM hash map.
//!
//! Packet rows are written from the bytes each packet event carries. The
//! source is read again only to materialise a span on request, and each such
//! read is held against the row's digest (`SourceMismatch` when the capture
//! changed). The whole capture is hashed when the sink starts and again at
//! `finish`, where that hash must also equal the digest of the bytes the
//! stream analysed.
//!
//! The sink reads the stream's typed event data, never its JSON rendering.
//! Each protocol family is one `Family`: the state it keeps across events
//! and the fields it adds to them. BGP's is in `sink/bgp.rs`.
use super::{model::*, Context, Limits};
use pcap_evidence_core::{
    json::Json,
    provenance::{Evidence, EvidenceBytes, PacketId},
    sha256, Error, ErrorCode, Result,
};
use pcap_evidence_protocols::{bacnet, dnp3, iec104, zigbee};
use pcap_evidence_stream::{
    events::{ExtensionRefusal, Message, Payload},
    CapturedPacket, Event, EventKind, EventSink,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
};

mod bgp;
mod claims;

// Private scratch format: original byte identity plus exact capture time.
const ROW: usize = 65;

pub struct PacketMap {
    source: File,
    index: File,
    rows: u64,
    max_disk: u64,
    max_source: u64,
    namespace: [u8; 32],
}
impl PacketMap {
    /// Every whole-source pass (this one, and `verify_source`'s) reads at most
    /// `max_source` bytes, the run's source budget, and fails past it.
    pub fn create(
        mut source: File,
        path: &Path,
        max_disk: u64,
        max_source: u64,
        _run_id: &str,
    ) -> Result<Self> {
        if max_disk < ROW as u64 {
            return Err(Error::limit("depth_packet_map_disk"));
        }
        let index = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)?;
        let namespace = hash_source(&mut source, max_source)?;
        Ok(Self {
            source,
            index,
            rows: 0,
            max_disk,
            max_source,
            namespace,
        })
    }
    /// Writes the packet's row from the bytes its event carried and the
    /// digest the stream computed for them; the source is not read. A later
    /// `span` re-reads the source and holds it against this digest.
    pub fn record(&mut self, packet: &CapturedPacket<'_>) -> Result<EvidenceBytes> {
        let frame = packet.id().frame;
        if frame
            != self
                .rows
                .checked_add(1)
                .ok_or_else(|| Error::limit("depth_frames"))?
        {
            return Err(bad("packet_map", 0, "packet ordinals must be contiguous"));
        }
        let record = packet.id().record_offset;
        let raw = packet.data();
        if raw.len() > 1024 * 1024 {
            return Err(Error::limit("packet_map_input"));
        }
        let end = frame
            .checked_mul(ROW as u64)
            .filter(|n| *n <= self.max_disk)
            .ok_or_else(|| Error::limit("depth_packet_map_disk"))?;
        let mut row = [0u8; ROW];
        row[..8].copy_from_slice(&record.to_le_bytes());
        row[8..16].copy_from_slice(&packet.data_offset().to_le_bytes());
        row[16..24].copy_from_slice(&(raw.len() as u64).to_le_bytes());
        row[24..56].copy_from_slice(packet.sha256());
        // Times outside i64 nanoseconds are recorded as unavailable.
        if let Some(time) = packet.time().and_then(|t| i64::try_from(t).ok()) {
            row[56..64].copy_from_slice(&time.to_le_bytes());
            row[64] = 1;
        }
        self.index.seek(SeekFrom::Start(end - ROW as u64))?;
        self.index.write_all(&row)?;
        self.rows = frame;
        Ok(EvidenceBytes::from_packet(
            raw,
            PacketId {
                capture: self.namespace,
                frame,
                record_offset: record,
            },
            0,
        ))
    }
    // Select by capture-frame ordinal, never by timestamp or span layout.
    // Call only after materialization verifies every contributing raw span.
    fn observed_at_ns(&mut self, raw: &EvidenceBytes) -> Result<Option<i64>> {
        let Some(span) = raw.spans().iter().max_by_key(|span| span.packet.frame) else {
            return Ok(None);
        };
        let mut row = [0u8; ROW];
        self.index
            .seek(SeekFrom::Start((span.packet.frame - 1) * ROW as u64))?;
        self.index.read_exact(&mut row)?;
        Ok((row[64] == 1).then(|| i64::from_le_bytes(row[56..64].try_into().unwrap())))
    }
    pub fn namespace(&self) -> [u8; 32] {
        self.namespace
    }
    pub fn verify_source(&mut self) -> Result<()> {
        if hash_source(&mut self.source, self.max_source)? != self.namespace {
            return Err(Error::new(
                ErrorCode::SourceMismatch,
                0,
                "depth_source",
                "capture changed during analysis",
            ));
        }
        Ok(())
    }
    fn span(
        &mut self,
        frame: u64,
        record: u64,
        start: usize,
        count: usize,
    ) -> Result<EvidenceBytes> {
        if frame == 0 || frame > self.rows {
            return Err(bad("depth_span", 0, "unknown packet ordinal"));
        }
        let mut row = [0u8; ROW];
        self.index.seek(SeekFrom::Start((frame - 1) * ROW as u64))?;
        self.index.read_exact(&mut row)?;
        if uint(&row[..8], true)? != record {
            return Err(bad("depth_span", 0, "record identity mismatch"));
        }
        let offset = uint(&row[8..16], true)?;
        let cap =
            usize::try_from(uint(&row[16..24], true)?).map_err(|_| Error::limit("packet_cap"))?;
        if cap > 1024 * 1024 || start.checked_add(count).is_none_or(|n| n > cap) {
            return Err(bad("depth_span", start, "span outside original packet"));
        }
        let mut raw = vec![0; cap];
        self.source.seek(SeekFrom::Start(offset))?;
        self.source.read_exact(&mut raw)?;
        if sha256::digest(&raw) != row[24..56] {
            return Err(Error::new(
                ErrorCode::SourceMismatch,
                offset,
                "depth_source",
                "packet no longer matches producer",
            ));
        }
        Ok(EvidenceBytes::from_packet(
            &raw[start..start + count],
            PacketId {
                capture: self.namespace,
                frame,
                record_offset: record,
            },
            start,
        ))
    }
    /// The bytes `e` names, read again from the source span by span; each
    /// span's packet must still match its row, and the whole must hash to
    /// the evidence's reconstructed digest.
    pub fn materialize(&mut self, e: &Evidence, l: &Limits) -> Result<EvidenceBytes> {
        let n = e.byte_length;
        if n > l.input_bytes || e.spans.len() > l.spans {
            return Err(Error::limit("depth_materialize"));
        }
        let mut out = EvidenceBytes::default();
        let mut cursor = 0;
        for s in &e.spans {
            let (begin, end) = (s.start, s.end);
            if begin != cursor || end <= begin || end > n {
                return Err(bad("depth_materialize", begin, "noncontiguous span layout"));
            }
            let piece = self.span(
                s.packet.frame,
                s.packet.record_offset,
                s.packet_start,
                end - begin,
            )?;
            out.append(&piece, l.input_bytes)?;
            cursor = end;
        }
        if cursor != n || e.reconstructed_sha256 != Some(sha256::digest(out.data())) {
            return Err(bad(
                "depth_materialize",
                cursor,
                "reconstructed identity mismatch",
            ));
        }
        Ok(out)
    }
    pub fn finish(&mut self) -> Result<()> {
        self.index.flush()?;
        self.index.sync_all()?;
        Ok(())
    }
}

/// The source's digest, reading at most `max` bytes and one more to refuse a
/// longer source.
fn hash_source(source: &mut File, max: u64) -> Result<[u8; 32]> {
    let mut capture_hash = sha256::Sha256::new();
    let mut chunk = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    source.seek(SeekFrom::Start(0))?;
    loop {
        let room = usize::try_from((max - total).saturating_add(1)).unwrap_or(usize::MAX);
        let count = source.read(&mut chunk[..room.min(64 * 1024)])?;
        if count == 0 {
            break;
        }
        total += count as u64;
        if total > max {
            return Err(Error::limit("source_bytes"));
        }
        capture_hash.update(&chunk[..count]);
    }
    source.seek(SeekFrom::Start(0))?;
    Ok(capture_hash.finalize())
}
/// Adds a depth field to the event's data.
fn set(e: &mut Event, key: &'static str, data: Json) -> Result<()> {
    e.extend(key, data).map_err(|refusal| match refusal {
        ExtensionRefusal::NotAnObject => bad("event_data", 0, "expected object"),
        ExtensionRefusal::Duplicate => bad("depth_extension", 0, "duplicate extension field"),
        ExtensionRefusal::Namespace => {
            bad("depth_extension", 0, "field outside the depth namespace")
        }
    })
}
fn outcome(result: Result<Report>) -> Json {
    match result {
        Ok(r) => r.json(),
        Err(e) => claims::object(
            [
                ("schema", VERSION.into()),
                (
                    "status",
                    if e.code == ErrorCode::LimitExceeded {
                        "limited"
                    } else if e.code == ErrorCode::Truncated {
                        "incomplete"
                    } else {
                        "rejected"
                    }
                    .into(),
                ),
                ("error", e.json()),
            ],
            claims::DEPTH_OUTCOME,
        ),
    }
}

/// What the sink shares with every family: the packet map, the limits and
/// the caller's decode context.
pub(crate) struct Shared {
    map: PacketMap,
    limits: Limits,
    context: Context,
    run_id: String,
}

/// One event as the families see it.
struct Observed<'a> {
    event: &'a Event,
    /// A `Packet` event's packet: its link type and its recorded bytes.
    packet: Option<(u32, EvidenceBytes)>,
    /// A `coverage.boundary`'s closed window.
    closed: Option<Closed>,
}

/// What a closed window takes with it. A window is one flow's retained
/// reconstruction history, so its boundary ends the state of the sessions
/// that window started, and no other's.
enum Closed {
    /// The window's sessions, and whether any other window is still open.
    Sessions {
        sessions: BTreeSet<u64>,
        others_open: bool,
    },
    /// Every session: the boundary event carries no window id.
    All,
}

/// The sessions each open window started, from its `flow.start` events. A
/// session beyond `limits.elements` open ones is a budget failure: without its
/// window the sink could not end its state alone.
#[derive(Default)]
struct Windows {
    open: BTreeMap<u64, BTreeSet<u64>>,
    sessions: usize,
}
impl Windows {
    fn start(&mut self, e: &Event, limits: &Limits) -> Result<()> {
        let (Payload::FlowStart(start), Some(session)) = (&e.data, e.session) else {
            return Ok(());
        };
        let window = self.open.entry(start.window_id).or_default();
        if !window.contains(&session) {
            if self.sessions >= limits.elements {
                return Err(Error::limit("depth_window_sessions"));
            }
            window.insert(session);
            self.sessions += 1;
        }
        Ok(())
    }
    fn close(&mut self, e: &Event) -> Closed {
        let Payload::Boundary(boundary) = &e.data else {
            *self = Self::default();
            return Closed::All;
        };
        let window = boundary.window_id;
        let sessions = self.open.remove(&window).unwrap_or_default();
        self.sessions -= sessions.len();
        Closed::Sessions {
            sessions,
            others_open: !self.open.is_empty(),
        }
    }
}
impl Observed<'_> {
    fn kind(&self) -> EventKind {
        self.event.kind()
    }
    fn protocol(&self) -> &str {
        self.event.protocol.as_deref().unwrap_or("")
    }
    /// A message or network event of `protocol`.
    fn unit_of(&self, protocol: &str) -> bool {
        matches!(self.kind(), EventKind::Message | EventKind::Network)
            && self.protocol() == protocol
    }
    /// A message or network event of `protocol` that names source bytes.
    fn spans_of(&self, protocol: &str) -> bool {
        self.unit_of(protocol) && !self.event.evidence.spans.is_empty()
    }
    /// The session of a gap or conflict in a transport stream.
    fn transport_boundary(&self) -> Option<u64> {
        matches!(
            self.kind(),
            EventKind::StreamGap | EventKind::StreamConflict
        )
        .then_some(self.event.session)
        .flatten()
    }
    /// The session of a flow end.
    fn flow_end(&self) -> Option<u64> {
        (self.kind() == EventKind::FlowEnd)
            .then_some(self.event.session)
            .flatten()
    }
    /// A closed analysis window: no state of its sessions crosses it.
    fn window_closed(&self) -> Option<&Closed> {
        self.closed.as_ref()
    }
}

/// One protocol family's part of the depth sink: the state it keeps across
/// events and the fields it adds to the event passed on (`own`).
trait Family {
    fn observe(&mut self, seen: &Observed<'_>, own: &mut Event, shared: &mut Shared) -> Result<()>;
}

/// Zigbee link frames, decoded from the packet's own bytes.
struct Zigbee;
impl Family for Zigbee {
    fn observe(&mut self, seen: &Observed<'_>, own: &mut Event, shared: &mut Shared) -> Result<()> {
        if crate::layer::incomplete_unit(seen.event) {
            return Ok(());
        }
        if let Some((link @ (195 | 230), raw)) = &seen.packet {
            set(
                own,
                "depth_observation",
                outcome(zigbee::decode(raw, *link == 195, &shared.limits)),
            )?;
        }
        Ok(())
    }
}

/// Framed depth decoders. Only explicit UA plaintext carries state here.
#[derive(Default)]
struct Units {
    ua: pcap_evidence_protocols::opcua::Session,
}
impl Units {
    const PROTOCOLS: [&'static str; 11] = [
        "bacnet_mstp",
        "enip_cip",
        "s7",
        "mms",
        "goose",
        "sampled_values",
        "opcua_tcp",
        "ethercat",
        "profinet_rt",
        "powerlink",
        "stp",
    ];
}
impl Family for Units {
    fn observe(&mut self, seen: &Observed<'_>, own: &mut Event, shared: &mut Shared) -> Result<()> {
        if shared.context.ua_security_none {
            if let Some(id) = seen.transport_boundary().or(seen.flow_end()) {
                self.ua.forget(id);
            }
            match seen.window_closed() {
                Some(Closed::All) => self.ua = Default::default(),
                Some(Closed::Sessions { sessions, .. }) => {
                    for session in sessions {
                        self.ua.forget(*session);
                    }
                }
                None => {}
            }
        }
        let protocol = seen.protocol();
        if Self::PROTOCOLS.contains(&protocol) && seen.spans_of(protocol) {
            let raw = shared
                .map
                .materialize(&seen.event.evidence, &shared.limits)?;
            let e = seen.event;
            let result = match (
                protocol,
                shared.context.ua_security_none,
                e.session,
                e.direction,
                e.stream_range,
            ) {
                ("opcua_tcp", true, Some(session), Some(direction), Some((offset, _))) => self
                    .ua
                    .observe_plaintext(session, direction, offset, &raw, &shared.limits),
                _ => super::decode(protocol, &raw, &shared.context, &shared.limits),
            };
            set(own, "depth_observation", outcome(result))?;
        }
        Ok(())
    }
}

/// IEC 104: one APCI session per stream session, cut at every transport
/// boundary.
#[derive(Default)]
struct Iec104 {
    sessions: BTreeMap<u64, iec104::depth::Session>,
}
impl Family for Iec104 {
    fn observe(&mut self, seen: &Observed<'_>, own: &mut Event, shared: &mut Shared) -> Result<()> {
        if let Some(id) = seen.transport_boundary() {
            if let Some(s) = self.sessions.get_mut(&id) {
                s.gap();
            }
        }
        if let Some(id) = seen.flow_end() {
            if let Some(mut s) = self.sessions.remove(&id) {
                s.gap();
            }
        }
        match seen.window_closed() {
            Some(Closed::All) => self.sessions.clear(),
            Some(Closed::Sessions { sessions, .. }) => {
                for id in sessions {
                    self.sessions.remove(id);
                }
            }
            None => {}
        }
        if !seen.spans_of("iec104") {
            return Ok(());
        }
        let e = seen.event;
        let raw = shared.map.materialize(&e.evidence, &shared.limits)?;
        let result = if let Some(id) = e.session {
            // Dropping live sessions to admit another would restart them
            // without their state, so the budget fails the run instead.
            if !self.sessions.contains_key(&id) && self.sessions.len() >= shared.limits.active {
                return Err(Error::limit("depth_iec104_sessions"));
            }
            self.sessions.entry(id).or_default().observe(
                e.direction.unwrap_or(0),
                &raw,
                &shared.limits,
            )
        } else {
            super::decode("iec104", &raw, &shared.context, &shared.limits)
        };
        set(own, "depth_observation", outcome(result))
    }
}

/// BACnet/IP: the depth decoder and segmented-message assembly, whose
/// sessions end with their window.
struct Bacnet {
    session: bacnet::depth::Session,
}
/// The BACnet segmentation scope of one flow direction.
fn bacnet_scope(session: u64, direction: u8) -> String {
    format!("{session}:{direction}")
}

impl Family for Bacnet {
    fn observe(&mut self, seen: &Observed<'_>, own: &mut Event, shared: &mut Shared) -> Result<()> {
        match seen.window_closed() {
            Some(Closed::All) => {
                self.session = bacnet::depth::Session::new(shared.limits.clone())?;
            }
            Some(Closed::Sessions { sessions, .. }) => {
                for id in sessions {
                    for direction in 0..=1 {
                        self.session.forget(&bacnet_scope(*id, direction));
                    }
                }
            }
            None => {}
        }
        if !seen.spans_of("bacnet_ip") {
            return Ok(());
        }
        let e = seen.event;
        let raw = shared.map.materialize(&e.evidence, &shared.limits)?;
        let result = super::decode("bacnet_ip", &raw, &shared.context, &shared.limits);
        set(own, "depth_observation", outcome(result))?;
        let Some(session) = e.session else {
            return Ok(());
        };
        let Ok(a) = bacnet::depth::apdu(raw.data()) else {
            return Ok(());
        };
        if a.sequence.is_none() || !matches!(a.kind, 0 | 3) {
            return Ok(());
        }
        let key = bacnet_scope(session, e.direction.unwrap_or(0));
        let frame = raw.packets().iter().map(|p| p.frame).max().unwrap_or(0);
        let v = match self.session.push(&key, &raw, frame) {
            Ok(s) => {
                let tags = if let Some(ref assembled) = s.completed {
                    match bacnet::depth::tags(assembled.data(), 0, &shared.limits) {
                        Ok(t) => Json::array(t.iter().map(|x| x.json(assembled.data()))),
                        Err(err) => outcome(Err(err)),
                    }
                } else {
                    Json::Null
                };
                Json::object([("assembly", s.json()), ("service_tags", tags)])
            }
            Err(e) => outcome(Err(e)),
        };
        set(own, "depth_segmentation", v)
    }
}

/// DNP3: object depth per fragment and for the assembled message, and file
/// transfer reconciliation, reset at every transport boundary.
struct Dnp3 {
    files: dnp3::file::FileReconciler,
}
impl Family for Dnp3 {
    fn observe(&mut self, seen: &Observed<'_>, own: &mut Event, shared: &mut Shared) -> Result<()> {
        if let Some(id) = seen.transport_boundary().or(seen.flow_end()) {
            self.files.reset_session(id);
        }
        match seen.window_closed() {
            Some(Closed::All) => self.files.reset(),
            Some(Closed::Sessions { sessions, .. }) => {
                for id in sessions {
                    self.files.reset_session(*id);
                }
            }
            None => {}
        }
        if !seen.unit_of("dnp3") {
            return Ok(());
        }
        let e = seen.event;
        let Payload::Message(Message::Dnp3Application(message)) = &e.data else {
            return Ok(());
        };
        let fragments = &message.application_fragment_evidence;
        if fragments.len() > shared.limits.elements {
            return Err(Error::limit("depth_dnp_fragments"));
        }
        let mut results = Vec::new();
        for fragment in fragments {
            let raw = shared.map.materialize(&fragment.objects, &shared.limits)?;
            results.push(outcome(dnp3::depth::objects(
                &raw,
                fragment.function,
                &shared.limits,
            )));
        }
        set(own, "depth_fragments", Json::Array(results))?;
        if !message.complete {
            return Ok(());
        }
        let raw = shared
            .map
            .materialize(&message.application_object_evidence, &shared.limits)?;
        set(
            own,
            "depth_assembled",
            outcome(dnp3::depth::objects(&raw, message.function, &shared.limits)),
        )?;
        if let Some(reconciliation) = self.files.observe(
            dnp3::file::Observation {
                session: e.session.unwrap_or(0),
                direction: e.direction.unwrap_or(0),
                source: message.source,
                destination: message.destination,
                function: message.function,
                objects: &raw,
                evidence: e.evidence.json(),
            },
            &shared.limits,
        )? {
            set(own, "depth_file_transfer", reconciliation)?;
        }
        Ok(())
    }
}

pub struct DeepSink<'a> {
    pub inner: &'a mut dyn EventSink,
    shared: Shared,
    zigbee: Zigbee,
    units: Units,
    iec104: Iec104,
    bacnet: Bacnet,
    dnp3: Dnp3,
    bgp: bgp::Bgp,
    windows: Windows,
}
impl<'a> DeepSink<'a> {
    pub fn new(
        inner: &'a mut dyn EventSink,
        source: File,
        map_path: &Path,
        disk_budget: u64,
        max_source: u64,
        limits: Limits,
        context: Context,
    ) -> Result<Self> {
        limits.validate()?;
        let run_id = inner.run_id().to_owned();
        let map = PacketMap::create(source, map_path, disk_budget, max_source, &run_id)?;
        let bacnet = Bacnet {
            session: bacnet::depth::Session::new(limits.clone())?,
        };
        let bgp = bgp::Bgp::new(map.namespace(), run_id.clone(), limits.clone())?;
        Ok(Self {
            inner,
            shared: Shared {
                map,
                limits,
                context,
                run_id,
            },
            zigbee: Zigbee,
            units: Units::default(),
            iec104: Iec104::default(),
            bacnet,
            dnp3: Dnp3 {
                files: dnp3::file::FileReconciler::new(),
            },
            bgp,
            windows: Windows::default(),
        })
    }

    pub fn enable_bgp_journal(&mut self, path: &Path, disk_budget: u64) -> Result<()> {
        self.bgp.enable_journal(path, disk_budget, &self.shared)
    }

    /// Binds the run to its source: `analysed_sha256` is the digest of the
    /// bytes the stream read (its `Summary::source_sha256`). It must equal the
    /// capture hash taken when the sink started, and the capture must still
    /// hash to it now.
    pub fn finish(
        mut self,
        analysed_sha256: &[u8; 32],
    ) -> Result<Option<pcap_evidence_bgp::store::captured::JournalReceipt>> {
        if *analysed_sha256 != self.shared.map.namespace() {
            return Err(Error::new(
                ErrorCode::SourceMismatch,
                0,
                "depth_source",
                "capture changed during analysis",
            ));
        }
        self.shared.map.verify_source()?;
        self.bgp.seal()
    }
    fn augment(&mut self, e: &Event) -> Result<Event> {
        self.observe(e, None)
    }
    fn augment_packet(&mut self, e: &Event, packet: &CapturedPacket<'_>) -> Result<Event> {
        self.observe(e, Some(packet))
    }
    /// `packet` is the captured packet behind a `Packet` event, and None for
    /// every other event.
    fn observe(&mut self, e: &Event, packet: Option<&CapturedPacket<'_>>) -> Result<Event> {
        let mut own = e.clone();
        if e.kind() == EventKind::CaptureStart {
            set(
                &mut own,
                "depth_engine",
                Json::object([
                    ("schema", VERSION.into()),
                    ("wire_semantics", "bounded_independent_subsets".into()),
                    ("device_maps", "explicit_caller_supplied_only".into()),
                    ("crypto", "not_automatically_enabled".into()),
                ]),
            )?;
        }
        if e.kind() == EventKind::FlowStart {
            self.windows.start(e, &self.shared.limits)?;
        }
        let mut seen = Observed {
            event: e,
            packet: None,
            closed: (e.kind() == EventKind::Boundary).then(|| self.windows.close(e)),
        };
        if e.kind() == EventKind::Packet {
            let packet = packet.ok_or_else(|| {
                Error::new(
                    ErrorCode::Invariant,
                    0,
                    "depth_packet",
                    "packet event without its captured bytes",
                )
            })?;
            packet.check(e)?;
            seen.packet = Some((packet.link_type(), self.shared.map.record(packet)?));
        }
        let families: [&mut dyn Family; 6] = [
            &mut self.zigbee,
            &mut self.iec104,
            &mut self.dnp3,
            &mut self.bgp,
            &mut self.units,
            &mut self.bacnet,
        ];
        for family in families {
            family.observe(&seen, &mut own, &mut self.shared)?;
        }
        if e.kind() == EventKind::CaptureComplete {
            self.shared.map.finish()?;
            set(&mut own, "depth_complete_protocol_coverage", false.into())?;
        }
        Ok(own)
    }
}
impl EventSink for DeepSink<'_> {
    fn run_id(&self) -> &str {
        self.inner.run_id()
    }
    fn emit(&mut self, event: &Event) -> Result<u64> {
        let own = self.augment(event)?;
        self.inner.emit(&own)
    }
    fn emit_packet(&mut self, event: &Event, packet: &CapturedPacket<'_>) -> Result<u64> {
        // The pair is checked before anything is recorded or forwarded,
        // whatever the event's kind.
        packet.check(event)?;
        let own = self.augment_packet(event, packet)?;
        self.inner.emit_packet(&own, packet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_evidence_stream::{
        events::{Boundary, FlowKey, FlowStart, IssueDetail, PacketObserved, ProtocolIssue},
        EvidenceStatus,
    };
    use std::time::{SystemTime, UNIX_EPOCH};

    #[derive(Default)]
    struct NullSink {
        emitted: u64,
    }
    impl EventSink for NullSink {
        fn run_id(&self) -> &str {
            "sink-test"
        }
        fn emit(&mut self, _event: &Event) -> Result<u64> {
            self.emitted += 1;
            Ok(self.emitted)
        }
    }

    fn message(frame: u64) -> Event {
        let raw = EvidenceBytes::from_packet(
            &[255; 19],
            PacketId {
                capture: [7; 32],
                frame,
                record_offset: frame * 100,
            },
            54,
        );
        let mut event = Event::new(
            EvidenceStatus::Candidate,
            Message::Plugin(Json::object([("complete", true.into())])),
        );
        event.session = Some(9);
        event.direction = Some(0);
        event.protocol = Some("bgp".into());
        event.evidence = Evidence::bytes(&raw);
        event
    }

    fn with_test_sink(limits: Limits, bytes: &[u8], test: impl FnOnce(&mut DeepSink<'_>, &Path)) {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        // Parallel tests can read the same clock value; the counter keeps names distinct.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let serial = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "pcap-depth-sink-omission-{}-{nonce}-{serial}",
            std::process::id()
        ));
        std::fs::create_dir(&root).unwrap();
        let source = root.join("source.bin");
        std::fs::write(&source, bytes).unwrap();
        let mut inner = NullSink::default();
        let mut sink = DeepSink::new(
            &mut inner,
            File::open(source).unwrap(),
            &root.join("packet.map"),
            4096,
            u64::MAX,
            limits,
            Context::default(),
        )
        .unwrap();
        test(&mut sink, &root);
        drop(sink);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn bacnet_logical_sources_never_complete_each_others_service_tags() {
        let a = [
            0x81, 10, 0, 24, 1, 8, 0, 1, 1, 0x11, 0x3c, 42, 0, 1, 12, 12, 2, 0, 0, 1, 0x19, 85,
            0x3e, 0x21,
        ];
        let mut b = [
            0x81, 10, 0, 17, 1, 8, 0, 1, 1, 0x22, 0x38, 42, 1, 1, 12, 0x2a, 0x3f,
        ];
        for same in [false, true] {
            b[9] = if same { 0x11 } else { 0x22 };
            with_test_sink(
                Limits::default(),
                &[a.as_slice(), b.as_slice()].concat(),
                |sink, _| {
                    for (i, raw) in [a.as_slice(), b.as_slice()].into_iter().enumerate() {
                        let frame = i as u64 + 1;
                        record_packet(sink, frame, if i == 0 { 0 } else { a.len() }, raw, None)
                            .unwrap();
                        let mut event = message(frame);
                        event.protocol = Some("bacnet_ip".into());
                        event.evidence = Evidence::bytes(&EvidenceBytes::from_packet(
                            raw,
                            PacketId {
                                capture: sink.shared.map.namespace(),
                                frame,
                                record_offset: frame * 100,
                            },
                            0,
                        ));
                        let result = sink.augment(&event).unwrap();
                        if i == 1 {
                            let segmentation = result.extension("depth_segmentation").unwrap();
                            assert_eq!(
                                get(segmentation, "service_tags") != Some(&Json::Null),
                                same
                            );
                            let assembly = get(segmentation, "assembly").unwrap();
                            let evidence = get(assembly, "evidence").unwrap();
                            if same {
                                assert!(evidence.encode().contains("\"frame\":\"1\""));
                                assert!(evidence.encode().contains("\"frame\":\"2\""));
                            } else {
                                assert_eq!(evidence, &Json::Null);
                            }
                        }
                    }
                },
            );
        }
    }

    fn protocol_issue(session: Option<u64>, protocol: &str) -> Event {
        let mut event = Event::new(
            EvidenceStatus::Incomplete,
            ProtocolIssue {
                reason: "synthetic_omission".into(),
                detail: IssueDetail::Fields(Vec::new()),
            },
        );
        event.session = session;
        event.protocol = Some(protocol.into());
        event
    }

    /// `event` as an event of `kind` with the same rendered data, as a
    /// plugin would build it.
    fn retyped(event: &Event, kind: EventKind) -> Event {
        let mut other = Event::open(kind, event.status, event.data_json());
        other.session = event.session;
        other.direction = event.direction;
        other.protocol = event.protocol.clone();
        other.stream_range = event.stream_range;
        other.related_events = event.related_events.clone();
        other.evidence = event.evidence.clone();
        other
    }

    fn map_message(sink: &mut DeepSink<'_>, bytes: &[u8]) -> Event {
        let (packet, captured) = captured_packet_at(1, 0, 0, 228, bytes, None);
        sink.augment_packet(&packet, &captured).unwrap();
        let mut event = message(1);
        event.evidence = Evidence::bytes(&EvidenceBytes::from_packet(
            bytes,
            PacketId {
                capture: sink.shared.map.namespace(),
                frame: 1,
                record_offset: 0,
            },
            0,
        ));
        event
    }

    /// A packet event and the captured packet the stream would hand over
    /// with it.
    fn captured_packet(
        frame: u64,
        offset: usize,
        bytes: &[u8],
        time: Option<i128>,
    ) -> (Event, CapturedPacket<'_>) {
        captured_packet_at(frame, frame * 100, offset, 228, bytes, time)
    }

    /// [`captured_packet`] at `record_offset`, on `link`.
    fn captured_packet_at(
        frame: u64,
        record_offset: u64,
        offset: usize,
        link: u32,
        bytes: &[u8],
        time: Option<i128>,
    ) -> (Event, CapturedPacket<'_>) {
        // Nanosecond ticks over a whole-second offset represent any test time
        // exactly, negative ones included.
        let timestamp = time.map(|ns| pcap_evidence_core::time::Timestamp {
            ticks: u64::try_from(ns.rem_euclid(1_000_000_000)).unwrap(),
            resolution: pcap_evidence_core::time::Resolution::Decimal(9),
            offset_seconds: i64::try_from(ns.div_euclid(1_000_000_000)).unwrap(),
        });
        assert_eq!(timestamp.map(|t| t.unix_nanos().unwrap()), time);
        let id = PacketId {
            capture: [3; 32],
            frame,
            record_offset,
        };
        let mut event = Event::new(
            EvidenceStatus::Observed,
            PacketObserved {
                frame,
                record_offset,
                data_offset: offset as u64,
                captured_length: bytes.len() as u32,
                original_length: bytes.len() as u32,
                link_type: link,
                section: 0,
                interface: 0,
                raw_timestamp: timestamp,
                packet_sha256: sha256::digest(bytes),
                warnings: Vec::new(),
                snaplen_truncated: false,
            },
        );
        event.evidence = Evidence::packets(vec![id]);
        let packet = CapturedPacket::new(id, link, offset as u64, timestamp, bytes);
        (event, packet)
    }
    fn record_packet(
        sink: &mut DeepSink<'_>,
        frame: u64,
        offset: usize,
        bytes: &[u8],
        time: Option<i128>,
    ) -> Result<Event> {
        let (event, packet) = captured_packet(frame, offset, bytes, time);
        sink.augment_packet(&event, &packet)
    }

    /// A TCP flow start from `a` to `b`. Text that is not an address can
    /// only reach the sink in data a plugin built, which names no endpoints.
    fn flow_start(session: u64, a: &str, b: &str) -> Event {
        let endpoint = |text: &str, port| {
            text.parse()
                .ok()
                .map(|address| pcap_evidence_core::wire::Endpoint { address, port })
        };
        let mut event = match (endpoint(a, 50000), endpoint(b, 179)) {
            (Some(a), Some(b)) => Event::new(
                EvidenceStatus::Candidate,
                FlowStart {
                    key: FlowKey {
                        scope: pcap_evidence_core::wire::Scope {
                            section: 0,
                            interface: 0,
                            link_interface: None,
                            vlans: Vec::new(),
                            tunnel: Default::default(),
                        },
                        transport: 6,
                        a,
                        b,
                    },
                    window_id: 1,
                    identity_basis: "observed_syn_candidate",
                },
            ),
            _ => Event::open(
                EventKind::FlowStart,
                EvidenceStatus::Candidate,
                Json::object([(
                    "key",
                    Json::object([
                        ("source_ip", a.into()),
                        ("source_port", 50000u16.into()),
                        ("destination_ip", b.into()),
                        ("destination_port", 179u16.into()),
                        ("transport", "tcp".into()),
                    ]),
                )]),
            ),
        };
        event.session = Some(session);
        event
    }

    fn normalized(event: &Event) -> &Json {
        event.extension("depth_bgp").unwrap()
    }

    #[test]
    fn captured_metadata_selects_latest_frame_across_reordered_spans_and_sealed_replay() {
        let mut keepalive = vec![255; 16];
        keepalive.extend_from_slice(&[0, 19, 4]);
        let segments = [&keepalive[..5], &keepalive[5..10], &keepalive[10..]];
        // The greatest contributing frame occurs first, middle and last in
        // reconstructed byte order. Neither end of the span list selects time.
        for frame_order in [[3usize, 1, 2], [1, 3, 2], [1, 2, 3]] {
            let mut chunks = [&[][..]; 3];
            for (segment, frame) in segments.iter().zip(frame_order) {
                chunks[frame - 1] = *segment;
            }
            let mut source: Vec<u8> = chunks.iter().flat_map(|c| c.iter().copied()).collect();
            source.push(b'x');
            for latest in [
                Some(-50),
                Some(0),
                Some(i128::from(i64::MIN)),
                None,
                // Exact, but outside the i64 nanoseconds a row can hold.
                Some(i128::from(i64::MAX) + 1),
                Some(i128::from(i64::MIN) - 1),
            ] {
                with_test_sink(Limits::default(), &source, |sink, root| {
                    let journal = root.join("metadata.journal");
                    sink.enable_bgp_journal(&journal, 8192).unwrap();
                    sink.augment(&flow_start(9, "198.51.100.1", "198.51.100.2"))
                        .unwrap();
                    let times = [Some(1000), Some(9000), latest];
                    let mut offset = 0;
                    let mut pieces = Vec::new();
                    for (index, chunk) in chunks.iter().enumerate() {
                        let frame = index as u64 + 1;
                        record_packet(sink, frame, offset, chunk, times[index]).unwrap();
                        pieces.push(EvidenceBytes::from_packet(
                            chunk,
                            PacketId {
                                capture: sink.shared.map.namespace(),
                                frame,
                                record_offset: frame * 100,
                            },
                            0,
                        ));
                        offset += chunk.len();
                    }
                    // An unrelated later packet is carried only in packet refs;
                    // it contributes no raw span and must not select message time.
                    record_packet(sink, 4, offset, b"x", Some(20000)).unwrap();
                    let mut raw = pieces[frame_order[0] - 1].clone();
                    raw.append(&pieces[frame_order[1] - 1], 4096).unwrap();
                    raw.append(&pieces[frame_order[2] - 1], 4096).unwrap();
                    assert_eq!(raw.data(), keepalive);
                    assert_eq!(
                        raw.spans()
                            .iter()
                            .map(|s| s.packet.frame)
                            .collect::<Vec<_>>(),
                        frame_order.map(|f| f as u64)
                    );
                    let mut event = message(1);
                    event.evidence = Evidence::bytes(&raw);
                    event.evidence.packets.push(PacketId {
                        capture: sink.shared.map.namespace(),
                        frame: 4,
                        record_offset: 400,
                    });
                    let output = sink.augment(&event).unwrap();
                    let expected = match latest {
                        Some(-50) => Some(-50),
                        Some(0) => Some(0),
                        Some(t) if t == i128::from(i64::MIN) => Some(i64::MIN),
                        _ => None,
                    };
                    assert_eq!(
                        get(normalized(&output), "observed_at_ns"),
                        Some(&expected.map_or(Json::Null, |t| t.to_string().into()))
                    );
                    assert_eq!(
                        get(normalized(&output), "peer"),
                        Some(&Json::from("198.51.100.1"))
                    );
                    assert_eq!(
                        get(normalized(&output), "local"),
                        Some(&Json::from("198.51.100.2"))
                    );
                    let basis = output.extension("depth_bgp_capture_metadata").unwrap();
                    assert_eq!(
                        get(basis, "time_available"),
                        Some(&Json::Bool(expected.is_some()))
                    );
                    sink.shared.map.verify_source().unwrap();
                    sink.bgp.journal.take().unwrap().seal().unwrap();
                    let archive = pcap_evidence_bgp::store::captured::replay(
                        &journal,
                        8192,
                        Limits::default(),
                    )
                    .unwrap();
                    assert_eq!(archive.observations.len(), 1);
                    assert_eq!(archive.observations[0].source().observed_at_ns, expected);
                    assert_eq!(
                        archive.observations[0].source().peer.as_deref(),
                        Some("198.51.100.1")
                    );
                    assert_eq!(
                        archive.observations[0].source().local.as_deref(),
                        Some("198.51.100.2")
                    );
                });
            }
        }
    }

    #[test]
    fn captured_endpoint_direction_missing_retention_and_cleanup_controls() {
        let mut keepalive = vec![255; 16];
        keepalive.extend_from_slice(&[0, 19, 4]);
        with_test_sink(Limits::default(), &keepalive, |sink, _| {
            let original = map_message(sink, &keepalive);
            sink.augment(&flow_start(9, "198.51.100.1", "198.51.100.2"))
                .unwrap();
            for (direction, expected) in [
                (Some(0), Some(("198.51.100.1", "198.51.100.2"))),
                (Some(1), Some(("198.51.100.2", "198.51.100.1"))),
                (None, None),
                (Some(2), None),
            ] {
                let mut event = original.clone();
                event.direction = direction;
                let output = sink.augment(&event).unwrap();
                if direction == Some(2) {
                    assert_eq!(
                        get(normalized(&output), "status"),
                        Some(&Json::from("rejected"))
                    );
                } else {
                    assert_eq!(
                        get(normalized(&output), "peer"),
                        Some(&expected.map_or(Json::Null, |e| e.0.into()))
                    );
                    assert_eq!(
                        get(normalized(&output), "local"),
                        Some(&expected.map_or(Json::Null, |e| e.1.into()))
                    );
                }
                assert_eq!(
                    get(
                        output.extension("depth_bgp_capture_metadata").unwrap(),
                        "endpoints_available"
                    ),
                    Some(&Json::Bool(expected.is_some()))
                );
            }
            let mut other_session = original.clone();
            other_session.session = Some(11);
            let output = sink.augment(&other_session).unwrap();
            assert_eq!(get(normalized(&output), "peer"), Some(&Json::Null));
            assert_eq!(get(normalized(&output), "local"), Some(&Json::Null));
            assert_eq!(
                get(normalized(&output), "observed_at_ns"),
                Some(&Json::Null)
            );
            for kind in [EventKind::FlowEnd, EventKind::Boundary] {
                let mut end = protocol_issue(Some(9), "bgp");
                end = retyped(&end, kind);
                sink.augment(&end).unwrap();
                let output = sink.augment(&original).unwrap();
                assert_eq!(get(normalized(&output), "peer"), Some(&Json::Null));
                // End the synthetic unavailable occurrence before ID reuse.
                let mut occurrence_end = end.clone();
                occurrence_end = retyped(&occurrence_end, EventKind::FlowEnd);
                sink.augment(&occurrence_end).unwrap();
                sink.augment(&flow_start(9, "2001:db8::1", "2001:db8::2"))
                    .unwrap();
                let output = sink.augment(&original).unwrap();
                assert_eq!(
                    get(normalized(&output), "peer"),
                    Some(&Json::from("2001:db8::1"))
                );
                assert_eq!(
                    get(normalized(&output), "local"),
                    Some(&Json::from("2001:db8::2"))
                );
            }
            let mut end = protocol_issue(Some(9), "bgp");
            end = retyped(&end, EventKind::FlowEnd);
            sink.augment(&end).unwrap();
            // Retention pressure on non-BGP flow starts preserves progress and
            // explicitly leaves skipped sessions unavailable, without borrowing.
            sink.bgp.flow_endpoints.clear();
            let starts = [
                flow_start(10, "192.0.2.1", "192.0.2.2"),
                flow_start(9, "198.51.100.1", "198.51.100.2"),
            ];
            // Both flows are already in their window, so only endpoint
            // retention meets the one-element budget.
            for start in &starts {
                sink.windows.start(start, &Limits::default()).unwrap();
            }
            sink.shared.limits.elements = 1;
            for start in &starts {
                sink.augment(start).unwrap();
            }
            assert_eq!(sink.bgp.flow_endpoints.len(), 1);
            sink.shared.limits.elements = Limits::default().elements;
            let output = sink.augment(&original).unwrap();
            assert_eq!(get(normalized(&output), "peer"), Some(&Json::Null));
            assert_eq!(
                get(
                    output.extension("depth_bgp_capture_metadata").unwrap(),
                    "endpoints_available"
                ),
                Some(&Json::Bool(false))
            );
            sink.augment(&flow_start(9, "invalid", "198.51.100.2"))
                .unwrap();
            assert!(!sink.bgp.flow_endpoints.contains_key(&9));
        });
    }

    #[test]
    fn a_closed_window_ends_only_its_own_sessions() {
        let mut keepalive = vec![255; 16];
        keepalive.extend_from_slice(&[0, 19, 4]);
        with_test_sink(Limits::default(), &keepalive, |sink, _| {
            let message = map_message(sink, &keepalive);
            let mut second = flow_start(11, "203.0.113.1", "203.0.113.2");
            if let Payload::FlowStart(start) = &mut second.data {
                start.window_id = 2;
            }
            sink.augment(&flow_start(9, "198.51.100.1", "198.51.100.2"))
                .unwrap();
            sink.augment(&second).unwrap();
            let boundary = |window_id| {
                Event::new(
                    EvidenceStatus::Incomplete,
                    Boundary {
                        reason: "eof",
                        window_id,
                        last_frame: 1,
                    },
                )
            };
            let peer = |sink: &mut DeepSink<'_>, session| {
                let mut event = message.clone();
                event.session = Some(session);
                event.direction = Some(0);
                let output = sink.augment(&event).unwrap();
                get(normalized(&output), "peer").cloned()
            };
            sink.augment(&boundary(1)).unwrap();
            assert_eq!(peer(sink, 11), Some(Json::from("203.0.113.1")));
            assert_eq!(peer(sink, 9), Some(Json::Null));
            sink.augment(&boundary(2)).unwrap();
            assert_eq!(peer(sink, 11), Some(Json::Null));
        });
    }

    #[test]
    fn more_open_window_sessions_than_the_budget_fail_instead_of_resetting() {
        let limits = Limits {
            elements: 2,
            ..Limits::default()
        };
        with_test_sink(limits, b"ab", |sink, _| {
            let start = |session, window_id| {
                let mut event = flow_start(session, "198.51.100.1", "198.51.100.2");
                if let Payload::FlowStart(start) = &mut event.data {
                    start.window_id = window_id;
                }
                event
            };
            sink.augment(&start(9, 1)).unwrap();
            sink.augment(&start(11, 2)).unwrap();
            sink.augment(&start(11, 2)).unwrap();
            let error = sink.augment(&start(13, 3)).unwrap_err();
            assert_eq!(error.field, "depth_window_sessions");
        });
    }

    #[test]
    fn more_iec104_sessions_than_the_budget_fail_instead_of_resetting() {
        // STARTDT act: an APCI whose state the session keeps.
        let startdt = [0x68, 0x04, 0x07, 0x00, 0x00, 0x00];
        let limits = Limits {
            active: 1,
            ..Limits::default()
        };
        with_test_sink(limits, &startdt, |sink, _| {
            let mut event = map_message(sink, &startdt);
            event.protocol = Some("iec104".into());
            sink.augment(&event).unwrap();
            let kept = sink.iec104.sessions[&9].json();
            event.session = Some(11);
            let error = sink.augment(&event).unwrap_err();
            assert_eq!(error.code, ErrorCode::LimitExceeded);
            assert_eq!(error.field, "depth_iec104_sessions");
            assert_eq!(sink.iec104.sessions[&9].json(), kept);
        });
    }

    #[test]
    fn packet_map_exact_disk_budget_and_one_below_include_capture_time() {
        with_test_sink(Limits::default(), b"ab", |_, root| {
            for budget in [ROW as u64 * 2, ROW as u64 * 2 - 1] {
                let path = root.join(format!("bounded-{budget}.map"));
                let mut map = PacketMap::create(
                    File::open(root.join("source.bin")).unwrap(),
                    &path,
                    budget,
                    u64::MAX,
                    "run",
                )
                .unwrap();
                map.record(&captured_packet(1, 0, b"a", Some(0)).1).unwrap();
                let result = map.record(&captured_packet(2, 1, b"b", Some(-1)).1);
                if budget == ROW as u64 * 2 {
                    result.unwrap();
                    assert_eq!(std::fs::metadata(&path).unwrap().len(), budget);
                } else {
                    assert_eq!(result.unwrap_err().field, "depth_packet_map_disk");
                    assert_eq!(std::fs::metadata(&path).unwrap().len(), ROW as u64);
                    assert_eq!(map.rows, 1);
                }
            }
        });
    }

    #[test]
    fn bgp_protocol_issue_scope_pending_and_identical_replay() {
        with_test_sink(Limits::default(), &[], |sink, _| {
            let mut iec = pcap_evidence_protocols::iec104::depth::Session::default();
            iec.active = Some(true);
            sink.iec104.sessions.insert(9, iec);
            let iec_before = sink.iec104.sessions[&9].json();
            // Non-BGP and sessionless issues cannot supply managed BGP scope.
            sink.augment(&protocol_issue(Some(9), "dnp3")).unwrap();
            sink.augment(&protocol_issue(None, "bgp")).unwrap();
            assert_eq!(sink.bgp.pending_count, 0);
            assert_eq!(sink.bgp.manager.active_sessions(), 0);

            // A known session needs no invented direction. Before its first
            // BGP message, keep the exact boundary without allocating state.
            let issue = protocol_issue(Some(9), "bgp");
            let record_id =
                bgp::event_record_id(&issue, &sink.shared.run_id, &sink.shared.limits).unwrap();
            sink.augment(&issue).unwrap();
            assert_eq!(sink.iec104.sessions[&9].json(), iec_before);
            assert_eq!(sink.bgp.pending_count, 1);
            assert_eq!(sink.bgp.pending_boundaries[&9][0].0, record_id);
            assert_eq!(sink.bgp.manager.active_sessions(), 0);
            sink.bgp.prepare_session(9, "first-message").unwrap();
            sink.bgp.seen.insert(9);
            let replay = sink.augment(&issue).unwrap();
            assert_eq!(sink.bgp.manager.summary(9).unwrap().gaps, 1);
            assert_eq!(sink.bgp.manager.summary(9).unwrap().generation, 0);
            assert_eq!(
                get(replay.extension("depth_bgp_boundary").unwrap(), "replayed"),
                Some(&Json::Bool(true))
            );
            assert_eq!(sink.iec104.sessions[&9].json(), iec_before);
            let mut transport_gap = issue;
            transport_gap = retyped(&transport_gap, EventKind::StreamGap);
            sink.augment(&transport_gap).unwrap();
            assert!(sink.iec104.sessions[&9].tainted);
            assert_eq!(sink.iec104.sessions[&9].active, None);
        });
    }

    #[test]
    fn bgp_boundary_admission_failure_is_fatal_and_atomic() {
        for kind in [
            EventKind::ProtocolIssue,
            EventKind::StreamGap,
            EventKind::StreamConflict,
        ] {
            let limits = Limits {
                elements: 1,
                ..Limits::default()
            };
            with_test_sink(limits, &[], |sink, root| {
                sink.enable_bgp_journal(&root.join("bgp.journal.partial"), 4096)
                    .unwrap();
                sink.bgp
                    .manager
                    .observe_gap(9, "first-gap".into(), "observed_gap".into())
                    .unwrap();
                sink.bgp.seen.insert(9);
                let mut event = protocol_issue(Some(9), "bgp");
                event = retyped(&event, kind);
                let error = sink.augment(&event).unwrap_err();
                assert_eq!(error.code, ErrorCode::LimitExceeded);
                assert_eq!(sink.bgp.manager.summary(9).unwrap().gaps, 1);
                assert_eq!(sink.bgp.manager.summary(9).unwrap().generation, 0);
            });
        }
    }

    #[test]
    fn bgp_preparation_failure_is_fatal_before_message_rejection() {
        let mut keepalive = vec![255; 16];
        keepalive.extend_from_slice(&[0, 19, 4]);
        let limits = Limits {
            elements: 1,
            ..Limits::default()
        };
        with_test_sink(limits, &keepalive, |sink, root| {
            sink.enable_bgp_journal(&root.join("bgp.journal.partial"), 4096)
                .unwrap();
            assert!(sink
                .bgp
                .retain_or_apply_boundary(
                    9,
                    "retained-gap".into(),
                    "observed_gap".into(),
                    &sink.shared.limits
                )
                .is_none());
            assert!(sink
                .bgp
                .retain_or_apply_boundary(
                    9,
                    "overflow-gap".into(),
                    "observed_gap".into(),
                    &sink.shared.limits
                )
                .is_none());
            assert!(sink.bgp.pending_overflow);
            let event = map_message(sink, &keepalive);
            let error = sink.augment(&event).unwrap_err();
            assert_eq!(error.code, ErrorCode::LimitExceeded);
            // Admission may retain the first gap, but cannot publish a rejected
            // source message or allow the owning analyze caller to seal.
            let summary = sink.bgp.manager.summary(9).unwrap();
            assert_eq!(summary.gaps, 1);
            assert_eq!(summary.session_events, 1);
            assert_eq!(summary.generation, 0);
        });
    }

    #[test]
    fn bgp_message_capacity_failure_propagates_through_event_sink() {
        let mut keepalive = vec![255; 16];
        keepalive.extend_from_slice(&[0, 19, 4]);
        for active in [1, 2] {
            let limits = Limits {
                active,
                ..Limits::default()
            };
            with_test_sink(limits, &keepalive, |sink, root| {
                let partial = root.join("bgp.journal.partial");
                sink.enable_bgp_journal(&partial, 4096).unwrap();
                let first = map_message(sink, &keepalive);
                // Packet mapping uses augment directly. This public emit must
                // be the first event actually forwarded to the inner sink.
                assert_eq!(EventSink::emit(sink, &first).unwrap(), 1);
                let before = sink.bgp.manager.snapshot(9).unwrap();
                assert_eq!(before.summary.session_events, 1);
                assert_eq!(before.summary.gaps, 0);
                let mut second = first.clone();
                second.session = Some(10);
                if active == 1 {
                    let error = EventSink::emit(sink, &second).unwrap_err();
                    assert_eq!(error.code, ErrorCode::LimitExceeded);
                    assert_eq!(error.field, "bgp_manager_active_sessions");
                    assert_eq!(sink.bgp.manager.snapshot(9).unwrap(), before);
                    assert!(!sink.bgp.manager.contains(10));
                    assert_eq!(sink.bgp.manager.active_sessions(), 1);
                    // The attempted source MESSAGE precedes manager admission
                    // in the journal. It remains unsealed recovery evidence;
                    // no caller here requests finish after the producer error.
                    assert!(partial.is_file());
                    assert!(!root.join("bgp.journal").exists());
                    let raw = std::fs::read(&partial).unwrap();
                    assert!(raw.len() < 4096);
                    assert_eq!(&raw[..8], b"PCBGP001");
                    // v1: fixed header, length-prefixed source label, then
                    // 73-byte record envelopes. The body starts with session.
                    let source_len = u32::from_le_bytes(raw[42..46].try_into().unwrap());
                    let mut offset = 46 + source_len as usize;
                    let mut scopes = Vec::new();
                    while offset < raw.len() {
                        assert_eq!(raw[offset], 1, "only raw MESSAGE carriers are retained");
                        let size =
                            u64::from_le_bytes(raw[offset + 1..offset + 9].try_into().unwrap());
                        scopes.push(u64::from_le_bytes(
                            raw[offset + 73..offset + 81].try_into().unwrap(),
                        ));
                        offset += 73 + size as usize;
                    }
                    assert_eq!(offset, raw.len());
                    assert_eq!(scopes, [9, 10]);
                    let error = pcap_evidence_bgp::store::captured::replay(
                        &partial,
                        4096,
                        Limits::default(),
                    )
                    .unwrap_err();
                    assert_eq!(error.code, ErrorCode::Truncated);
                    assert_eq!(error.field, "bgp_journal_record");
                    // Identical replay is still accepted. The returned inner
                    // count proves the failed second event was not forwarded.
                    assert_eq!(EventSink::emit(sink, &first).unwrap(), 2);
                    assert_eq!(sink.bgp.manager.snapshot(9).unwrap(), before);
                } else {
                    assert_eq!(EventSink::emit(sink, &second).unwrap(), 2);
                    assert_eq!(sink.bgp.manager.active_sessions(), 2);
                    assert_eq!(sink.bgp.manager.snapshot(9).unwrap(), before);
                    assert_eq!(sink.bgp.manager.summary(10).unwrap().session_events, 1);
                    assert_eq!(sink.bgp.manager.summary(10).unwrap().gaps, 0);
                    sink.shared.map.verify_source().unwrap();
                    sink.bgp.journal.take().unwrap().seal().unwrap();
                    let archive = pcap_evidence_bgp::store::captured::replay(
                        &partial,
                        4096,
                        Limits::default(),
                    )
                    .unwrap();
                    assert_eq!(archive.sessions.len(), 2);
                    assert_eq!(archive.messages, 2);
                    assert_eq!(archive.boundaries, 0);
                    assert_eq!(archive.rejected_records, 0);
                }
            });
        }
    }

    #[test]
    fn record_identity_is_replay_stable_but_occurrence_specific() {
        let limits = Limits::default();
        let first = message(1);
        let second = message(2);
        let original = bgp::event_record_id(&first, "run", &limits).unwrap();

        assert_eq!(
            original,
            bgp::event_record_id(&first.clone(), "run", &limits).unwrap()
        );
        assert_ne!(
            original,
            bgp::event_record_id(&second, "run", &limits).unwrap()
        );
    }

    #[test]
    fn preclassification_boundaries_do_not_consume_bgp_session_capacity() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "pcap-depth-sink-boundary-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&root).unwrap();
        let source_path = root.join("source.pcap");
        let map_path = root.join("packet.map");
        std::fs::write(&source_path, []).unwrap();
        let source = File::open(&source_path).unwrap();
        let mut inner = NullSink::default();
        let mut sink = DeepSink::new(
            &mut inner,
            source,
            &map_path,
            4096,
            u64::MAX,
            Limits::default(),
            Context::default(),
        )
        .unwrap();

        assert!(sink
            .bgp
            .retain_or_apply_boundary(7, "gap-7".into(), "test gap".into(), &sink.shared.limits)
            .is_none());
        assert_eq!(sink.bgp.manager.active_sessions(), 0);
        assert_eq!(sink.bgp.pending_count, 1);

        sink.bgp.prepare_session(7, "message-7").unwrap();
        assert_eq!(sink.bgp.manager.active_sessions(), 1);
        assert_eq!(sink.bgp.manager.summary(7).unwrap().gaps, 1);
        assert_eq!(sink.bgp.pending_count, 0);

        drop(sink);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn complete_capture_namespace_is_reverified_before_publication() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "pcap-depth-source-identity-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&root).unwrap();
        let source_path = root.join("source.pcap");
        let map_path = root.join("packet.map");
        std::fs::write(&source_path, b"original capture").unwrap();
        let source = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&source_path)
            .unwrap();
        let mut map = PacketMap::create(source, &map_path, 4096, u64::MAX, "run").unwrap();
        assert_eq!(map.namespace(), sha256::digest(b"original capture"));
        std::fs::write(&source_path, b"changed capture!").unwrap();
        let error = map.verify_source().unwrap_err();
        assert_eq!(error.code, ErrorCode::SourceMismatch);
        drop(map);
        // The source budget holds for every whole-source pass: a source of
        // exactly the budget is read, one byte more is refused, at creation
        // and when the source grows before verification.
        let length = b"changed capture!".len() as u64;
        for (budget, accepted) in [(length, true), (length - 1, false)] {
            let path = root.join(format!("budget-{budget}.map"));
            let created = PacketMap::create(
                File::open(&source_path).unwrap(),
                &path,
                4096,
                budget,
                "run",
            );
            match accepted {
                true => drop(created.unwrap()),
                false => {
                    let error = created.err().unwrap();
                    assert_eq!(
                        (error.code, error.field),
                        (ErrorCode::LimitExceeded, "source_bytes")
                    );
                }
            }
        }
        let path = root.join("grows.map");
        let mut map = PacketMap::create(
            File::open(&source_path).unwrap(),
            &path,
            4096,
            length,
            "run",
        )
        .unwrap();
        std::fs::write(&source_path, b"changed capture!+").unwrap();
        let error = map.verify_source().unwrap_err();
        assert_eq!(
            (error.code, error.field),
            (ErrorCode::LimitExceeded, "source_bytes")
        );
        drop(map);
        std::fs::remove_dir_all(root).unwrap();
    }

    fn span_of(sink: &DeepSink<'_>, bytes: &[u8], frame: u64, start: usize) -> Evidence {
        Evidence::bytes(&EvidenceBytes::from_packet(
            bytes,
            PacketId {
                capture: sink.shared.map.namespace(),
                frame,
                record_offset: frame * 100,
            },
            start,
        ))
    }

    #[test]
    fn packet_rows_come_from_the_carried_bytes_without_reading_the_source() {
        // The source holds none of the packet's bytes: a row written from a
        // source read would fail; one written from the carried bytes does not.
        with_test_sink(Limits::default(), &[], |sink, _| {
            let output = record_packet(sink, 1, 0, b"abc", Some(5)).unwrap();
            assert_eq!(output.kind(), EventKind::Packet);
            assert_eq!(sink.shared.map.rows, 1);
            // Materialising the span is the read, and it is refused.
            let limits = sink.shared.limits.clone();
            let evidence = span_of(sink, b"bc", 1, 1);
            assert_eq!(
                sink.shared
                    .map
                    .materialize(&evidence, &limits)
                    .unwrap_err()
                    .code,
                ErrorCode::Io
            );
        });
    }

    #[test]
    fn a_packet_changed_after_the_pass_is_refused_when_its_span_is_materialised() {
        with_test_sink(Limits::default(), b"abcdef", |sink, root| {
            record_packet(sink, 1, 0, b"abc", None).unwrap();
            record_packet(sink, 2, 3, b"def", None).unwrap();
            let limits = sink.shared.limits.clone();
            let first = span_of(sink, b"bc", 1, 1);
            let second = span_of(sink, b"ef", 2, 1);
            assert_eq!(
                sink.shared
                    .map
                    .materialize(&second, &limits)
                    .unwrap()
                    .data(),
                b"ef"
            );
            // The second packet changes in place; the first does not.
            std::fs::write(root.join("source.bin"), b"abcdXf").unwrap();
            assert_eq!(
                sink.shared.map.materialize(&first, &limits).unwrap().data(),
                b"bc"
            );
            let error = sink.shared.map.materialize(&second, &limits).unwrap_err();
            assert_eq!(error.code, ErrorCode::SourceMismatch);
            assert_eq!(error.field, "depth_source");
            assert_eq!(error.offset, 3);
            assert_eq!(error.detail, "packet no longer matches producer");
            assert_eq!(
                sink.shared.map.verify_source().unwrap_err().code,
                ErrorCode::SourceMismatch
            );
        });
    }

    #[test]
    fn zigbee_link_frames_are_decoded_from_the_carried_bytes() {
        // A data frame, then a header the decoder refuses: either outcome
        // must come from the bytes the packet event carried.
        let frames: [&[u8]; 2] = [
            &[0x41, 0x88, 7, 0x34, 0x12, 0xff, 0xff, 0, 0, 1, 2],
            &[0x41],
        ];
        // The source does not hold these bytes, so no outcome can come from it.
        with_test_sink(Limits::default(), &[], |sink, _| {
            for (index, bytes) in frames.into_iter().enumerate() {
                for link in [195u32, 230, 228] {
                    let frame = sink.shared.map.rows + 1;
                    let (event, packet) =
                        captured_packet_at(frame, frame * 100, index, link, bytes, None);
                    let output = sink.augment_packet(&event, &packet).unwrap();
                    let observed = output.extension("depth_observation");
                    if link == 228 {
                        assert!(observed.is_none());
                        continue;
                    }
                    let raw = EvidenceBytes::from_packet(
                        bytes,
                        PacketId {
                            capture: sink.shared.map.namespace(),
                            frame,
                            record_offset: frame * 100,
                        },
                        0,
                    );
                    let expected = outcome(pcap_evidence_protocols::zigbee::decode(
                        &raw,
                        link == 195,
                        &sink.shared.limits,
                    ));
                    assert_eq!(observed, Some(&expected));
                }
            }
        });
    }

    #[test]
    fn a_packet_event_without_its_bytes_is_refused() {
        with_test_sink(Limits::default(), b"abc", |sink, _| {
            let (event, _) = captured_packet(1, 0, b"abc", None);
            let error = EventSink::emit(sink, &event).unwrap_err();
            assert_eq!(error.code, ErrorCode::Invariant);
            assert_eq!(error.field, "depth_packet");
            assert_eq!(sink.shared.map.rows, 0);
        });
    }

    #[test]
    fn packet_bytes_with_another_event_are_refused_before_anything_is_recorded() {
        with_test_sink(Limits::default(), b"abc", |sink, _| {
            let (event, packet) = captured_packet(1, 0, b"abc", None);
            for kind in [EventKind::CaptureComplete, EventKind::Diagnostic] {
                let other = retyped(&event, kind);
                let error = EventSink::emit_packet(sink, &other, &packet).unwrap_err();
                assert_eq!(error.code, ErrorCode::SourceMismatch);
                assert_eq!(sink.shared.map.rows, 0);
            }
        });
    }

    #[test]
    fn finish_binds_the_analysed_bytes_to_the_source() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "pcap-depth-source-binding-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&root).unwrap();
        let source_path = root.join("source.pcap");
        std::fs::write(&source_path, b"original capture").unwrap();
        for (index, analysed) in [b"original capture", b"changed capture!"]
            .into_iter()
            .enumerate()
        {
            let mut inner = NullSink::default();
            let sink = DeepSink::new(
                &mut inner,
                File::open(&source_path).unwrap(),
                &root.join(format!("packet-{index}.map")),
                4096,
                u64::MAX,
                Limits::default(),
                Context::default(),
            )
            .unwrap();
            // The source is unchanged; only what the stream read differs.
            let result = sink.finish(&sha256::digest(analysed));
            if index == 0 {
                assert!(result.unwrap().is_none());
            } else {
                let error = result.unwrap_err();
                assert_eq!(error.code, ErrorCode::SourceMismatch);
                assert_eq!(error.field, "depth_source");
                assert_eq!(error.detail, "capture changed during analysis");
            }
        }
        std::fs::remove_dir_all(root).unwrap();
    }
}
