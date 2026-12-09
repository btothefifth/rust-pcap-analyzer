//! One pass over one sealed capture, published as one directory.
//!
//! The pass reads the capture once through the shared [`LayerWalk`] (no
//! application decoder and no stream reassembly) and writes:
//!
//! - `range-index.bin`: every record by offset, length and SHA-256 ([`crate::range`]);
//! - `sessions.ndjson`: one `pcap-evidence.session-record.v1` line per session,
//!   in birth-frame order;
//! - `session-frames.bin`: the frames of every session, little-endian `u64`s,
//!   session after session; a record names its slice by offset and count;
//! - `unassigned-frames.ndjson`: one `pcap-evidence.unassigned-frame.v1` line per
//!   packet that belongs to no session, with the reason;
//! - `receipt.json`: the `pcap-evidence.ingest-receipt.v1` that binds them.
//!
//! Every packet frame appears exactly once, in a session's frames or as an
//! unassigned frame. Session identities need the source digest, so none
//! exists before the end of the capture and an aborted run publishes nothing.
//!
//! Under `<root>`, `runs/<run>/` is the published directory for one object
//! version and profile, renamed into place whole; `versions/<object>` binds an
//! object version to the source bytes first indexed for it; `work/` holds each
//! run's scratch space, removed when the run ends.
use crate::community_id::{icmp_ports, Ports};
use crate::config::{IndexCodec, IndexConfig, IndexEncoder};
use crate::ledger::{End, Ledger, Outcome, Session, Unit};
use crate::range::{RangeIndex, RangeWriter};
use crate::sort::{Charged, DiskBudget, ExternalSort};
use pcap_evidence_core::capture::{CaptureReader, HashReader};
use pcap_evidence_core::codec::Decoder;
use pcap_evidence_core::json::Json;
use pcap_evidence_core::pipeline::{
    Arrival, Contexts, Decoder as WalkDecoder, Diagnostic, EvictionPolicy, LayerWalk, Layered,
    LinkFrame, OnError, Overflow, Packet, PacketDisposition, PacketObserver, PacketStart,
    TransportMetadata, Transports, WalkConfig,
};
use pcap_evidence_core::provenance::PacketId;
use pcap_evidence_core::reassembly::ReassemblyEvent;
use pcap_evidence_core::tcp::FlowKey;
use pcap_evidence_core::wire::{ChecksumPolicy, Datagram, Endpoint, TcpSegment, UdpDatagram};
use pcap_evidence_core::{hex, publish, sha256, Error, ErrorCode, Result};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub const IMPLEMENTATION: &str = "pcap-evidence-index/0.1.0";
pub const RANGE_INDEX: &str = "range-index.bin";
pub const SESSIONS: &str = "sessions.ndjson";
pub const SESSION_FRAMES: &str = "session-frames.bin";
pub const UNASSIGNED: &str = "unassigned-frames.ndjson";
pub const RECEIPT: &str = "receipt.json";
/// The largest receipt read back from an earlier run.
const MAX_RECEIPT_BYTES: usize = 1 << 20;
/// The largest scope key a session record carries.
const MAX_SCOPE_KEY: usize = 1 << 16;
/// Known limits of what the index decides, carried by every receipt.
const LIMITATIONS: [&str; 5] = [
    "tcp_late_syn_after_data_not_rechecked",
    "tcp_clock_reversal_not_reconciled",
    "tcp_tuples_also_end_after_idle_frames",
    "ip_protocols_without_ports_unassigned",
    "no_application_protocol_probe",
];

/// What a build published, or found already published.
#[derive(Debug)]
pub struct Built {
    pub directory: PathBuf,
    /// The receipt, without a trailing newline.
    pub receipt: String,
    /// The run directory already held this exact index.
    pub reused: bool,
}

/// Index `source` under `root`. A run whose directory already exists is
/// verified against `source` and returned as it is.
pub fn build(source: &Path, root: &Path, config: &IndexConfig) -> Result<Built> {
    config.validate()?;
    // Refused before reading when the length is known; the read stops at the
    // budget too, for a source that grows while it is read.
    if fs::metadata(source)?.len() > config.max_source_bytes {
        return Err(Error::limit("source_bytes"));
    }
    refuse_compressed(source)?;
    let run = run_key(config)?;
    let runs = root.join("runs");
    let directory = runs.join(hex::encode(&run));
    for dir in [&runs, &root.join("versions"), &root.join("work")] {
        fs::create_dir_all(dir)?;
    }
    if directory.exists() {
        return existing(&directory, source, root, config);
    }
    let work = Work::create(root)?;
    let (outputs, source_bytes, source_sha256) = pass(source, &work.path, config)?;
    bind_version(root, &work.path, config, source_bytes, &source_sha256)?;
    for name in [RANGE_INDEX, SESSIONS, SESSION_FRAMES, UNASSIGNED, RECEIPT] {
        File::open(outputs.join(name))?.sync_all()?;
    }
    publish::sync_directory(&outputs)?;
    match fs::rename(&outputs, &directory) {
        Ok(()) => {
            publish::sync_directory(&runs)?;
            let receipt = String::from_utf8(publish::read_bounded(
                &directory.join(RECEIPT),
                MAX_RECEIPT_BYTES,
            )?)
            .map_err(|_| Error::new(ErrorCode::Invariant, 0, "receipt", "not UTF-8"))?;
            Ok(Built {
                directory,
                receipt: receipt.trim_end().to_owned(),
                reused: false,
            })
        }
        // A concurrent run of the same object version and profile won.
        Err(_) if directory.join(RECEIPT).exists() => existing(&directory, source, root, config),
        Err(e) => Err(e.into()),
    }
}

/// The run directory's name: the object version and every output-affecting
/// setting, so the directory is known before the source is read.
fn run_key(config: &IndexConfig) -> Result<[u8; 32]> {
    let mut e = IndexEncoder::default();
    e.text("pcap-evidence.index-run.v1")?;
    e.text(IMPLEMENTATION)?;
    config.object.encode(&mut e)?;
    e.bytes(&config.profile()?)?;
    Ok(sha256::digest(&e.0))
}

/// Verify a published run against `source`, and return its receipt.
fn existing(directory: &Path, source: &Path, root: &Path, config: &IndexConfig) -> Result<Built> {
    let receipt_path = directory.join(RECEIPT);
    if !receipt_path.exists() {
        return Err(Error::new(
            ErrorCode::OutputExists,
            0,
            "run_directory",
            "a run directory without a receipt exists",
        ));
    }
    let index = RangeIndex::open(&directory.join(RANGE_INDEX))?;
    let (bytes, digest) = hash_source(source, config.max_source_bytes)?;
    if index.object != config.object || index.source_bytes != bytes || index.source_sha256 != digest
    {
        return Err(version_mismatch());
    }
    check_binding(root, config, bytes, &digest)?;
    let receipt = publish::read_bounded(&receipt_path, MAX_RECEIPT_BYTES)?;
    Ok(Built {
        directory: directory.to_owned(),
        receipt: String::from_utf8(receipt)
            .map_err(|_| Error::new(ErrorCode::InvalidIndex, 0, "receipt", "not UTF-8"))?
            .trim_end()
            .to_owned(),
        reused: true,
    })
}

fn version_mismatch() -> Error {
    Error::new(
        ErrorCode::SourceMismatch,
        0,
        "object_version",
        "these source bytes differ from the bytes first indexed for this object version",
    )
}

fn binding_path(root: &Path, config: &IndexConfig) -> Result<PathBuf> {
    let mut e = IndexEncoder::default();
    config.object.encode(&mut e)?;
    Ok(root
        .join("versions")
        .join(hex::encode(&sha256::digest(&e.0))))
}

fn binding_bytes(bytes: u64, digest: &[u8; 32]) -> Vec<u8> {
    let mut b = bytes.to_le_bytes().to_vec();
    b.extend_from_slice(digest);
    b
}

/// Refuse source bytes that differ from the bytes bound to the object version.
fn check_binding(root: &Path, config: &IndexConfig, bytes: u64, digest: &[u8; 32]) -> Result<()> {
    let path = binding_path(root, config)?;
    match publish::read_bounded(&path, 64) {
        Ok(found) if found == binding_bytes(bytes, digest) => Ok(()),
        Ok(_) => Err(version_mismatch()),
        Err(e) if e.code == ErrorCode::Io && !path.exists() => Ok(()),
        Err(e) => Err(e),
    }
}

/// Bind the object version to these source bytes, or check an earlier binding.
/// The binding is linked into place, so of two runs that race, one binds and
/// the other is checked against it.
fn bind_version(
    root: &Path,
    work: &Path,
    config: &IndexConfig,
    bytes: u64,
    digest: &[u8; 32],
) -> Result<()> {
    let path = binding_path(root, config)?;
    let staged = work.join("binding");
    publish::write_new(&staged, &binding_bytes(bytes, digest))?;
    match fs::hard_link(&staged, &path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            check_binding(root, config, bytes, digest)
        }
        Err(e) => Err(e.into()),
    }
}

/// The source's length and SHA-256, within the source budget.
fn hash_source(source: &Path, max: u64) -> Result<(u64, [u8; 32])> {
    let mut reader = HashReader::new(File::open(source)?, max);
    let copied = io::copy(&mut reader, &mut io::sink());
    if let Err(e) = copied {
        return Err(reader.cause(e.into()));
    }
    Ok((reader.bytes_read(), reader.finalize()))
}

/// Refuse a compressed capture by its magic: the index reads only the bytes
/// of the object it was given, never a decompressed copy of them.
fn refuse_compressed(source: &Path) -> Result<()> {
    let mut head = [0u8; 6];
    let mut file = File::open(source)?;
    let mut filled = 0;
    while filled < head.len() {
        match file.read(&mut head[filled..])? {
            0 => break,
            n => filled += n,
        }
    }
    let head = &head[..filled];
    let format = [
        (&[0x1f, 0x8b][..], "gzip"),
        (&[0x28, 0xb5, 0x2f, 0xfd][..], "zstd"),
        (&[0x04, 0x22, 0x4d, 0x18][..], "lz4"),
        (&b"BZh"[..], "bzip2"),
        (&[0xfd, b'7', b'z', b'X', b'Z', 0x00][..], "xz"),
    ]
    .into_iter()
    .find(|(magic, _)| head.starts_with(magic));
    match format {
        Some((_, name)) => Err(Error::new(
            ErrorCode::BadMagic,
            0,
            "compressed_capture",
            format!("a {name}-compressed capture; index the uncompressed object"),
        )),
        None => Ok(()),
    }
}

/// A run's scratch directory, removed with everything in it when dropped.
struct Work {
    path: PathBuf,
}

impl Work {
    fn create(root: &Path) -> Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = root.join("work").join(format!(
            "{}-{nanos}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path)?;
        let work = Self { path };
        fs::create_dir(work.path.join("out"))?;
        fs::create_dir(work.path.join("sort"))?;
        Ok(work)
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn walk_config(config: &IndexConfig, namespace: [u8; 32]) -> WalkConfig {
    WalkConfig {
        capture: namespace,
        checksum_policy: config.checksum_policy,
        decoder: WalkDecoder::Layered(Layered {
            max_tunnel_depth: config.max_tunnel_depth,
            max_scope_hops: None,
            rejected_tunnel_udp: true,
            transports: Transports::MetadataFirst,
        }),
        // No payload is reassembled, so no loss is accounted.
        loss_witnesses: false,
        contexts: Contexts {
            limits: config.fragment_limits(),
            outer: None,
            max: config.max_fragment_contexts,
            overflow: Overflow::EvictOldest,
            fragments_only: false,
            on_error: OnError::Reset,
        },
    }
}

/// Read the capture once and write every output into `work/out`. Returns the
/// output directory, the source length and its SHA-256.
fn pass(source: &Path, work: &Path, config: &IndexConfig) -> Result<(PathBuf, u64, [u8; 32])> {
    let out = work.join("out");
    let sort = work.join("sort");
    let budget = DiskBudget::new(config.max_work_bytes);
    let memory = config.sort_memory_bytes / 3;
    let mut range =
        RangeWriter::create(&out.join(RANGE_INDEX), &budget, config.max_metadata_records)?;
    let mut state = Pass {
        ledger: Ledger::new(config),
        rows: ExternalSort::new(&sort, "rows", memory, &budget),
        unassigned: ExternalSort::new(&sort, "unassigned", memory, &budget),
        sessions: ExternalSort::new(&sort, "sessions", memory, &budget),
        policy: config.checksum_policy,
        frame: 0,
        time: None,
        group: Vec::new(),
        pending: BTreeMap::new(),
        reason: None,
        finishing: false,
        session_count: 0,
        late_syn: 0,
    };
    let mut object = IndexEncoder::default();
    config.object.encode(&mut object)?;
    let mut walk = LayerWalk::new(walk_config(config, sha256::digest(&object.0)));
    let reader = HashReader::new(File::open(source)?, config.max_source_bytes);
    let mut reader = CaptureReader::new(reader, config.reader_limits(), config.parse_mode)?;
    let mut records = 0u64;
    let mut packets = 0u64;
    let result = (|| -> Result<()> {
        while let Some(record) = reader.next_record()? {
            records += 1;
            range.record(&record)?;
            let Some(packet) = Packet::of(&record) else {
                continue;
            };
            packets += 1;
            let time = packet.meta.timestamp.and_then(|t| t.unix_nanos().ok());
            state.ledger.sweep(packet.meta.frame, time)?;
            walk.packet(&packet, &mut state, &mut Forward)?;
            state.settle_walk()?;
        }
        state.finishing = true;
        walk.finish(&mut state)?;
        state.settle_pending()?;
        state.ledger.finish()?;
        state.flush_ended()
    })();
    let read = reader.into_inner();
    result.map_err(|e| read.cause(e))?;
    let source_bytes = read.bytes_read();
    let source_sha256 = read.finalize();
    if range.packet_entries() != packets {
        return Err(Error::new(
            ErrorCode::Invariant,
            0,
            "range_index_entries",
            "count",
        ));
    }
    range.finish(&config.object, source_bytes, &source_sha256, records)?;
    let Pass {
        ledger,
        rows,
        unassigned,
        sessions,
        session_count,
        late_syn,
        ..
    } = state;
    let identity = Identity {
        capture_point: config.capture_point_bytes()?,
        source: source_sha256,
    };
    let (assigned, session_lines) = write_sessions(&out, &budget, sessions, rows, &identity)?;
    let unassigned = write_unassigned(&out, &budget, unassigned)?;
    if assigned + unassigned != packets || session_lines != session_count {
        return Err(Error::new(
            ErrorCode::Invariant,
            0,
            "frame_accounting",
            "every packet frame must appear exactly once",
        ));
    }
    let mut outputs = Vec::new();
    for (name, schema) in [
        (RANGE_INDEX, "pcap-evidence.range-index.v1"),
        (SESSIONS, "pcap-evidence.session-record.v1"),
        (SESSION_FRAMES, "pcap-evidence.session-frames.v1"),
        (UNASSIGNED, "pcap-evidence.unassigned-frame.v1"),
    ] {
        let (bytes, digest) = hash_source(&out.join(name), u64::MAX)?;
        outputs.push(Json::object([
            ("name", name.into()),
            ("format", schema.into()),
            ("bytes", Json::int(bytes)),
            ("sha256", hex::encode(&digest).into()),
        ]));
    }
    let receipt = Json::object([
        ("schema", "pcap-evidence.ingest-receipt.v1".into()),
        ("implementation", IMPLEMENTATION.into()),
        ("run", hex::encode(&run_key(config)?).into()),
        ("object", config.object.json()),
        (
            "source",
            Json::object([
                ("bytes", Json::int(source_bytes)),
                ("sha256", hex::encode(&source_sha256).into()),
                ("records", Json::int(records)),
                ("packets", Json::int(packets)),
            ]),
        ),
        (
            "capture_point",
            Json::object([
                (
                    "declared",
                    config
                        .capture_point
                        .as_deref()
                        .map_or(Json::Null, Json::from),
                ),
                (
                    "sha256",
                    hex::encode(&sha256::digest(&identity.capture_point)).into(),
                ),
            ]),
        ),
        ("profile", config.profile_json()?),
        ("outputs", Json::array(outputs)),
        (
            "sessions",
            Json::object([
                ("records", Json::int(session_count)),
                ("peak_open", Json::int(ledger.peak_sessions)),
                ("ledger_cuts", Json::int(ledger.cuts)),
                ("tcp_late_syn_after_data", Json::int(late_syn)),
            ]),
        ),
        (
            "frames",
            Json::object([
                ("assigned", Json::int(assigned)),
                ("unassigned", Json::int(unassigned)),
            ]),
        ),
        ("limitations", Json::array(LIMITATIONS.map(Json::from))),
    ]);
    let mut file = Charged::create(&out.join(RECEIPT), &budget)?;
    file.write_all(receipt.encode().as_bytes())?;
    file.write_all(b"\n")?;
    file.finish()?;
    Ok((out, source_bytes, source_sha256))
}

/// The inputs every session identity shares.
struct Identity {
    capture_point: Vec<u8>,
    source: [u8; 32],
}

impl Identity {
    /// A session's identity: the capture point, the epoch and the member the
    /// session was born in (for one sealed capture, member 0 of an epoch named
    /// by its own digest), its birth frame and its scope key.
    fn of(&self, birth: u64, scope_key: &[u8]) -> Result<[u8; 32]> {
        let mut e = IndexEncoder::default();
        e.text("pcap-evidence.session-identity.v1")?;
        e.bytes(&self.capture_point)?;
        e.hash(&self.source);
        e.u32(0);
        e.hash(&self.source);
        e.u64(birth);
        e.bytes(scope_key)?;
        Ok(sha256::digest(&e.0))
    }
}

/// The transport, scope and canonical endpoint pair, as identities hash them.
pub fn scope_key(protocol: u8, key: &FlowKey) -> Result<Vec<u8>> {
    let mut e = IndexEncoder::default();
    e.u8(protocol);
    e.u32(key.scope.section);
    e.u32(key.scope.interface);
    e.option_u32(key.scope.link_interface);
    e.u32(key.scope.vlans.len() as u32);
    for vlan in &key.scope.vlans {
        e.u16(*vlan);
    }
    e.u32(key.scope.tunnel.len() as u32);
    for hop in key.scope.tunnel.hops() {
        hop.encode(&mut e)?;
    }
    key.a.encode(&mut e);
    key.b.encode(&mut e);
    Ok(e.0)
}

fn endpoint_json(endpoint: &Endpoint) -> Json {
    Json::object([
        ("address", endpoint.address.to_string().into()),
        ("port", endpoint.port.into()),
    ])
}

fn transport_name(protocol: u8) -> &'static str {
    match protocol {
        1 => "icmp",
        6 => "tcp",
        17 => "udp",
        58 => "icmpv6",
        132 => "sctp",
        _ => "other",
    }
}

/// A session's record fields that are known when it ends, without the outer
/// braces: everything but the identity and the frame slice.
fn session_body(s: &Session) -> String {
    let (initiator, responder) = if s.initiator == 0 {
        (&s.key.a, &s.key.b)
    } else {
        (&s.key.b, &s.key.a)
    };
    let i = s.initiator;
    let r = 1 - i;
    let pair = |v: [u64; 2]| {
        Json::object([
            ("initiator", Json::int(v[i])),
            ("responder", Json::int(v[r])),
        ])
    };
    let flags =
        |v: [bool; 2]| Json::object([("initiator", v[i].into()), ("responder", v[r].into())]);
    let tcp = s.tcp.as_ref().map_or(Json::Null, |t| {
        Json::object([
            ("syn_observed", flags(t.syn_observed())),
            ("fin_observed", flags(t.fin_observed())),
            ("reset_observed", t.reset_observed().into()),
            ("closed", t.closed().into()),
            ("midstream", t.midstream().into()),
            ("late_syn_after_data", s.late_syn_after_data.into()),
            (
                "anomalies",
                Json::array(t.anomalies().iter().copied().map(Json::from)),
            ),
        ])
    });
    let body = Json::object([
        ("birth_frame", Json::int(s.birth_frame)),
        ("transport", transport_name(s.protocol).into()),
        ("protocol", s.protocol.into()),
        ("community_id", s.community_id.as_str().into()),
        (
            "scope",
            Json::object([
                ("section", s.key.scope.section.into()),
                ("interface", s.key.scope.interface.into()),
                (
                    "link_interface",
                    s.key.scope.link_interface.map_or(Json::Null, Json::from),
                ),
                (
                    "vlans",
                    Json::array(s.key.scope.vlans.iter().copied().map(Json::from)),
                ),
                (
                    "tunnel_path",
                    Json::array(s.key.scope.tunnel.v1_labels().into_iter().map(Json::from)),
                ),
            ]),
        ),
        ("initiator", endpoint_json(initiator)),
        ("responder", endpoint_json(responder)),
        ("packets", pair(s.packets)),
        ("payload_bytes", pair(s.bytes)),
        ("first_timestamp_ns", Json::opt_int(s.first_ns)),
        ("last_timestamp_ns", Json::opt_int(s.last_ns)),
        (
            "packets_without_timestamp",
            Json::int(s.packets_without_timestamp),
        ),
        ("last_frame", Json::int(s.last_frame)),
        (
            "end",
            Json::object([
                ("reason", s.end.as_str().into()),
                (
                    "frame",
                    match s.end {
                        End::LedgerCut { frame } => Json::int(frame),
                        _ => Json::Null,
                    },
                ),
            ]),
        ),
        ("tcp", tcp),
    ])
    .encode();
    body[1..body.len() - 1].to_owned()
}

/// Merge the sessions with their frame rows: `sessions.ndjson` and
/// `session-frames.bin`. Returns the frames and the sessions written.
fn write_sessions(
    out: &Path,
    budget: &DiskBudget,
    sessions: ExternalSort,
    rows: ExternalSort,
    identity: &Identity,
) -> Result<(u64, u64)> {
    let mut sessions = sessions.finish()?;
    let mut rows = rows.finish()?;
    let mut lines = Charged::create(&out.join(SESSIONS), budget)?;
    let mut frames = Charged::create(&out.join(SESSION_FRAMES), budget)?;
    let mut next = rows.next_item()?;
    let (mut written, mut count) = (0u64, 0u64);
    while let Some((birth, payload)) = sessions.next_item()? {
        let birth = birth as u64;
        let mut d = Decoder::<IndexCodec>::new(&payload);
        let scope_key = d.bytes(MAX_SCOPE_KEY)?;
        let predecessor = if d.boolean()? { Some(d.u64()?) } else { None };
        let body = std::str::from_utf8(d.take(payload.len() - d.position())?)
            .map_err(|_| Error::new(ErrorCode::Invariant, 0, "session_body", "not UTF-8"))?;
        let offset = written;
        while let Some((key, _)) = next {
            let row_birth = (key >> 64) as u64;
            if row_birth > birth {
                break;
            }
            if row_birth < birth {
                return Err(Error::new(
                    ErrorCode::Invariant,
                    0,
                    "frame_rows",
                    "orphan row",
                ));
            }
            frames.write_all(&(key as u64).to_le_bytes())?;
            written += 1;
            next = rows.next_item()?;
        }
        let head = Json::object([
            ("schema", "pcap-evidence.session-record.v1".into()),
            (
                "identity",
                hex::encode(&identity.of(birth, scope_key)?).into(),
            ),
            (
                "possible_predecessor",
                match predecessor {
                    Some(p) => hex::encode(&identity.of(p, scope_key)?).into(),
                    None => Json::Null,
                },
            ),
        ])
        .encode();
        let tail = Json::object([(
            "frames",
            Json::object([
                ("offset", Json::int(offset)),
                ("count", Json::int(written - offset)),
            ]),
        )])
        .encode();
        let line = format!("{},{body},{}\n", &head[..head.len() - 1], &tail[1..]);
        lines.write_all(line.as_bytes())?;
        count += 1;
    }
    if next.is_some() {
        return Err(Error::new(
            ErrorCode::Invariant,
            0,
            "frame_rows",
            "orphan row",
        ));
    }
    lines.finish()?;
    frames.finish()?;
    Ok((written, count))
}

fn write_unassigned(out: &Path, budget: &DiskBudget, unassigned: ExternalSort) -> Result<u64> {
    let mut sorted = unassigned.finish()?;
    let mut lines = Charged::create(&out.join(UNASSIGNED), budget)?;
    let mut count = 0u64;
    while let Some((frame, payload)) = sorted.next_item()? {
        let text = String::from_utf8(payload)
            .map_err(|_| Error::new(ErrorCode::Invariant, 0, "unassigned", "not UTF-8"))?;
        let (reason, detail) = text.split_once('\0').unwrap_or((&text, ""));
        let line = Json::object([
            ("schema", "pcap-evidence.unassigned-frame.v1".into()),
            ("frame", Json::int(frame as u64)),
            ("reason", reason.into()),
            (
                "detail",
                if detail.is_empty() {
                    Json::Null
                } else {
                    detail.into()
                },
            ),
        ]);
        lines.write_all(line.encode().as_bytes())?;
        lines.write_all(b"\n")?;
        count += 1;
    }
    lines.finish()?;
    Ok(count)
}

/// The walk's observer: the ledger, and the fate of every packet.
///
/// The packets one walk decides (the walked packet, and fragments that a
/// reassembly brings back) form its group. A transport unit settles the
/// packets it names into a session, or as unassigned with the ledger's
/// reason; a pending fragment set takes the group with it until the set
/// completes or is retired; whatever is left when the walk returns is
/// unassigned with the last diagnostic that named it.
struct Pass {
    ledger: Ledger,
    /// `birth << 64 | frame`, one per assigned packet.
    rows: ExternalSort,
    /// `frame`, with `reason \0 detail`.
    unassigned: ExternalSort,
    /// `birth`, with the scope key, the predecessor and the record body.
    sessions: ExternalSort,
    policy: ChecksumPolicy,
    /// The walked packet's frame and exact time.
    frame: u64,
    time: Option<i128>,
    /// Frames this walk decides, and whether each has an exact time.
    group: Vec<(u64, bool)>,
    /// Frames held in incomplete fragment sets.
    pending: BTreeMap<u64, bool>,
    reason: Option<(&'static str, String)>,
    /// The walk is retiring the fragment sets left at the end of the capture.
    finishing: bool,
    session_count: u64,
    late_syn: u64,
}

impl Pass {
    fn unassign(&mut self, frame: u64, reason: &str, detail: &str) -> Result<()> {
        let mut payload = reason.as_bytes().to_vec();
        if !detail.is_empty() {
            payload.push(0);
            payload.extend_from_slice(detail.as_bytes());
        }
        self.unassigned.push(u128::from(frame), payload)
    }

    /// Take the unsettled packets among `packets` out of the group and the
    /// pending sets, with whether each had an exact time.
    fn take(&mut self, packets: &[PacketId]) -> Vec<(u64, bool)> {
        let mut taken = Vec::new();
        for p in packets {
            if let Some(at) = self.group.iter().position(|(f, _)| *f == p.frame) {
                taken.push(self.group.swap_remove(at));
            } else if let Some(timed) = self.pending.remove(&p.frame) {
                taken.push((p.frame, timed));
            }
        }
        taken
    }

    /// Account one transport unit made of `packets` and settle them.
    fn unit(
        &mut self,
        members: Vec<(u64, bool)>,
        frame: u64,
        time: Option<i128>,
        payload_bytes: u64,
        decide: impl FnOnce(&mut Ledger, &Unit) -> Result<Outcome>,
    ) -> Result<()> {
        if members.is_empty() {
            return Ok(());
        }
        let unit = Unit {
            frame,
            time,
            packets: members.len() as u64,
            untimed: members.iter().filter(|(_, timed)| !timed).count() as u64,
            payload_bytes,
        };
        match decide(&mut self.ledger, &unit)? {
            Outcome::Assigned(birth) => {
                for (f, _) in members {
                    self.rows
                        .push((u128::from(birth) << 64) | u128::from(f), Vec::new())?;
                }
            }
            Outcome::Unassigned(reason) => {
                for (f, _) in members {
                    self.unassign(f, reason, "")?;
                }
            }
        }
        Ok(())
    }

    fn tcp(&mut self, arrival: Arrival<'_>, segment: &TcpSegment) -> Result<()> {
        let members = self.take(&arrival.packets);
        let scope = arrival.datagram.scope.clone();
        let bytes = segment.payload.len() as u64;
        self.unit(members, arrival.frame, arrival.time, bytes, |l, u| {
            l.tcp(scope, segment, u)
        })
    }

    fn udp(&mut self, arrival: Arrival<'_>, udp: &UdpDatagram) -> Result<()> {
        let members = self.take(&arrival.packets);
        let scope = arrival.datagram.scope.clone();
        let ports = Ports::Transport(udp.source.port, udp.destination.port);
        let bytes = udp.payload.len() as u64;
        self.unit(members, arrival.frame, arrival.time, bytes, |l, u| {
            l.other(17, scope, udp.source, udp.destination, ports, u)
        })
    }

    /// The group's packets after the walk returned: unassigned with the last
    /// reason that named them. Then the sessions that ended.
    fn settle_walk(&mut self) -> Result<()> {
        let (reason, detail) = self
            .reason
            .take()
            .unwrap_or(("no_transport_unit", String::new()));
        for (frame, _) in std::mem::take(&mut self.group) {
            self.unassign(frame, reason, &detail)?;
        }
        self.flush_ended()
    }

    /// Fragments still pending after the walk retired every set.
    fn settle_pending(&mut self) -> Result<()> {
        for (frame, _) in std::mem::take(&mut self.pending) {
            self.unassign(frame, "fragment_set_open_at_member_end", "")?;
        }
        Ok(())
    }

    fn flush_ended(&mut self) -> Result<()> {
        for session in self.ledger.take_ended() {
            let mut e = IndexEncoder::default();
            e.bytes(&scope_key(session.protocol, &session.key)?)?;
            e.u8(u8::from(session.predecessor.is_some()));
            if let Some(p) = session.predecessor {
                e.u64(p);
            }
            e.0.extend_from_slice(session_body(&session).as_bytes());
            self.late_syn += u64::from(session.late_syn_after_data);
            self.session_count += 1;
            self.sessions.push(u128::from(session.birth_frame), e.0)?;
        }
        Ok(())
    }
}

/// The ports an ICMP or SCTP message keys and hashes by.
fn metadata_ports(protocol: u8, data: &Json) -> Option<(Ports, u16, u16)> {
    let Json::Object(fields) = data else {
        return None;
    };
    let number = |name: &str| {
        fields.iter().find_map(|(key, value)| match value {
            Json::Number(n) if *key == name => Some(*n),
            _ => None,
        })
    };
    match protocol {
        1 | 58 => {
            let kind = u8::try_from(number("type")?).ok()?;
            let code = u8::try_from(number("code")?).ok()?;
            let (source, destination, _) = icmp_ports(protocol, kind, code);
            Some((Ports::Icmp { kind, code }, source, destination))
        }
        132 => {
            let source = u16::try_from(number("source_port")?).ok()?;
            let destination = u16::try_from(number("destination_port")?).ok()?;
            Some((Ports::Transport(source, destination), source, destination))
        }
        _ => None,
    }
}

impl PacketObserver for Pass {
    fn packet(&mut self, packet: &PacketStart<'_>) -> Result<()> {
        self.frame = packet.id.frame;
        self.time = packet.time;
        self.group = vec![(packet.id.frame, packet.time.is_some())];
        self.reason = None;
        Ok(())
    }

    fn disposition(&mut self, _: PacketId, _: PacketDisposition) -> Result<()> {
        for (frame, timed) in std::mem::take(&mut self.group) {
            self.pending.insert(frame, timed);
        }
        Ok(())
    }

    fn diagnostic(&mut self, d: Diagnostic) -> Result<()> {
        let reason = if self.finishing {
            "fragment_set_open_at_member_end"
        } else {
            d.kind.as_str()
        };
        let detail = match (&d.fragment, &d.error) {
            (Some(code), _) => (*code).to_owned(),
            (None, Some(e)) => format!("{}:{}", e.code.as_str(), e.field),
            (None, None) => String::new(),
        };
        let mut names_group = d.packets.is_empty();
        for p in &d.packets {
            if self.group.iter().any(|(f, _)| *f == p.frame) {
                names_group = true;
            } else if self.pending.remove(&p.frame).is_some() {
                self.unassign(p.frame, reason, &detail)?;
            }
        }
        if names_group {
            self.reason = Some((reason, detail));
        }
        Ok(())
    }

    fn link_frame(&mut self, frame: LinkFrame<'_>) -> Result<()> {
        self.reason = Some(("link_frame", frame.protocol.to_owned()));
        Ok(())
    }

    fn reassembled(&mut self, _: &Datagram, packets: &[PacketId]) -> Result<()> {
        for p in packets {
            if let Some(timed) = self.pending.remove(&p.frame) {
                self.group.push((p.frame, timed));
            }
        }
        Ok(())
    }

    fn transport_metadata(&mut self, m: TransportMetadata<'_>) -> Result<()> {
        let protocol = m.datagram.protocol;
        if m.invalid && self.policy == ChecksumPolicy::RequireValid {
            self.reason = Some(("transport_checksum_rejected", m.protocol.to_owned()));
            return Ok(());
        }
        let Some((ports, source_port, destination_port)) = metadata_ports(protocol, &m.data) else {
            self.reason = Some(("transport_metadata_unkeyed", m.protocol.to_owned()));
            return Ok(());
        };
        let members = std::mem::take(&mut self.group);
        let source = Endpoint {
            address: m.datagram.source,
            port: source_port,
        };
        let destination = Endpoint {
            address: m.datagram.destination,
            port: destination_port,
        };
        let scope = m.datagram.scope.clone();
        let bytes = m.datagram.payload.len() as u64;
        self.unit(members, self.frame, self.time, bytes, |l, u| {
            l.other(protocol, scope, source, destination, ports, u)
        })
    }
}

/// Hands every transport unit straight to the [`Pass`]; it keeps no state.
struct Forward;

impl EvictionPolicy<Pass> for Forward {
    fn witness(&mut self, _: &mut Pass, _: ReassemblyEvent, _: u64, _: Option<i128>) -> Result<()> {
        Ok(())
    }
    fn segment(&mut self, o: &mut Pass, arrival: Arrival<'_>, segment: TcpSegment) -> Result<()> {
        o.tcp(arrival, &segment)
    }
    fn datagram(&mut self, o: &mut Pass, arrival: Arrival<'_>, udp: UdpDatagram) -> Result<()> {
        o.udp(arrival, &udp)
    }
    fn finish(&mut self, _: &mut Pass) -> Result<()> {
        Ok(())
    }
}
