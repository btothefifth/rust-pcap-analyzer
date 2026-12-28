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
pub(crate) mod member;
use crate::chain::declaration::InterfaceMap;
use crate::community_id::{icmp_ports, Ports};
use crate::config::{IndexCodec, IndexConfig, IndexEncoder, TcpPolicy};
use crate::ledger::{End, Ledger, Outcome, Session, Unit, AGREE};
use crate::partition::Partition;
use crate::range::{RangeIndex, RangeWriter};
use crate::receipt::Receipt;
use crate::sort::{Charged, DiskBudget, ExternalSort, KeySort};
use member::Rotation;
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
use pcap_evidence_core::wire::{
    ChecksumPolicy, Datagram, Endpoint, Scope, TcpSegment, UdpDatagram,
};
use pcap_evidence_core::{hex, publish, sha256, Error, ErrorCode, Result};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// The revision of what the outputs mean and how they are written. Bump it with
/// any change to the record fields or the serialization. The run key carries it,
/// so a build never reuses a run an incompatible revision wrote. A new ownership
/// rule in the same form may leave it: bumping it ends every existing workspace.
/// Then a run published before keeps the old division, a chain made before no
/// longer verifies, and the known limits in docs/index/CONTRACT.md must say so.
/// `tests/it/revision.rs` pins a fixed corpus's outputs to it.
pub const FORMAT_REVISION: u32 = 6;
/// The build that wrote a run, recorded for provenance; not part of the run key.
pub const IMPLEMENTATION: &str = concat!("pcap-evidence-index/", env!("CARGO_PKG_VERSION"));
pub const RANGE_INDEX: &str = "range-index.bin";
pub const SESSIONS: &str = "sessions.ndjson";
pub const SESSION_FRAMES: &str = "session-frames.bin";
pub const UNASSIGNED: &str = "unassigned-frames.ndjson";
pub const RECEIPT: &str = "receipt.json";
const RECEIPT_SCHEMA: &str = "pcap-evidence.ingest-receipt.v1";
/// The outputs a receipt binds, in its order, with their formats.
const OUTPUTS: [(&str, &str); 4] = [
    (RANGE_INDEX, "pcap-evidence.range-index.v1"),
    (SESSIONS, "pcap-evidence.session-record.v1"),
    (SESSION_FRAMES, "pcap-evidence.session-frames.v1"),
    (UNASSIGNED, "pcap-evidence.unassigned-frame.v1"),
];
/// A receipt's members, in order.
const RECEIPT_MEMBERS: [&str; 12] = [
    "schema",
    "format_revision",
    "implementation",
    "run",
    "object",
    "source",
    "capture_point",
    "profile",
    "outputs",
    "sessions",
    "frames",
    "limitations",
];
/// The largest receipt read back from an earlier run.
const MAX_RECEIPT_BYTES: usize = 1 << 20;
/// The largest scope key a session record carries.
const MAX_SCOPE_KEY: usize = 1 << 16;
/// The receipt's `sessions` counts, in order; each a decimal string.
const SESSION_COUNTS: [&str; 5] = [
    "records",
    "peak_open",
    "ledger_cuts",
    "predecessor_links_forgotten",
    "tcp_late_syn_after_data",
];

/// The longest reason or detail an unassigned frame carries.
const MAX_REASON: usize = 4096;
fn limitations(config: &IndexConfig) -> Json {
    let tcp: &[&str] = match config.tcp_policy {
        TcpPolicy::Tracker => &[
            "tcp_tracker_fixed_span",
            "tcp_generations_retained_until_boundary",
            "tcp_late_syn_displacement_refuses_run",
        ],
        TcpPolicy::Frontier => &[
            "tcp_late_syn_after_data_not_rechecked",
            "tcp_segments_beyond_the_span_of_the_extent_unassigned",
            "tcp_reuse_within_an_extent_ambiguous",
            "tcp_clock_reversal_not_reconciled",
            "tcp_tuples_also_end_after_idle_frames",
        ],
    };
    Json::array(
        tcp.iter()
            .copied()
            .chain([
                "ip_protocols_without_ports_unassigned",
                "application_probe_is_advisory",
            ])
            .map(Json::from),
    )
}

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
/// verified against `source` and returned as it is; one that fails is
/// refused, never rebuilt or replaced.
pub fn build(source: &Path, root: &Path, config: &IndexConfig) -> Result<Built> {
    build_with_hook(source, root, config, &mut |_| Ok(()))
}

/// Observation and fault-injection points in build order.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    /// The input walk has ended. The source digest and identities are still pending.
    BeforeFinalize,
    /// Every output is written under `work/`.
    Written,
    /// The binding of the object version to the source bytes is linked into
    /// `versions/`, not yet synced. Only a build that makes the binding
    /// reaches this step.
    Linked,
    /// The object version is bound to the source bytes, durably.
    Bound,
    /// Every output and the output directory are synced.
    Synced,
    /// The output directory is renamed into `runs/`.
    Renamed,
    /// The rename is synced.
    Published,
}

/// [`build`], calling `hook` after each [`Step`]; an error from the hook stops
/// the build there. For fault injection.
#[doc(hidden)]
pub fn build_with_hook(
    source: &Path,
    root: &Path,
    config: &IndexConfig,
    hook: &mut dyn FnMut(Step) -> Result<()>,
) -> Result<Built> {
    build_expected(source, root, config, hook, None)
}

/// Build or reuse a run only if its input matches the supplied SHA-256.
pub fn build_expected(
    source: &Path,
    root: &Path,
    config: &IndexConfig,
    hook: &mut dyn FnMut(Step) -> Result<()>,
    expected: Option<[u8; 32]>,
) -> Result<Built> {
    build_budgeted(
        source,
        root,
        config,
        hook,
        expected,
        DiskBudget::new(config.max_work_bytes),
    )
}

/// Run the normal build with work counters outside the sealed result.
/// A cache hit performs no new sorting and charges no work files.
pub fn measure(
    source: &Path,
    root: &Path,
    config: &IndexConfig,
) -> Result<(Built, crate::sort::DiskUsage)> {
    let budget = DiskBudget::measured(config.max_work_bytes);
    let result = build_budgeted(source, root, config, &mut |_| Ok(()), None, budget.clone())?;
    Ok((result, budget.usage()))
}

fn build_budgeted(
    source: &Path,
    root: &Path,
    config: &IndexConfig,
    hook: &mut dyn FnMut(Step) -> Result<()>,
    expected: Option<[u8; 32]>,
    budget: DiskBudget,
) -> Result<Built> {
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
        create_durable(dir)?;
    }
    if directory.exists() {
        return reuse(&directory, source, root, config, expected);
    }
    let work = Work::create(root)?;
    let (outputs, source_bytes, source_sha256) =
        pass(source, &work.path, config, hook, None, budget)?;
    if expected.is_some_and(|d| d != source_sha256) {
        return Err(Error::new(
            ErrorCode::SourceMismatch,
            0,
            "member_sha256",
            "the member differs from the declared SHA-256",
        ));
    }
    hook(Step::Written)?;
    bind_version(root, &work.path, config, source_bytes, &source_sha256, hook)?;
    hook(Step::Bound)?;
    for name in OUTPUTS.map(|(name, _)| name).into_iter().chain([RECEIPT]) {
        File::open(outputs.join(name))?.sync_all()?;
    }
    publish::sync_directory(&outputs)?;
    hook(Step::Synced)?;
    match fs::rename(&outputs, &directory) {
        Ok(()) => {
            hook(Step::Renamed)?;
            publish::sync_directory(&runs)?;
            hook(Step::Published)?;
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
        Err(_) if directory.exists() => reuse(&directory, source, root, config, expected),
        Err(e) => Err(e.into()),
    }
}

/// Verify a published run and finish making it durable: the build that
/// published it may have stopped after its rename or its binding's link and
/// before the sync that follows.
fn reuse(
    directory: &Path,
    source: &Path,
    root: &Path,
    config: &IndexConfig,
    expected: Option<[u8; 32]>,
) -> Result<Built> {
    let built = verify_run(directory, source, root, config)?;
    if let Some(expected) = expected {
        if Receipt::parse(&built.receipt)?.raw("source.sha256")?
            != Json::from(hex::encode(&expected)).encode()
        {
            return Err(Error::new(
                ErrorCode::SourceMismatch,
                0,
                "member_sha256",
                "the member differs from the declared SHA-256",
            ));
        }
    }
    publish::sync_directory(&root.join("versions"))?;
    publish::sync_directory(&root.join("runs"))?;
    Ok(built)
}

/// Create `dir` and any missing parents, syncing the parent of each so the
/// new entry survives a crash. One that another build creates meanwhile is
/// synced too, since that build may stop before syncing it.
pub(crate) fn create_durable(dir: &Path) -> Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    let parent = match dir.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            create_durable(parent)?;
            parent
        }
        _ => Path::new("."),
    };
    match fs::create_dir(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists && dir.is_dir() => {}
        Err(e) => return Err(e.into()),
    }
    publish::sync_directory(parent)?;
    Ok(())
}

/// The run directory's name: the format revision, the object version and
/// every output-affecting setting, so the directory is known before the source
/// is read.
fn run_key(config: &IndexConfig) -> Result<[u8; 32]> {
    let mut e = IndexEncoder::default();
    e.text("pcap-evidence.index-run.v1")?;
    e.u32(FORMAT_REVISION);
    config.object.encode(&mut e)?;
    e.bytes(&config.profile()?)?;
    Ok(sha256::digest(&e.0))
}

fn invalid_run(field: &'static str, detail: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidIndex, 0, field, detail)
}

/// Verify a published run against `source` and return its receipt.
///
/// The run must hold exactly its five files. Its receipt must name this run,
/// format revision, object version, capture point, profile and limitations;
/// record the source's length and SHA-256, as the sealed range index and the
/// bytes themselves do; record each output's exact length and SHA-256; and
/// count the frames and records the outputs hold. The object version must be
/// bound to these source bytes.
///
/// This finds a run that was damaged, truncated, partly deleted or mixed with
/// another run's files. It trusts the receipt: a receipt rewritten together
/// with every output it names is not detected.
fn verify_run(directory: &Path, source: &Path, root: &Path, config: &IndexConfig) -> Result<Built> {
    let mut names = Vec::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        // A directory entry's type is not followed through a link.
        if !entry.file_type()?.is_file() {
            return Err(invalid_run(
                "run_directory",
                format!("{name} is not a regular file"),
            ));
        }
        names.push(name);
    }
    names.sort();
    let mut expected: Vec<&str> = OUTPUTS.map(|(name, _)| name).to_vec();
    expected.push(RECEIPT);
    expected.sort();
    if names != expected {
        return Err(invalid_run(
            "run_directory",
            format!("the run holds {names:?}, not {expected:?}"),
        ));
    }

    let text = String::from_utf8(publish::read_bounded(
        &directory.join(RECEIPT),
        MAX_RECEIPT_BYTES,
    )?)
    .map_err(|_| invalid_run("run_receipt", "not UTF-8"))?;
    let text = text
        .strip_suffix('\n')
        .ok_or_else(|| invalid_run("run_receipt", "the receipt does not end in a newline"))?;
    let receipt = Receipt::parse(text)?;
    if receipt.keys("")? != RECEIPT_MEMBERS {
        return Err(invalid_run("run_receipt", "the receipt's members differ"));
    }
    let expect = |path: &str, value: Json| -> Result<()> {
        if receipt.raw(path)? == value.encode() {
            Ok(())
        } else {
            Err(invalid_run(
                "run_receipt",
                format!("the receipt's {path} differs from this run"),
            ))
        }
    };
    expect("schema", RECEIPT_SCHEMA.into())?;
    expect("format_revision", FORMAT_REVISION.into())?;
    if !receipt.raw("implementation")?.starts_with('"') {
        return Err(invalid_run("run_receipt", "implementation is not a string"));
    }
    expect("run", hex::encode(&run_key(config)?).into())?;
    expect("object", config.object.json())?;
    expect("capture_point", capture_point_json(config)?)?;
    expect("profile", config.profile_json()?)?;
    expect("limitations", limitations(config))?;

    let (bytes, digest) = hash_source(source, config.max_source_bytes)?;
    check_binding(root, config, bytes, &digest)?;
    let index = RangeIndex::open(&directory.join(RANGE_INDEX), config.max_metadata_records)?;
    if index.object() != &config.object
        || index.source_bytes() != bytes
        || index.source_sha256() != digest
    {
        return Err(invalid_run(
            "range_index",
            "the range index names another object or other source bytes",
        ));
    }
    expect(
        "source",
        source_json(bytes, &digest, index.records(), index.packets()),
    )?;

    let mut outputs = Vec::new();
    let mut digests = Vec::new();
    for (name, format) in OUTPUTS {
        let found = digest_output(&directory.join(name))?;
        outputs.push(output_json(name, format, &found));
        digests.push(found);
    }
    expect("outputs", Json::array(outputs))?;
    let [_, sessions, frames, unassigned] = &digests[..] else {
        unreachable!("four outputs");
    };
    if frames.bytes % 8 != 0 || frames.bytes / 8 + unassigned.lines != index.packets() {
        return Err(invalid_run(
            "run_outputs",
            "the session and unassigned frames do not account for every packet",
        ));
    }
    // The counts are trusted, as the receipt is; their names and encoding
    // are checked.
    if receipt.keys("sessions")? != SESSION_COUNTS {
        return Err(invalid_run(
            "run_receipt",
            "the receipt's session counts differ",
        ));
    }
    for name in SESSION_COUNTS {
        let path = format!("sessions.{name}");
        let count = receipt
            .raw(&path)?
            .strip_prefix('"')
            .and_then(|r| r.strip_suffix('"'))
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(|| {
                invalid_run(
                    "run_receipt",
                    format!("the receipt's sessions.{name} is not a decimal string"),
                )
            })?;
        // Parsing also accepts a leading plus or extra zeros. Require the writer's spelling.
        expect(&path, Json::int(count))?;
    }
    expect("sessions.records", Json::int(sessions.lines))?;
    expect("frames", frames_json(frames.bytes / 8, unassigned.lines))?;
    Ok(Built {
        directory: directory.to_owned(),
        receipt: text.to_owned(),
        reused: true,
    })
}

/// An output's length, SHA-256 and newline count.
struct Digested {
    bytes: u64,
    sha256: [u8; 32],
    lines: u64,
}

fn digest_output(path: &Path) -> Result<Digested> {
    let mut file = File::open(path)?;
    let mut hash = sha256::Sha256::new();
    let mut buffer = vec![0u8; 1 << 16];
    let (mut bytes, mut lines) = (0u64, 0u64);
    loop {
        let n = match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        hash.update(&buffer[..n]);
        bytes += n as u64;
        lines += buffer[..n].iter().filter(|b| **b == b'\n').count() as u64;
    }
    Ok(Digested {
        bytes,
        sha256: hash.finalize(),
        lines,
    })
}

fn output_json(name: &str, format: &str, found: &Digested) -> Json {
    Json::object([
        ("name", name.into()),
        ("format", format.into()),
        ("bytes", Json::int(found.bytes)),
        ("sha256", hex::encode(&found.sha256).into()),
    ])
}

fn source_json(bytes: u64, digest: &[u8; 32], records: u64, packets: u64) -> Json {
    Json::object([
        ("bytes", Json::int(bytes)),
        ("sha256", hex::encode(digest).into()),
        ("records", Json::int(records)),
        ("packets", Json::int(packets)),
    ])
}

fn capture_point_json(config: &IndexConfig) -> Result<Json> {
    Ok(Json::object([
        (
            "declared",
            config
                .capture_point
                .as_deref()
                .map_or(Json::Null, Json::from),
        ),
        (
            "sha256",
            hex::encode(&sha256::digest(&config.capture_point_bytes()?)).into(),
        ),
    ]))
}

fn frames_json(assigned: u64, unassigned: u64) -> Json {
    Json::object([
        ("assigned", Json::int(assigned)),
        ("unassigned", Json::int(unassigned)),
    ])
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

fn chain_binding(root: &Path, config: &IndexConfig) -> Result<PathBuf> {
    let path = binding_path(root, config)?;
    Ok(root
        .join("chain-versions")
        .join(path.file_name().expect("digest name")))
}

fn binding_bytes(bytes: u64, digest: &[u8; 32]) -> Vec<u8> {
    let mut b = bytes.to_le_bytes().to_vec();
    b.extend_from_slice(digest);
    b
}

/// Refuse source bytes that differ from the bytes bound to the object version.
/// The binding is made durable before any run of the version is published, so
/// a published run whose binding is missing is refused too. A binding that is
/// not a length and a SHA-256 is damaged (`invalid_index`), which says nothing
/// about the source; only a well-formed binding to other bytes is a
/// `source_mismatch`. A read that fails is an I/O error.
pub(crate) fn check_binding(
    root: &Path,
    config: &IndexConfig,
    bytes: u64,
    digest: &[u8; 32],
) -> Result<()> {
    let path = binding_path(root, config)?;
    let expected = binding_bytes(bytes, digest);
    let damaged = || {
        invalid_run(
            "object_version_binding",
            "the object version's binding is not a source length and SHA-256",
        )
    };
    match publish::read_bounded(&path, expected.len()) {
        Ok(found) if found == expected => Ok(()),
        Ok(found) if found.len() != expected.len() => Err(damaged()),
        Ok(_) => Err(version_mismatch()),
        Err(e) if e.code == ErrorCode::LimitExceeded => Err(damaged()),
        Err(e) if e.code == ErrorCode::Io && !path.exists() => Err(invalid_run(
            "object_version_binding",
            "a published run's object version is bound to no source bytes",
        )),
        Err(e) => Err(e),
    }
}

/// Bind the object version to these source bytes, or check an earlier binding.
/// The binding is linked into place, so of two runs that race, one binds and
/// the other is checked against it. Either way the binding is synced before
/// any run of the version is published: the build that linked it may have
/// stopped before syncing.
fn bind_version(
    root: &Path,
    work: &Path,
    config: &IndexConfig,
    bytes: u64,
    digest: &[u8; 32],
    hook: &mut dyn FnMut(Step) -> Result<()>,
) -> Result<()> {
    let path = binding_path(root, config)?;
    if !path.exists() {
        refuse_unbound_runs(root, config)?;
    }
    let staged = work.join("binding");
    publish::write_new(&staged, &binding_bytes(bytes, digest))?;
    match fs::hard_link(&staged, &path) {
        Ok(()) => hook(Step::Linked)?,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            check_binding(root, config, bytes, digest)?
        }
        Err(e) => return Err(e.into()),
    }
    publish::sync_directory(&root.join("versions"))?;
    Ok(())
}

/// Refuse to bind an object version that a published run already indexes:
/// its binding was removed, and binding other bytes now would leave that run
/// bound to bytes it did not index. A run whose receipt cannot be read cannot
/// be shown not to index the version, so it refuses the binding too.
fn refuse_unbound_runs(root: &Path, config: &IndexConfig) -> Result<()> {
    if chain_binding(root, config)?.try_exists()? {
        return Err(invalid_run(
            "object_version_binding",
            "a chain indexed this object version before its binding disappeared",
        ));
    }
    let object = config.object.json().encode();
    for entry in fs::read_dir(root.join("runs"))? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let indexes = publish::read_bounded(&entry.path().join(RECEIPT), MAX_RECEIPT_BYTES)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .and_then(|text| {
                let text = text.strip_suffix('\n')?;
                let receipt = Receipt::parse(text).ok()?;
                Some(receipt.raw("object").ok()? == object)
            });
        match indexes {
            Some(false) => {}
            Some(true) => {
                return Err(invalid_run(
                    "object_version_binding",
                    format!("run {name} indexes this object version, whose binding is missing"),
                ))
            }
            None => {
                return Err(invalid_run(
                    "object_version_binding",
                    format!(
                        "run {name} has no readable receipt, so it may index this object version"
                    ),
                ))
            }
        }
    }
    Ok(())
}

/// The source's length and SHA-256, within the source budget.
pub(crate) fn hash_source(source: &Path, max: u64) -> Result<(u64, [u8; 32])> {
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

/// How much earlier than the end of one file the next one can begin. The packets of a recorder can
/// be a little out of order anywhere, and so between two files. More is a clock that was set back.
const OUT_OF_ORDER: i128 = 1_000_000_000;

/// Whether the clock of a file was set back after `last`, the time at the end of the file before.
/// None of its first packets with a time is as late then. One of them alone can have a wrong time,
/// and each interface can have a clock of its own. `side` asks only the packets of that interface.
fn set_back(
    source: &Path,
    config: &IndexConfig,
    last: i128,
    side: Option<(u32, u32)>,
) -> Result<bool> {
    let source = io::BufReader::new(File::open(source)?);
    let mut reader = CaptureReader::new(source, config.reader_limits(), config.parse_mode)?;
    let mut asked = 0;
    while let Some(record) = reader.next_record()? {
        let packet = Packet::of(&record)
            .filter(|p| side.is_none_or(|side| side == (p.meta.section, p.meta.interface)));
        let time = packet.and_then(|p| p.meta.timestamp?.unix_nanos().ok());
        let Some(time) = time else {
            continue;
        };
        asked += 1;
        if last - time <= OUT_OF_ORDER {
            return Ok(false);
        }
        if asked == AGREE {
            break;
        }
    }
    Ok(true)
}

/// Read the capture once and write every output into `work/out`. Returns the
/// output directory, the source length and its SHA-256.
fn pass(
    source: &Path,
    work: &Path,
    config: &IndexConfig,
    hook: &mut dyn FnMut(Step) -> Result<()>,
    mut rotation: Option<&mut Rotation<'_>>,
    budget: DiskBudget,
) -> Result<(PathBuf, u64, [u8; 32])> {
    let out = work.join("out");
    let sort = work.join("sort");
    let memory = config.sort_memory_bytes / 3;
    let mut range =
        RangeWriter::create(&out.join(RANGE_INDEX), &budget, config.max_metadata_records)?;
    let mut carry = rotation.as_mut().map(|r| r.take_state(config));
    let base = carry.as_ref().map_or(0, |c| c.through);
    // A packet of a declared line belongs to it before anything joins it, because the pieces of
    // a divided packet can have other marks on each side.
    let lines = rotation.as_ref().map(|r| r.header);
    let lines = lines.filter(|header| !header.lines.is_empty());
    let mut state = Pass {
        base,
        interfaces: rotation
            .as_ref()
            .map(|r| InterfaceMap::new(r.header, r.member))
            .transpose()?,
        placed: lines.is_some(),
        ledger: carry.as_mut().map_or_else(
            || Ledger::new(config),
            |c| std::mem::replace(&mut c.ledger, Ledger::new(config)),
        ),
        rows: KeySort::new(&sort, "rows", memory, &budget),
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
    // Batch record-header and payload reads inside the source limit. A
    // successful pass runs through EOF, including the hash reader's limit probe.
    let reader = io::BufReader::with_capacity(64 << 10, reader);
    let mut reader = CaptureReader::new(reader, config.reader_limits(), config.parse_mode)?;
    let mut records = 0u64;
    let mut packets = 0u64;
    let mut before: Option<i128> = None;
    // The same for the sides of the declared lines.
    let mut sides: BTreeMap<u32, Option<i128>> = BTreeMap::new();
    let result = (|| -> Result<()> {
        while let Some(record) = reader.next_record()? {
            records += 1;
            range.record(&record)?;
            if let Some(map) = &mut state.interfaces {
                map.record(&record)?;
            }
            let Some(packet) = Packet::of(&record) else {
                continue;
            };
            packets += 1;
            let time = packet.meta.timestamp.and_then(|t| t.unix_nanos().ok());
            let physical = (packet.meta.section, packet.meta.interface);
            let interface = match &state.interfaces {
                Some(map) => (0, map.logical(physical)?),
                None => physical,
            };
            if let (Some(c), Some(r)) = (&mut carry, &mut rotation) {
                if packets == 1 && time.is_none() && c.last_ns.is_some() {
                    return Err(crate::chain::bad("chain_untimed_start"));
                }
                if let Some(now) = time {
                    // Each side of a line can have files and a clock of its own.
                    let side = r.header.line(interface.1).map(|_| interface.1);
                    let (last, before) = match side {
                        Some(side) => (
                            c.sides.get(&side).copied(),
                            sides.entry(side).or_insert(None),
                        ),
                        None => (c.last_ns, &mut before),
                    };
                    if let Some(last) = last.filter(|_| before.is_none()) {
                        let side = side.map(|_| physical);
                        if last > now && set_back(source, config, last, side)? {
                            state.ledger.boundary()?;
                            r.clock_boundary = true;
                        }
                    }
                    // The last packet alone can have a wrong time as well.
                    let alone = |before: &i128| now - before > config.idle_timeout_ns;
                    let last = before.replace(now).filter(alone).unwrap_or(now);
                    c.last_ns = Some(last);
                    if let Some(side) = side {
                        c.sides.insert(side, last);
                    }
                }
            }
            let frame = global(base, packet.meta.frame)?;
            state.ledger.sweep(frame, interface, time)?;
            let place = |scope: &mut Scope| {
                if let Some(header) = lines {
                    (scope.section, scope.interface) = interface;
                    header.join(scope);
                }
                Ok(())
            };
            walk.packet_in_scope(&packet, &place, &mut state, &mut Forward)?;
            state.settle_walk()?;
        }
        state.finishing = true;
        walk.finish(&mut state)?;
        state.settle_pending()?;
        if let Some(map) = &state.interfaces {
            map.finish()?;
            state.ledger.sweep_all()?;
            state.flush_open()?;
        } else {
            state.ledger.finish()?;
        }
        state.flush_ended()
    })();
    let read = reader.into_inner().into_inner();
    result.map_err(|e| read.cause(e))?;
    hook(Step::BeforeFinalize)?;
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
        chain: rotation
            .as_ref()
            .zip(carry.as_mut())
            .map(|(r, c)| member::Origins {
                object: config.object.clone(),
                epoch: r.header.epoch,
                member: r.member.sequence,
                base,
                prior: std::mem::take(&mut c.births),
            }),
    };
    let (assigned, session_lines) = write_sessions(&out, &budget, sessions, rows, &identity)?;
    if session_lines != session_count {
        return Err(Error::new(
            ErrorCode::Invariant,
            0,
            "session_accounting",
            "every ended session must be written once",
        ));
    }
    // The assigned frames in frame order, for the partition check. The
    // session sorts are done, so this sort has their memory.
    let mut check = KeySort::new(&sort, "check", 2 * memory, &budget);
    let frames = File::open(out.join(SESSION_FRAMES))?;
    if Some(frames.metadata()?.len()) != assigned.checked_mul(8) {
        return Err(Error::new(
            ErrorCode::Invariant,
            0,
            "frame_partition",
            "the session frames are not exactly the frames the sessions were assigned",
        ));
    }
    let mut frames = io::BufReader::with_capacity(64 << 10, frames);
    let mut frame = [0u8; 8];
    for _ in 0..assigned {
        frames.read_exact(&mut frame)?;
        check.push(u128::from(u64::from_le_bytes(frame)))?;
    }
    let mut check = check.finish()?;
    let mut index = RangeIndex::open(&out.join(RANGE_INDEX), config.max_metadata_records)?;
    let mut partition = Partition::new(
        index.packet_frames()?,
        std::iter::from_fn(|| {
            check
                .next_item()
                .map(|i| i.map(|(f, _)| f as u64))
                .transpose()
        }),
    );
    let unassigned = write_unassigned(&out, &budget, unassigned, &identity, &mut partition)?;
    partition.finish()?;
    let mut outputs = Vec::new();
    for (name, format) in OUTPUTS {
        let format = if rotation.is_some() && name == SESSIONS {
            member::SEGMENT_SCHEMA
        } else {
            format
        };
        outputs.push(output_json(name, format, &digest_output(&out.join(name))?));
    }
    let schema = if rotation.is_some() {
        "pcap-evidence.member-index.v1"
    } else {
        RECEIPT_SCHEMA
    };
    let receipt = Json::object([
        ("schema", schema.into()),
        ("format_revision", FORMAT_REVISION.into()),
        ("implementation", IMPLEMENTATION.into()),
        (
            "run",
            hex::encode(&match &rotation {
                Some(r) => r.run,
                None => run_key(config)?,
            })
            .into(),
        ),
        ("object", config.object.json()),
        (
            "source",
            source_json(source_bytes, &source_sha256, records, packets),
        ),
        ("capture_point", capture_point_json(config)?),
        ("profile", config.profile_json()?),
        ("outputs", Json::array(outputs)),
        (
            "sessions",
            Json::object(
                SESSION_COUNTS.into_iter().zip(
                    [
                        session_count,
                        ledger.peak_sessions as u64,
                        ledger.cuts,
                        ledger.forgotten_predecessors,
                        late_syn,
                    ]
                    .map(Json::int),
                ),
            ),
        ),
        ("frames", frames_json(assigned, unassigned)),
        ("limitations", limitations(config)),
    ]);
    let mut file = Charged::create(&out.join(RECEIPT), &budget)?;
    file.write_all(receipt.encode().as_bytes())?;
    file.write_all(b"\n")?;
    file.finish()?;
    if let (Some(r), Some(mut c)) = (rotation, carry) {
        c.ledger = ledger;
        c.through = global(base, packets)?;
        c.update_births(&identity)?;
        r.state = c;
        r.used = budget.used();
    }
    Ok((out, source_bytes, source_sha256))
}

/// The inputs every session identity shares.
struct Identity {
    capture_point: Vec<u8>,
    source: [u8; 32],
    chain: Option<member::Origins>,
}

impl Identity {
    /// A session's identity: the capture point, the epoch and the member the
    /// session was born in (for one sealed capture, member 0 of an epoch named
    /// by its own digest), its birth frame and its scope key.
    fn of(&self, birth: u64, scope_key: &[u8]) -> Result<[u8; 32]> {
        let mut e = IndexEncoder::default();
        e.text("pcap-evidence.session-identity.v1")?;
        e.bytes(&self.capture_point)?;
        if let Some(chain) = &self.chain {
            let origin = chain.birth(birth, self.source)?;
            e.hash(&chain.epoch);
            e.u32(origin.member);
            e.hash(&origin.source);
            e.u64(origin.frame);
        } else {
            e.hash(&self.source);
            e.u32(0);
            e.hash(&self.source);
            e.u64(birth);
        }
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

/// A session's record fields known when it ends, before the identity and frame slice.
fn session_body(s: &Session, end: End) -> String {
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
    Json::object([
        ("birth_frame", Json::int(s.birth_frame)),
        ("transport", transport_name(s.protocol).into()),
        ("protocol", s.protocol.into()),
        ("application_probe", s.probe.json(s.protocol)),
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
        ("ambiguous_frames", Json::int(s.ambiguous_frames)),
        (
            "ambiguous_first_frame",
            Json::opt_int(s.ambiguous_first_frame),
        ),
        ("first_timestamp_ns", Json::opt_int(s.first_ns)),
        ("last_timestamp_ns", Json::opt_int(s.last_ns)),
        (
            "packets_without_timestamp",
            Json::int(s.packets_without_timestamp),
        ),
        ("first_frame", Json::int(s.first_frame)),
        ("last_frame", Json::int(s.last_frame)),
        (
            "end",
            Json::object([
                ("reason", end.as_str().into()),
                (
                    "frame",
                    match end {
                        End::LedgerCut { frame } => Json::int(frame),
                        _ => Json::Null,
                    },
                ),
            ]),
        ),
        ("tcp", tcp),
    ])
    .encode()
}

/// Merge the sessions with their frame rows: `sessions.ndjson` and
/// `session-frames.bin`. Returns the frames and the sessions written.
fn write_sessions(
    out: &Path,
    budget: &DiskBudget,
    sessions: ExternalSort,
    rows: KeySort,
    identity: &Identity,
) -> Result<(u64, u64)> {
    let mut sessions = sessions.finish()?;
    let mut rows = rows.finish()?;
    let mut lines = Charged::create(&out.join(SESSIONS), budget)?;
    let mut frames = Charged::create(&out.join(SESSION_FRAMES), budget)?;
    let mut next = rows.next_item()?;
    let mut line = Vec::new();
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
        let schema = if identity.chain.is_some() {
            member::SEGMENT_SCHEMA
        } else {
            "pcap-evidence.session-record.v1"
        };
        let head = Json::object([
            ("schema", schema.into()),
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
        line.clear();
        if let Some(chain) = &identity.chain {
            let origin = chain.birth(birth, identity.source)?;
            let segment = Json::object([
                ("member", chain.member.into()),
                ("object", chain.object.json()),
                ("source_sha256", hex::encode(&identity.source).into()),
                ("frame_base", Json::int(chain.base)),
                ("birth_member", origin.member.into()),
                ("birth_local_frame", Json::int(origin.frame)),
            ])
            .encode();
            writeln!(
                line,
                "{},{},{body},{}",
                &head[..head.len() - 1],
                &segment[1..segment.len() - 1],
                &tail[1..]
            )?;
        } else {
            writeln!(line, "{},{body},{}", &head[..head.len() - 1], &tail[1..])?;
        }
        lines.write_all(&line)?;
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

/// Write the unassigned frames, in frame order, checking each against the
/// partition as it goes. Returns how many there were.
fn write_unassigned<E, A>(
    out: &Path,
    budget: &DiskBudget,
    unassigned: ExternalSort,
    identity: &Identity,
    partition: &mut Partition<E, A>,
) -> Result<u64>
where
    E: Iterator<Item = Result<u64>>,
    A: Iterator<Item = Result<u64>>,
{
    let mut sorted = unassigned.finish()?;
    let mut lines = Charged::create(&out.join(UNASSIGNED), budget)?;
    let mut count = 0u64;
    while let Some((frame, payload)) = sorted.next_item()? {
        partition.unassigned(frame as u64)?;
        let mut d = Decoder::<IndexCodec>::new(&payload);
        let reason = d.text(MAX_REASON)?;
        let detail = d.text(MAX_REASON)?;
        let births = (0..d.u32()?).map(|_| d.u64()).collect::<Result<Vec<_>>>()?;
        let candidates = if births.is_empty() {
            Vec::new()
        } else {
            let scope_key = d.bytes(MAX_SCOPE_KEY)?;
            births
                .iter()
                .map(|&birth| Ok(hex::encode(&identity.of(birth, scope_key)?).into()))
                .collect::<Result<Vec<Json>>>()?
        };
        d.finish()?;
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
            ("candidate_sessions", Json::array(candidates)),
        ]);
        lines.write_all(line.encode().as_bytes())?;
        lines.write_all(b"\n")?;
        count += 1;
    }
    lines.finish()?;
    Ok(count)
}

fn global(base: u64, frame: u64) -> Result<u64> {
    base.checked_add(frame)
        .ok_or_else(|| Error::limit("chain_frames"))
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
    base: u64,
    /// Those of a member of a chain, where a session can go on.
    interfaces: Option<InterfaceMap>,
    /// Whether the scopes are those of the chain already.
    placed: bool,
    ledger: Ledger,
    /// `birth << 64 | frame`, one per assigned packet.
    rows: KeySort,
    /// `frame`, with the reason, the detail and any candidate sessions.
    unassigned: ExternalSort,
    /// `birth`, with the scope key, the predecessor and the record body.
    sessions: ExternalSort,
    policy: ChecksumPolicy,
    /// The walked packet's frame and exact time.
    frame: u64,
    time: Option<i128>,
    /// Frames this walk decides, with their exact times.
    group: Vec<(u64, Option<i128>)>,
    /// Frames held in incomplete fragment sets, with their exact times.
    pending: BTreeMap<u64, Option<i128>>,
    reason: Option<(&'static str, String)>,
    /// The walk is retiring the fragment sets left at the end of the capture.
    finishing: bool,
    session_count: u64,
    late_syn: u64,
}

impl Pass {
    fn unassign(&mut self, frame: u64, reason: &str, detail: &str) -> Result<()> {
        self.unassign_among(frame, reason, detail, &[], &[])
    }

    /// Unassign `frame`, naming the sessions (by birth frame, with their
    /// shared scope key) that could each have owned it.
    fn unassign_among(
        &mut self,
        frame: u64,
        reason: &str,
        detail: &str,
        births: &[u64],
        scope_key: &[u8],
    ) -> Result<()> {
        let mut e = IndexEncoder::default();
        e.text(reason)?;
        e.text(detail)?;
        e.u32(births.len() as u32);
        for birth in births {
            e.u64(*birth);
        }
        if !births.is_empty() {
            e.bytes(scope_key)?;
        }
        self.unassigned.push(u128::from(frame), e.0)
    }

    /// Take the unsettled packets among `packets` out of the group and the
    /// pending sets, with their exact times.
    fn take(&mut self, packets: &[PacketId]) -> Vec<(u64, Option<i128>)> {
        if self
            .group
            .iter()
            .map(|(frame, _)| *frame)
            .eq(packets.iter().map(|p| p.frame))
        {
            return std::mem::take(&mut self.group);
        }
        let mut taken = Vec::new();
        for p in packets {
            if let Some(at) = self.group.iter().position(|(f, _)| *f == p.frame) {
                taken.push(self.group.swap_remove(at));
            } else if let Some(time) = self.pending.remove(&p.frame) {
                taken.push((p.frame, time));
            }
        }
        taken
    }

    /// Account one transport unit made of `members`, decided at `frame` and
    /// `time`, and settle them.
    fn unit(
        &mut self,
        members: Vec<(u64, Option<i128>)>,
        frame: u64,
        time: Option<i128>,
        payload_bytes: u64,
        decide: impl FnOnce(&mut Ledger, &Unit) -> Result<Outcome>,
    ) -> Result<()> {
        let frames = members.iter().map(|(f, _)| *f);
        let (Some(first_frame), Some(last_frame)) = (frames.clone().min(), frames.max()) else {
            return Ok(());
        };
        let times = members.iter().filter_map(|(_, t)| *t);
        let unit = Unit {
            frame: global(self.base, frame)?,
            time,
            packets: members.len() as u64,
            untimed: members.iter().filter(|(_, t)| t.is_none()).count() as u64,
            first_frame: global(self.base, first_frame)?,
            last_frame: global(self.base, last_frame)?,
            first_ns: times.clone().min(),
            last_ns: times.max(),
            payload_bytes,
        };
        match decide(&mut self.ledger, &unit)? {
            Outcome::Assigned(birth) => {
                for (f, _) in members {
                    self.rows.push((u128::from(birth) << 64) | u128::from(f))?;
                }
            }
            Outcome::Unassigned(reason) => {
                for (f, _) in members {
                    self.unassign(f, reason, "")?;
                }
            }
            Outcome::Ambiguous { births, scope_key } => {
                for (f, _) in members {
                    self.unassign_among(f, "ambiguous_tcp_generation", "", &births, &scope_key)?;
                }
            }
        }
        Ok(())
    }

    fn tcp(&mut self, arrival: Arrival<'_>, segment: &TcpSegment) -> Result<()> {
        let members = self.take(&arrival.packets);
        let scope = self.logical_scope(&arrival.datagram.scope)?;
        let bytes = segment.payload.len() as u64;
        self.unit(members, arrival.frame, arrival.time, bytes, |l, u| {
            l.tcp(scope, segment, u)
        })
    }

    fn udp(&mut self, arrival: Arrival<'_>, udp: &UdpDatagram) -> Result<()> {
        let members = self.take(&arrival.packets);
        let scope = self.logical_scope(&arrival.datagram.scope)?;
        let bytes = udp.payload.len() as u64;
        self.unit(members, arrival.frame, arrival.time, bytes, |l, u| {
            l.udp(scope, udp, u)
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

    fn logical_scope(&self, physical: &Scope) -> Result<Scope> {
        let mut scope = physical.clone();
        if let Some(map) = self.interfaces.as_ref().filter(|_| !self.placed) {
            map.apply(&mut scope)?;
        }
        Ok(scope)
    }

    fn flush_open(&mut self) -> Result<()> {
        for session in self.ledger.sessions() {
            if session.last_frame > self.base || session.ambiguous_in_member {
                Self::queue(&mut self.sessions, session, Some(End::MemberEnd))?;
                self.session_count += 1;
                self.late_syn += u64::from(session.late_syn_after_data);
            }
        }
        Ok(())
    }

    fn flush_ended(&mut self) -> Result<()> {
        for session in self.ledger.take_ended() {
            Self::queue(
                &mut self.sessions,
                &session,
                self.interfaces.as_ref().map(|_| session.end),
            )?;
            self.late_syn += u64::from(session.late_syn_after_data);
            self.session_count += 1;
        }
        Ok(())
    }

    fn queue(sort: &mut ExternalSort, session: &Session, end: Option<End>) -> Result<()> {
        let mut e = IndexEncoder::default();
        e.bytes(&scope_key(session.protocol, &session.key)?)?;
        e.u8(u8::from(session.predecessor.is_some()));
        if let Some(p) = session.predecessor {
            e.u64(p);
        }
        if let Some(reason) = end {
            let coverage = if session.rotation_gap {
                "sequence_gap"
            } else if matches!(reason, End::ChainBoundary) {
                "chain_boundary"
            } else if session.predecessor.is_some() || matches!(reason, End::LedgerCut { .. }) {
                "partial"
            } else {
                "observed"
            };
            e.0.extend_from_slice(format!("\"coverage\":\"{coverage}\",").as_bytes());
        }
        let body = session_body(session, end.unwrap_or(session.end));
        e.0.extend_from_slice(&body.as_bytes()[1..body.len() - 1]);
        sort.push(u128::from(session.birth_frame), e.0)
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
        self.group = vec![(packet.id.frame, packet.time)];
        self.reason = None;
        Ok(())
    }

    fn disposition(&mut self, _: PacketId, _: PacketDisposition) -> Result<()> {
        for (frame, time) in std::mem::take(&mut self.group) {
            self.pending.insert(frame, time);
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
            if let Some(time) = self.pending.remove(&p.frame) {
                self.group.push((p.frame, time));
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
        let scope = self.logical_scope(&m.datagram.scope)?;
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
