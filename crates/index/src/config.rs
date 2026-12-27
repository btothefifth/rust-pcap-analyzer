//! What an index run is told: the declared object, its capture point, and every
//! budget, each with its default next to it.
use pcap_evidence_core::capture::ParseMode;
use pcap_evidence_core::codec::{Dialect, Encoder};
use pcap_evidence_core::json::Json;
use pcap_evidence_core::wire::ChecksumPolicy;
use pcap_evidence_core::{sha256, Error, ErrorCode, Limits, Result};

/// The error vocabulary of the index's canonical encodings.
pub struct IndexCodec;
impl Dialect for IndexCodec {
    const BLOB: &'static str = "index_blob";
    const OFFSET: &'static str = "index_offset";
    const RECORD: &'static str = "index_record";
    const BOOLEAN: &'static str = "index_boolean";
    const TEXT: &'static str = "index_text";
    fn malformed(field: &'static str, offset: usize, detail: &'static str) -> Error {
        Error::new(ErrorCode::InvalidIndex, offset as u64, field, detail)
    }
}
pub type IndexEncoder = Encoder<IndexCodec>;

/// The longest store name, key or version accepted.
const MAX_NAME_BYTES: usize = 4096;

/// A versioned capture object as its store names it. The index reads only the
/// bytes of this exact version; it never fetches anything itself.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectIdentity {
    pub store: String,
    pub key: String,
    pub version: String,
}

impl ObjectIdentity {
    pub fn validate(&self) -> Result<()> {
        for (field, value) in [
            ("object_store", &self.store),
            ("object_key", &self.key),
            ("object_version", &self.version),
        ] {
            if value.is_empty() || value.len() > MAX_NAME_BYTES {
                return Err(Error::new(
                    ErrorCode::Usage,
                    0,
                    field,
                    "must be 1 to 4096 bytes",
                ));
            }
        }
        Ok(())
    }
    pub fn encode(&self, e: &mut IndexEncoder) -> Result<()> {
        e.text(&self.store)?;
        e.text(&self.key)?;
        e.text(&self.version)
    }
    pub fn json(&self) -> Json {
        Json::object([
            ("store", self.store.as_str().into()),
            ("key", self.key.as_str().into()),
            ("version", self.version.as_str().into()),
        ])
    }
}

/// What a full session ledger does.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LedgerFull {
    /// The run fails and publishes nothing (the default).
    Fail,
    /// The least recently seen session ends with coverage `cut_by_budget`; a
    /// later packet of its connection starts a new session that names it as a
    /// possible predecessor.
    Cut,
}

impl LedgerFull {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fail => "fail",
            Self::Cut => "cut",
        }
    }
}

/// TCP generation selection and retention within one continuous capture.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TcpPolicy {
    /// Follow advancing sequence numbers and retire idle tuples.
    Frontier,
    /// Use fixed-span tracker ownership. A late SYN that would invalidate
    /// prior frame assignments stops publication.
    Tracker,
}

#[derive(Clone, Debug)]
pub struct IndexConfig {
    pub object: ObjectIdentity,
    /// The capture point sessions live in. `None` makes it the object
    /// identity: a lone capture is a one-member chain of its own.
    pub capture_point: Option<String>,
    /// Source bytes read at most (ADR 0003: no default above 1 GiB).
    pub max_source_bytes: u64,
    /// Sessions the ledger holds at once.
    pub max_sessions: usize,
    pub ledger_full: LedgerFull,
    pub tcp_policy: TcpPolicy,
    /// A session idle longer than this, by packet time, ends, but for a TCP connection that is
    /// open. A missing time never expires anything.
    pub idle_timeout_ns: i128,
    /// The same after this many frames for tuples without a packet time, except in tracker-mode
    /// TCP.
    pub idle_frames: u64,
    /// Maximum TCP distance outside a direction's extent or fixed anchor.
    pub max_stream_span: usize,
    /// Contiguous bytes each direction may contribute to advisory probes.
    pub max_probe_bytes: usize,
    pub max_tunnel_depth: usize,
    /// Fragment reassembly contexts, one per tunnel path.
    pub max_fragment_contexts: usize,
    pub max_fragment_sets: usize,
    pub max_fragments_per_set: usize,
    /// Fragment bytes held at once, shared by the contexts.
    pub max_fragment_bytes: usize,
    pub fragment_frame_lifetime: u64,
    pub checksum_policy: ChecksumPolicy,
    pub community_id_seed: u16,
    /// Bytes each external sort buffers before it writes a run.
    pub sort_memory_bytes: usize,
    /// Bytes the run may write: work files and published files together.
    pub max_work_bytes: u64,
    /// Metadata records (headers, interface and other non-packet blocks) the
    /// range index holds.
    pub max_metadata_records: usize,
    /// `Strict` refuses contradictory record lengths; `Evidence` keeps them.
    pub parse_mode: ParseMode,
    /// Distinct FIN positions one TCP generation may record before its SYN
    /// gives them an origin. More fails the run: the tracker's decisions need
    /// every one of them, and none is dropped.
    pub max_tcp_provisional_fins: usize,
}

impl IndexConfig {
    /// The default for [`IndexConfig::max_metadata_records`].
    pub const DEFAULT_METADATA_RECORDS: usize = 65_536;

    pub fn new(object: ObjectIdentity) -> Self {
        let limits = Limits::default();
        Self {
            object,
            capture_point: None,
            max_source_bytes: 1024 * 1024 * 1024,
            max_sessions: 262_144,
            ledger_full: LedgerFull::Fail,
            tcp_policy: TcpPolicy::Frontier,
            idle_timeout_ns: 120_000_000_000,
            idle_frames: 100_000,
            max_stream_span: limits.max_stream_span,
            max_probe_bytes: crate::probe::MAX_BYTES,
            max_tunnel_depth: 4,
            max_fragment_contexts: 32,
            max_fragment_sets: limits.max_fragment_sets,
            max_fragments_per_set: limits.max_fragments_per_set,
            max_fragment_bytes: 8 * 1024 * 1024,
            fragment_frame_lifetime: limits.fragment_frame_lifetime,
            checksum_policy: ChecksumPolicy::Observe,
            community_id_seed: 0,
            sort_memory_bytes: 64 * 1024 * 1024,
            max_work_bytes: 4 * 1024 * 1024 * 1024,
            max_metadata_records: Self::DEFAULT_METADATA_RECORDS,
            parse_mode: ParseMode::Strict,
            max_tcp_provisional_fins: 64,
        }
    }

    pub fn validate(&self) -> Result<()> {
        self.object.validate()?;
        if !(1..=crate::probe::MAX_BYTES).contains(&self.max_probe_bytes) {
            return Err(Error::new(
                ErrorCode::Usage,
                0,
                "max_probe_bytes",
                format!(
                    "expected 1 to {} bytes per direction",
                    crate::probe::MAX_BYTES
                ),
            ));
        }
        if self
            .capture_point
            .as_ref()
            .is_some_and(|p| p.is_empty() || p.len() > MAX_NAME_BYTES)
        {
            return Err(Error::new(
                ErrorCode::Usage,
                0,
                "capture_point",
                "must be 1 to 4096 bytes",
            ));
        }
        if self.tcp_policy == TcpPolicy::Tracker && self.ledger_full == LedgerFull::Cut {
            return Err(Error::new(
                ErrorCode::Usage,
                0,
                "tcp_policy",
                "--tcp-policy tracker requires --ledger-full fail",
            ));
        }
        let positive = [
            self.max_sessions,
            self.max_stream_span,
            self.max_fragment_contexts,
            self.max_fragment_sets,
            self.max_fragments_per_set,
            self.max_fragment_bytes,
            self.sort_memory_bytes,
            self.max_metadata_records,
            self.max_tcp_provisional_fins,
        ];
        if positive.contains(&0)
            || self.max_source_bytes == 0
            || self.idle_frames == 0
            || self.idle_timeout_ns <= 0
            || self.fragment_frame_lifetime == 0
            || self.max_work_bytes == 0
            || self.max_fragment_sets < self.max_fragment_contexts
            || self.max_fragment_bytes < self.max_fragment_contexts
        {
            return Err(Error::new(
                ErrorCode::Usage,
                0,
                "index_config",
                "every budget must be positive, with at least one fragment set and byte per context",
            ));
        }
        self.reader_limits().validate()?;
        self.fragment_limits().validate()
    }

    /// The capture point's canonical bytes: the declared one, or the object
    /// identity.
    pub fn capture_point_bytes(&self) -> Result<Vec<u8>> {
        let mut e = IndexEncoder::default();
        match &self.capture_point {
            Some(point) => {
                e.u8(1);
                e.text(point)?;
            }
            None => {
                e.u8(0);
                self.object.encode(&mut e)?;
            }
        }
        Ok(e.0)
    }

    pub fn reader_limits(&self) -> Limits {
        Limits {
            max_input_bytes: usize::try_from(self.max_source_bytes).unwrap_or(usize::MAX),
            max_records: usize::MAX,
            ..Limits::default()
        }
    }

    /// The limits of one fragment context: the fragment budgets shared by
    /// the contexts, as the stream engine shares them.
    pub fn fragment_limits(&self) -> Limits {
        Limits {
            max_stream_span: self.max_stream_span,
            max_fragment_sets: self.max_fragment_sets / self.max_fragment_contexts,
            max_fragments_per_set: self.max_fragments_per_set,
            max_retained_payload: self.max_fragment_bytes / self.max_fragment_contexts,
            fragment_frame_lifetime: self.fragment_frame_lifetime,
            ..Limits::default()
        }
    }

    /// Every setting that can change an output byte, in a fixed order. The
    /// sort memory, the work-byte budget, the source budget, the metadata
    /// budget and the provisional FIN budget only decide whether a run
    /// completes, so they are left out.
    pub fn profile(&self) -> Result<Vec<u8>> {
        let mut e = IndexEncoder::default();
        e.text(match self.tcp_policy {
            TcpPolicy::Frontier => "pcap-evidence.index-profile.v1",
            TcpPolicy::Tracker => "pcap-evidence.index-profile.tracker.v1",
        })?;
        e.bytes(&self.capture_point_bytes()?)?;
        e.u64(self.max_sessions as u64);
        e.u8(match self.ledger_full {
            LedgerFull::Fail => 0,
            LedgerFull::Cut => 1,
        });
        e.i128(self.idle_timeout_ns);
        e.u64(self.idle_frames);
        e.u64(self.max_stream_span as u64);
        e.u64(self.max_probe_bytes as u64);
        e.u64(self.max_tunnel_depth as u64);
        e.u64(self.max_fragment_contexts as u64);
        e.u64(self.max_fragment_sets as u64);
        e.u64(self.max_fragments_per_set as u64);
        e.u64(self.max_fragment_bytes as u64);
        e.u64(self.fragment_frame_lifetime);
        e.u8(match self.checksum_policy {
            ChecksumPolicy::Observe => 0,
            ChecksumPolicy::RequireValid => 1,
        });
        e.u16(self.community_id_seed);
        e.u8(match self.parse_mode {
            ParseMode::Strict => 0,
            ParseMode::Evidence => 1,
        });
        Ok(e.0)
    }

    pub fn profile_digest(&self) -> Result<[u8; 32]> {
        Ok(sha256::digest(&self.profile()?))
    }

    /// The profile as the receipt shows it.
    pub fn profile_json(&self) -> Result<Json> {
        Ok(Json::object([
            (
                "digest",
                pcap_evidence_core::hex::encode(&self.profile_digest()?).into(),
            ),
            (
                "capture_point",
                self.capture_point
                    .as_deref()
                    .map_or(Json::Null, |p| p.into()),
            ),
            ("max_sessions", Json::int(self.max_sessions)),
            ("ledger_full", self.ledger_full.as_str().into()),
            ("idle_timeout_ns", Json::int(self.idle_timeout_ns)),
            ("idle_frames", Json::int(self.idle_frames)),
            ("max_stream_span", Json::int(self.max_stream_span)),
            ("max_probe_bytes", Json::int(self.max_probe_bytes)),
            ("max_tunnel_depth", Json::int(self.max_tunnel_depth)),
            (
                "max_fragment_contexts",
                Json::int(self.max_fragment_contexts),
            ),
            ("max_fragment_sets", Json::int(self.max_fragment_sets)),
            (
                "max_fragments_per_set",
                Json::int(self.max_fragments_per_set),
            ),
            ("max_fragment_bytes", Json::int(self.max_fragment_bytes)),
            (
                "fragment_frame_lifetime",
                Json::int(self.fragment_frame_lifetime),
            ),
            (
                "checksum_policy",
                match self.checksum_policy {
                    ChecksumPolicy::Observe => "observe",
                    ChecksumPolicy::RequireValid => "require_valid",
                }
                .into(),
            ),
            ("community_id_seed", self.community_id_seed.into()),
            ("parse_mode", self.parse_mode.as_str().into()),
        ]))
    }
}
