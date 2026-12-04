//! Generic, caller-asserted imported evidence context. No I/O or wire authority.
//! Immutable identities partition observations; clocks never order them.
use crate::budget::tree_budget;
use crate::render::claims::{self, Claims};
use crate::util::{
    array, member, number, optional_direction, optional_text, require_sha256_hex, text,
};
use pcap_evidence_core::depth::{bad, Limits};
use pcap_evidence_core::{json::Json, Error, Result};

pub const CONTEXT_SCHEMA: &str = "pcap-evidence.bgp.import-context.v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClockPolicy {
    Unknown,
    SourceLabel,
    IngestionLabel,
}
impl ClockPolicy {
    fn name(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::SourceLabel => "source_label",
            Self::IngestionLabel => "ingestion_label",
        }
    }
}

/// Accuracy is a caller label, not a measured guarantee. None is never zero.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObservationClock {
    pub policy: ClockPolicy,
    pub clock_id: Option<String>,
    pub reported_uncertainty_ns: Option<u64>,
}
impl Default for ObservationClock {
    fn default() -> Self {
        Self {
            policy: ClockPolicy::Unknown,
            clock_id: None,
            reported_uncertainty_ns: None,
        }
    }
}

/// At least one of batch_id or sha256 is required. Neither authenticates a source.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct SourceBatch {
    pub batch_id: Option<String>,
    pub sha256: Option<String>,
    pub byte_length: Option<u64>,
}

/// A source-relative half-open interval, NOT a packet span. Order and repeats stay.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceRange {
    pub start: u64,
    pub end: u64,
    pub sha256: Option<String>,
}

/// Everything here is supplied, not inferred from timestamps, peers or paths.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImportContext {
    pub source_id: String,
    pub source_schema: String,
    pub source_version: Option<String>,
    pub clock: ObservationClock,
    pub batch: SourceBatch,
    pub checkpoint_id: String,
    pub session: String,
    pub generation: u64,
    pub direction: Option<u8>,
    pub peer: Option<String>,
    pub local: Option<String>,
    pub provenance: Vec<SourceRange>,
}

/// A source-local continuity cut with its original immutable witness.
/// Its exact scope may become known after a partial header is enriched, without
/// changing the decoder session or permitting same-generation route currency.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImportContinuityCut {
    pub context: ImportContext,
    pub record_id: String,
    pub reason: String,
}

/// Producer-owned source semantics. Opaque references are evidence, not input
/// to this classification or a substitute for checked observation bindings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ImportedSourceEventKind {
    Open,
    Keepalive,
    Update,
    Notification,
    RouteRefresh,
    SessionMetadata,
    ContinuityGap,
    /// A source occurrence that caused a decoder generation boundary. Its
    /// context preserves the occurrence's original reported generation; this
    /// classification is not a standalone native reset command.
    GenerationBoundary,
    Opaque,
}

/// Separate checkpoint/batch namespaces never act as continuation of each other.
/// Clock and record spans are record metadata, not partition selection inputs.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct ImportPartition {
    pub source_schema: String,
    pub source_version: Option<String>,
    pub batch: SourceBatch,
    pub checkpoint_id: String,
    pub peer: Option<String>,
    pub local: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GenerationBoundary {
    pub previous_generation: u64,
    pub reason: String,
}

pub(crate) fn optional(s: &Option<String>) -> Json {
    s.clone().map_or(Json::Null, Json::String)
}
fn optional_number(n: Option<u64>) -> Json {
    n.map_or(Json::Null, |v| v.to_string().into())
}
fn optional_u64(v: &Json) -> Result<Option<u64>> {
    if v == &Json::Null {
        Ok(None)
    } else {
        Ok(Some(number(v)?))
    }
}
pub(crate) fn identity(s: &str, l: &Limits) -> Result<()> {
    identity_limit(s, l.input_bytes.min(1024))
}
pub(crate) fn identity_limit(s: &str, maximum: usize) -> Result<()> {
    if s.len() > maximum {
        return Err(Error::limit("bgp_import_metadata"));
    }
    if s.trim().is_empty() || s.chars().any(char::is_control) {
        return Err(bad(
            "bgp_import_identity",
            0,
            "nonempty control-free identity required",
        ));
    }
    Ok(())
}
pub(crate) fn optional_identity(s: &Option<String>, l: &Limits) -> Result<()> {
    if let Some(s) = s {
        identity(s, l)?;
    }
    Ok(())
}
fn hash(s: &str) -> Result<()> {
    require_sha256_hex(
        s,
        "bgp_import_hash",
        "expected 64 lowercase SHA-256 hexadecimal digits",
    )
}
fn exact_keys(value: &Json, keys: &[&str]) -> Result<()> {
    let Json::Object(items) = value else {
        return Err(bad("bgp_import_shape", 0, "expected object"));
    };
    if items.len() != keys.len() || items.iter().any(|(k, _)| !keys.contains(k)) {
        return Err(bad(
            "bgp_import_shape",
            0,
            "missing or unknown context field",
        ));
    }
    // Duplicate keys are rejected by tree_budget before this helper is used.
    Ok(())
}
impl SourceBatch {
    fn validate(&self, l: &Limits) -> Result<()> {
        optional_identity(&self.batch_id, l)?;
        if let Some(h) = &self.sha256 {
            hash(h)?;
        }
        if self.batch_id.is_none() && self.sha256.is_none() {
            return Err(bad(
                "bgp_import_batch",
                0,
                "immutable batch identity or source hash required",
            ));
        }
        Ok(())
    }
    fn json(&self) -> Json {
        Json::object([
            ("batch_id", optional(&self.batch_id)),
            ("sha256", optional(&self.sha256)),
            ("byte_length", optional_number(self.byte_length)),
        ])
    }
    fn from_json(v: &Json) -> Result<Self> {
        exact_keys(v, &["batch_id", "sha256", "byte_length"])?;
        Ok(Self {
            batch_id: optional_text(member(v, "batch_id")?)?,
            sha256: optional_text(member(v, "sha256")?)?,
            byte_length: optional_u64(member(v, "byte_length")?)?,
        })
    }
}
impl ImportPartition {
    pub(crate) fn json(&self) -> Json {
        Json::object([
            ("source_schema", self.source_schema.clone().into()),
            ("source_version", optional(&self.source_version)),
            ("batch", self.batch.json()),
            ("checkpoint_id", self.checkpoint_id.clone().into()),
            ("peer", optional(&self.peer)),
            ("local", optional(&self.local)),
        ])
    }
}
impl ImportContext {
    /// Conservative logical retention charge without allocating JSON or
    /// cloning metadata. Callers may multiply by six to admit escaped output.
    pub fn retained_charge(&self) -> Result<usize> {
        let mut bytes = 1024usize;
        for value in [
            Some(self.source_id.as_str()),
            Some(self.source_schema.as_str()),
            self.source_version.as_deref(),
            self.clock.clock_id.as_deref(),
            self.batch.batch_id.as_deref(),
            self.batch.sha256.as_deref(),
            Some(self.checkpoint_id.as_str()),
            Some(self.session.as_str()),
            self.peer.as_deref(),
            self.local.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            bytes = bytes
                .checked_add(value.len())
                .ok_or_else(|| Error::limit("bgp_import_retained"))?;
        }
        for range in &self.provenance {
            bytes = bytes
                .checked_add(128)
                .and_then(|n| n.checked_add(range.sha256.as_ref().map_or(0, String::len)))
                .ok_or_else(|| Error::limit("bgp_import_retained"))?;
        }
        Ok(bytes)
    }

    pub(crate) fn partition(&self) -> ImportPartition {
        ImportPartition {
            source_schema: self.source_schema.clone(),
            source_version: self.source_version.clone(),
            batch: self.batch.clone(),
            checkpoint_id: self.checkpoint_id.clone(),
            peer: self.peer.clone(),
            local: self.local.clone(),
        }
    }
    pub fn validate(&self, l: &Limits) -> Result<()> {
        l.validate()?;
        for s in [
            &self.source_id,
            &self.source_schema,
            &self.checkpoint_id,
            &self.session,
        ] {
            identity(s, l)?;
        }
        for s in [
            &self.source_version,
            &self.peer,
            &self.local,
            &self.clock.clock_id,
        ] {
            optional_identity(s, l)?;
        }
        self.batch.validate(l)?;
        let mut metadata_bytes = 0usize;
        for s in [
            &self.source_id,
            &self.source_schema,
            &self.checkpoint_id,
            &self.session,
        ]
        .into_iter()
        .chain(self.source_version.iter())
        .chain(self.peer.iter())
        .chain(self.local.iter())
        .chain(self.clock.clock_id.iter())
        .chain(self.batch.batch_id.iter())
        .chain(self.batch.sha256.iter())
        {
            metadata_bytes = metadata_bytes
                .checked_add(s.len())
                .filter(|n| *n <= l.input_bytes)
                .ok_or_else(|| Error::limit("bgp_import_context_bytes"))?;
        }
        if metadata_bytes.saturating_add(self.provenance.len().saturating_mul(96)) > l.work {
            return Err(Error::limit("bgp_import_context_work"));
        }
        if self.direction.is_some_and(|d| d > 1) {
            return Err(bad(
                "bgp_import_direction",
                0,
                "direction must be zero or one",
            ));
        }
        if self.clock.policy == ClockPolicy::Unknown
            && (self.clock.clock_id.is_some() || self.clock.reported_uncertainty_ns.is_some())
        {
            return Err(bad(
                "bgp_import_clock",
                0,
                "unknown clock policy cannot assert a clock or accuracy",
            ));
        }
        if self.provenance.len() > l.spans.min(l.elements) {
            return Err(Error::limit("bgp_import_spans"));
        }
        // Guard traversal/allocation before constructing the JSON tree.
        if self.provenance.len().saturating_mul(5).saturating_add(32) > l.fields
            || self.provenance.len().saturating_mul(96).saturating_add(32) > l.work
        {
            return Err(Error::limit("bgp_import_context_work"));
        }
        for span in &self.provenance {
            if span.start >= span.end || self.batch.byte_length.is_some_and(|n| span.end > n) {
                return Err(bad(
                    "bgp_import_range",
                    0,
                    "source range is empty, inverted or outside declared batch",
                ));
            }
            if let Some(h) = &span.sha256 {
                hash(h)?;
            }
        }
        let raw = self.json();
        tree_budget(&raw, l)?;
        raw.encode_bounded(l.input_bytes.min(l.output_bytes))?;
        Ok(())
    }
    pub(crate) fn json(&self) -> Json {
        claims::object!([
            ("schema", CONTEXT_SCHEMA.into()),
            ("source_id", self.source_id.clone().into()),
            ("source_schema", self.source_schema.clone().into()),
            ("source_version", optional(&self.source_version)),
            (
                "clock",
                claims::object!([
                    ("policy", self.clock.policy.name().into()),
                    ("clock_id", optional(&self.clock.clock_id)),
                    (
                        "reported_uncertainty_ns",
                        optional_number(self.clock.reported_uncertainty_ns),
                    ),
                    ..claims::IMPORT_CLOCK,
                ]),
            ),
            ("batch", self.batch.json()),
            ("checkpoint_id", self.checkpoint_id.clone().into()),
            ("session", self.session.clone().into()),
            ("generation", self.generation.to_string().into()),
            ("direction", self.direction.map_or(Json::Null, Json::from)),
            ("peer", optional(&self.peer)),
            ("local", optional(&self.local)),
            (
                "provenance",
                Json::array(self.provenance.iter().map(|s| {
                    Json::object([
                        ("start", s.start.to_string().into()),
                        ("end", s.end.to_string().into()),
                        ("sha256", optional(&s.sha256)),
                    ])
                })),
            ),
            ..claims::IMPORT_CONTEXT,
        ])
    }
    pub fn to_json(&self, l: &Limits) -> Result<Json> {
        self.validate(l)?;
        Ok(self.json())
    }
    /// Reads a stored or caller-supplied context; its claims must hold the
    /// values [`Self::json`] renders.
    pub fn from_json(v: &Json, l: &Limits) -> Result<Self> {
        fn holds(v: &Json, claims: &Claims) -> Result<bool> {
            for (name, claim) in claims.members() {
                if member(v, name)? != &claim {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        l.validate()?;
        tree_budget(v, l)?;
        v.encode_bounded(l.input_bytes.min(l.output_bytes))?;
        exact_keys(
            v,
            &[
                "schema",
                "source_id",
                "source_schema",
                "source_version",
                "clock",
                "batch",
                "checkpoint_id",
                "session",
                "generation",
                "direction",
                "peer",
                "local",
                "provenance",
                "wire_verified",
                "source_authenticated",
            ],
        )?;
        if text(member(v, "schema")?)? != CONTEXT_SCHEMA || !holds(v, &claims::IMPORT_CONTEXT)? {
            return Err(bad(
                "bgp_import_schema",
                0,
                "invalid schema or authority claim",
            ));
        }
        let clock = member(v, "clock")?;
        exact_keys(
            clock,
            &[
                "policy",
                "clock_id",
                "reported_uncertainty_ns",
                "ordering_established",
            ],
        )?;
        if !holds(clock, &claims::IMPORT_CLOCK)? {
            return Err(bad(
                "bgp_import_clock",
                0,
                "clock does not establish ordering",
            ));
        }
        let policy = match text(member(clock, "policy")?)? {
            "unknown" => ClockPolicy::Unknown,
            "source_label" => ClockPolicy::SourceLabel,
            "ingestion_label" => ClockPolicy::IngestionLabel,
            _ => return Err(bad("bgp_import_clock", 0, "unknown clock policy code")),
        };
        let spans = array(member(v, "provenance")?)?;
        if spans.len() > l.spans.min(l.elements) {
            return Err(Error::limit("bgp_import_spans"));
        }
        let mut provenance = Vec::new();
        for s in spans {
            exact_keys(s, &["start", "end", "sha256"])?;
            provenance.push(SourceRange {
                start: number(member(s, "start")?)?,
                end: number(member(s, "end")?)?,
                sha256: optional_text(member(s, "sha256")?)?,
            });
        }
        let context = Self {
            source_id: text(member(v, "source_id")?)?.into(),
            source_schema: text(member(v, "source_schema")?)?.into(),
            source_version: optional_text(member(v, "source_version")?)?,
            clock: ObservationClock {
                policy,
                clock_id: optional_text(member(clock, "clock_id")?)?,
                reported_uncertainty_ns: optional_u64(member(clock, "reported_uncertainty_ns")?)?,
            },
            batch: SourceBatch::from_json(member(v, "batch")?)?,
            checkpoint_id: text(member(v, "checkpoint_id")?)?.into(),
            session: text(member(v, "session")?)?.into(),
            generation: number(member(v, "generation")?)?,
            direction: optional_direction(member(v, "direction")?)?,
            peer: optional_text(member(v, "peer")?)?,
            local: optional_text(member(v, "local")?)?,
            provenance,
        };
        context.validate(l)?;
        Ok(context)
    }
}
impl GenerationBoundary {
    pub(crate) fn validate(&self, context: &ImportContext, l: &Limits) -> Result<()> {
        identity(&self.reason, l)?;
        if self.previous_generation.checked_add(1) != Some(context.generation)
            || context.direction.is_some()
        {
            return Err(bad(
                "bgp_import_boundary",
                0,
                "reset requires the exact successor generation and no direction",
            ));
        }
        Ok(())
    }
    pub(crate) fn from_json(v: &Json, context: &ImportContext, l: &Limits) -> Result<Self> {
        exact_keys(v, &["previous_generation", "reason"])?;
        let b = Self {
            previous_generation: number(member(v, "previous_generation")?)?,
            reason: text(member(v, "reason")?)?.into(),
        };
        b.validate(context, l)?;
        Ok(b)
    }
    pub(crate) fn json(&self) -> Json {
        Json::object([
            (
                "previous_generation",
                self.previous_generation.to_string().into(),
            ),
            ("reason", self.reason.clone().into()),
        ])
    }
}
