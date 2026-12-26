//! Bounded, additive protocol semantics over existing evidence bytes.
//!
//! These APIs do not identify protocols, reconstruct streams, pair transactions,
//! infer device behavior, or authenticate a source. The caller supplies an already
//! framed input and its interpretation context. Output retains exact witnesses.
use crate::json::Json;
use crate::provenance::EvidenceBytes;
use crate::{sha256, Error, ErrorCode, Result};
use std::ops::Range;

pub const SCHEMA: &str = "pcap-evidence.semantic-subset.v2";

/// Logical work/output bounds, not a process-level memory sandbox.
#[derive(Clone, Debug)]
pub struct Limits {
    pub max_input_bytes: usize,
    pub max_records: usize,
    pub max_fields: usize,
    pub max_source_spans: usize,
    pub max_work: usize,
    pub max_json_bytes: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_input_bytes: 65_536,
            max_records: 2048,
            max_fields: 8192,
            max_source_spans: 16_384,
            max_work: 1_048_576,
            max_json_bytes: 4 * 1024 * 1024,
        }
    }
}
impl Limits {
    /// A stricter parent budget cannot accidentally authorize more semantic work.
    pub fn from_capture(limits: &crate::Limits) -> Self {
        let defaults = Self::default();
        Self {
            max_input_bytes: defaults.max_input_bytes.min(limits.max_application_bytes),
            max_records: defaults.max_records.min(limits.max_protocol_messages),
            max_fields: defaults.max_fields.min(limits.max_protocol_messages),
            ..defaults
        }
    }
    pub fn validate(&self) -> Result<()> {
        if [
            self.max_input_bytes,
            self.max_records,
            self.max_fields,
            self.max_source_spans,
            self.max_work,
            self.max_json_bytes,
        ]
        .contains(&0)
            || self.max_input_bytes > 16 * 1024 * 1024
            || self.max_records > 65_536
            || self.max_fields > 262_144
            || self.max_source_spans > 1_048_576
            || self.max_work > 64 * 1024 * 1024
            || self.max_json_bytes > 64 * 1024 * 1024
        {
            return Err(Error::new(
                ErrorCode::Usage,
                0,
                "semantic_limits",
                "zero or excessive limit",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    DecodedSubset,
    Incomplete,
    Unsupported,
    Rejected,
    Limited,
}
impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DecodedSubset => "decoded_subset",
            Self::Incomplete => "incomplete",
            Self::Unsupported => "unsupported",
            Self::Rejected => "rejected",
            Self::Limited => "limit_exceeded",
        }
    }
}

/// Floats stay IEEE bit patterns: even NaN payloads and signed zero are preserved.
/// Wire times stay raw millisecond counts, never promoted to synchronized time.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Value {
    Unsigned(u64),
    Signed(i64),
    Boolean(bool),
    Float32Bits(u32),
    Float64Bits(u64),
    OctetsSha256 { length: usize, digest: [u8; 32] },
    Milliseconds48(u64),
    RelativeMilliseconds16(u16),
}
impl Value {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Unsigned(_) => "unsigned",
            Self::Signed(_) => "signed",
            Self::Boolean(_) => "boolean",
            Self::Float32Bits(_) => "ieee754_binary32_bits",
            Self::Float64Bits(_) => "ieee754_binary64_bits",
            Self::OctetsSha256 { .. } => "octets_sha256",
            Self::Milliseconds48(_) => "wire_milliseconds_48",
            Self::RelativeMilliseconds16(_) => "relative_milliseconds_16_unresolved",
        }
    }
    pub fn json(&self) -> Json {
        match self {
            Self::Unsigned(n) | Self::Milliseconds48(n) => n.to_string().into(),
            Self::Signed(n) => n.to_string().into(),
            Self::Boolean(b) => (*b).into(),
            Self::Float32Bits(n) => format!("{n:08x}").into(),
            Self::Float64Bits(n) => format!("{n:016x}").into(),
            Self::OctetsSha256 { length, digest } => Json::object([
                ("length", length.to_string().into()),
                ("sha256", sha256::hex(digest).into()),
            ]),
            Self::RelativeMilliseconds16(n) => (*n).into(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Field {
    name: &'static str,
    value: Value,
    pub(crate) range: Range<usize>,
    pub(crate) bit: Option<u8>,
    pub(crate) basis: &'static str,
}
impl Field {
    pub fn name(&self) -> &'static str {
        self.name
    }
    pub fn value(&self) -> &Value {
        &self.value
    }
    pub fn range(&self) -> Range<usize> {
        self.range.clone()
    }
    pub fn bit(&self) -> Option<u8> {
        self.bit
    }
    pub fn basis(&self) -> &'static str {
        self.basis
    }
    pub(crate) fn new(name: &'static str, value: Value, range: Range<usize>) -> Self {
        Self {
            name,
            value,
            range,
            bit: None,
            basis: "direct_wire_field",
        }
    }
    pub(crate) fn bit_field(name: &'static str, value: bool, byte: usize, bit: u8) -> Self {
        Self {
            name,
            value: Value::Boolean(value),
            range: byte..byte + 1,
            bit: Some(bit),
            basis: "lsb_zero_bit_position",
        }
    }
    pub(crate) fn derived(
        name: &'static str,
        value: u64,
        range: Range<usize>,
        basis: &'static str,
    ) -> Self {
        Self {
            name,
            value: Value::Unsigned(value),
            range,
            bit: None,
            basis,
        }
    }
}
#[derive(Clone, Debug)]
pub struct Record {
    pub(crate) kind: &'static str,
    pub(crate) range: Range<usize>,
    pub(crate) fields: Vec<Field>,
}
impl Record {
    pub fn kind(&self) -> &'static str {
        self.kind
    }
    pub fn range(&self) -> Range<usize> {
        self.range.clone()
    }
    pub fn fields(&self) -> &[Field] {
        &self.fields
    }
    pub(crate) fn new(kind: &'static str, range: Range<usize>, fields: Vec<Field>) -> Self {
        Self {
            kind,
            range,
            fields,
        }
    }
}
#[derive(Clone, Debug)]
pub struct Issue {
    pub code: &'static str,
    pub range: Range<usize>,
}

/// Fields are immutable; offsets cannot be forged after validation. Parsing
/// failure retains complete preceding records and a source-backed undecoded tail.
pub struct Report<'a> {
    source: &'a EvidenceBytes,
    protocol: &'static str,
    context: &'static str,
    pub(crate) limits: Limits,
    status: Status,
    consumed: usize,
    pub(crate) records: Vec<Record>,
    issues: Vec<Issue>,
    pub(crate) fields: usize,
    pub(crate) spans: usize,
    pub(crate) work: usize,
}
impl<'a> Report<'a> {
    pub fn status(&self) -> Status {
        self.status
    }
    pub fn consumed(&self) -> usize {
        self.consumed
    }
    pub fn records(&self) -> &[Record] {
        &self.records
    }
    pub fn issues(&self) -> &[Issue] {
        &self.issues
    }
    pub fn source(&self) -> &EvidenceBytes {
        self.source
    }
    /// Where the decoder stopped, and why. That is the end of its input if more should follow.
    pub fn stopped(&self) -> Option<(usize, &'static str)> {
        let rest = self.consumed..self.source.len();
        let whole = rest.is_empty() && self.status != Status::Incomplete;
        if self.status == Status::DecodedSubset || whole {
            return None;
        }
        let issue = self.issues.iter().find(|issue| issue.range == rest);
        Some((rest.start, issue.map_or("semantic_output", |i| i.code)))
    }
    pub(crate) fn new(
        source: &'a EvidenceBytes,
        protocol: &'static str,
        context: &'static str,
        limits: Limits,
    ) -> Result<Self> {
        limits.validate()?;
        if source.len() > limits.max_input_bytes || source.spans().len() > limits.max_source_spans {
            return Err(Error::limit("semantic_input"));
        }
        if !source.validate() {
            return Err(Error::new(
                ErrorCode::Invariant,
                0,
                "semantic_provenance",
                "invalid source spans",
            ));
        }
        let work = source
            .len()
            .checked_add(source.spans().len())
            .filter(|n| *n <= limits.max_work)
            .ok_or_else(|| Error::limit("semantic_work"))?;
        Ok(Self {
            source,
            protocol,
            context,
            limits,
            status: Status::DecodedSubset,
            consumed: 0,
            records: Vec::new(),
            issues: Vec::new(),
            fields: 0,
            spans: 0,
            work,
        })
    }
    pub(crate) fn add(&mut self, record: Record) -> Result<()> {
        let input = self.source.len();
        if record.range.start > record.range.end || record.range.end > input {
            return Err(Error::new(
                ErrorCode::Invariant,
                0,
                "semantic_record",
                "invalid record range",
            ));
        }
        let source_spans = self.source.spans();
        let single_span = source_spans.len() == 1;
        let mut spans = 0usize;
        for f in &record.fields {
            if f.range.start >= f.range.end || f.range.end > input || f.bit.is_some_and(|n| n > 7) {
                return Err(Error::new(
                    ErrorCode::Invariant,
                    0,
                    "semantic_field",
                    "invalid field witness",
                ));
            }
            let count = if single_span {
                1
            } else {
                let first = source_spans.partition_point(|s| s.end <= f.range.start);
                source_spans[first..]
                    .iter()
                    .take_while(|s| s.start < f.range.end)
                    .count()
            };
            spans = spans
                .checked_add(count)
                .ok_or_else(|| Error::limit("semantic_spans"))?;
        }
        let fields = self
            .fields
            .checked_add(record.fields.len())
            .ok_or_else(|| Error::limit("semantic_fields"))?;
        let total_spans = self
            .spans
            .checked_add(spans)
            .ok_or_else(|| Error::limit("semantic_spans"))?;
        let work = self
            .work
            .checked_add(spans)
            .and_then(|n| n.checked_add(record.fields.len()))
            .ok_or_else(|| Error::limit("semantic_work"))?;
        if self.records.len() >= self.limits.max_records
            || fields > self.limits.max_fields
            || total_spans > self.limits.max_source_spans
            || work > self.limits.max_work
        {
            return Err(Error::limit("semantic_output"));
        }
        self.records.push(record);
        self.fields = fields;
        self.spans = total_spans;
        self.work = work;
        Ok(())
    }
    pub(crate) fn advance(&mut self, n: usize) {
        self.consumed = n;
    }
    pub(crate) fn warn(&mut self, code: &'static str, range: Range<usize>) {
        // Decoder-owned issue strings only; number of diagnostics is bounded.
        if self.issues.len() < self.limits.max_records {
            self.issues.push(Issue { code, range });
        } else {
            self.status = Status::Limited;
        }
    }
    pub(crate) fn stop(&mut self, error: Error, at: usize) {
        self.status = match error.code {
            ErrorCode::Truncated => Status::Incomplete,
            ErrorCode::UnsupportedTransport | ErrorCode::UnsupportedVersion => Status::Unsupported,
            ErrorCode::LimitExceeded => Status::Limited,
            _ => Status::Rejected,
        };
        self.consumed = at.min(self.source.len());
        self.warn(error.field, self.consumed..self.source.len());
        if self.tail_spans() > self.limits.max_source_spans - self.spans
            && self.issues.len() < self.limits.max_records
        {
            self.warn("semantic_tail_spans", self.consumed..self.source.len());
        }
    }
    /// Tail provenance shares the same span allowance as the decoded fields.
    pub(crate) fn tail_spans(&self) -> usize {
        let spans = self.source.spans();
        spans.len() - spans.partition_point(|s| s.end <= self.consumed)
    }

    pub fn json(&self) -> Result<Json> {
        let tail_limited = self.tail_spans() > self.limits.max_source_spans - self.spans;
        let single_span_cache = (self.source.spans().len() == 1).then(|| {
            let s = &self.source.spans()[0];
            (
                s.packet.frame.to_string(),
                s.packet.record_offset.to_string(),
            )
        });
        let head = [
            ("schema", SCHEMA.into()),
            ("protocol", self.protocol.into()),
            ("decoder", "independent-tier-a-subset/1".into()),
            ("context", self.context.into()),
            ("status", self.status.as_str().into()),
            ("support", "implemented-partial".into()),
            ("input_length", self.source.len().to_string().into()),
            ("input_sha256", digest(self.source.data())),
            ("consumed", self.consumed.to_string().into()),
            (
                "all_input_consumed",
                (self.status == Status::DecodedSubset && self.consumed == self.source.len()).into(),
            ),
        ];
        let tail = [
            (
                "source_binding",
                "inherited_from_parent_capture_or_run".into(),
            ),
            (
                "records",
                Json::array(self.records.iter().map(|r| {
                    Json::object([
                        ("kind", r.kind.into()),
                        ("range", range_json(&r.range)),
                        (
                            "fields",
                            Json::array(r.fields.iter().map(|f| {
                                Json::object([
                                    ("name", f.name.into()),
                                    ("type", f.value.kind().into()),
                                    ("value", f.value.json()),
                                    ("range", range_json(&f.range)),
                                    ("basis", f.basis.into()),
                                    ("bit", f.bit.map_or(Json::Null, Json::from)),
                                    (
                                        "evidence",
                                        witness_cached(
                                            self.source,
                                            &f.range,
                                            true,
                                            single_span_cache.as_ref(),
                                        ),
                                    ),
                                ])
                            })),
                        ),
                    ])
                })),
            ),
            (
                "issues",
                Json::array(self.issues.iter().map(|i| {
                    Json::object([("code", i.code.into()), ("range", range_json(&i.range))])
                })),
            ),
            (
                "undecoded_tail",
                if self.consumed < self.source.len() {
                    Json::object([
                        ("range", range_json(&(self.consumed..self.source.len()))),
                        (
                            "evidence",
                            witness(
                                self.source,
                                &(self.consumed..self.source.len()),
                                !tail_limited,
                            ),
                        ),
                    ])
                } else {
                    Json::Null
                },
            ),
        ];
        let value = Json::object(
            head.into_iter()
                .chain(crate::claims::members(crate::claims::REPORT))
                .chain(tail),
        );
        value.encoded_len_bounded(self.limits.max_json_bytes)?;
        Ok(value)
    }
}

pub(crate) fn range_json(r: &Range<usize>) -> Json {
    Json::object([("start", Json::int(r.start)), ("end", Json::int(r.end))])
}

pub(crate) fn digest(bytes: &[u8]) -> Json {
    sha256::hex(&sha256::digest(bytes)).into()
}

pub(crate) fn text_or_hex_field(bytes: &[u8]) -> (&'static str, Json) {
    match std::str::from_utf8(bytes) {
        Ok(s) if !s.chars().any(char::is_control) => ("text", s.into()),
        _ => ("hex", pcap_evidence_core::hex::encode(bytes).into()),
    }
}

pub(crate) fn text_or_hex(bytes: &[u8]) -> Json {
    Json::object([text_or_hex_field(bytes)])
}

/// The evidence of `range` of `source` in the one evidence encoding
/// ([`pcap_evidence_core::provenance::Evidence`]), its spans relative to the
/// range. `with_spans` false (the report's span budget is spent) lists no
/// spans and no packets; the length and digest remain.
fn witness_cached(
    source: &EvidenceBytes,
    range: &Range<usize>,
    with_spans: bool,
    single_span: Option<&(String, String)>,
) -> Json {
    if with_spans {
        if let Some((frame_s, offset_s)) = single_span {
            let s = &source.spans()[0];
            let a = range.start.max(s.start);
            let b = range.end.min(s.end);
            return Json::object([
                ("byte_length", Json::int(range.len())),
                (
                    "reconstructed_sha256",
                    digest(&source.data()[range.clone()]),
                ),
                (
                    "packets",
                    Json::Array(vec![Json::object([
                        ("frame", Json::String(frame_s.clone())),
                        ("record_offset", Json::String(offset_s.clone())),
                    ])]),
                ),
                (
                    "spans",
                    Json::Array(vec![Json::object([
                        ("frame", Json::String(frame_s.clone())),
                        ("record_offset", Json::String(offset_s.clone())),
                        ("packet_start", Json::int(s.packet_start + (a - s.start))),
                        ("start", Json::int(a - range.start)),
                        ("end", Json::int(b - range.start)),
                    ])]),
                ),
            ]);
        }
    }
    witness(source, range, with_spans)
}

fn witness(source: &EvidenceBytes, range: &Range<usize>, with_spans: bool) -> Json {
    use pcap_evidence_core::provenance::{packet_ref, span, Evidence, SourceSpan};
    let digest = sha256::digest(&source.data()[range.clone()]);
    if with_spans && source.spans().len() == 1 {
        let s = &source.spans()[0];
        let a = range.start.max(s.start);
        let b = range.end.min(s.end);
        let p = packet_ref(&s.packet);
        let sp = span(
            &s.packet,
            s.packet_start + (a - s.start),
            a - range.start,
            b - range.start,
        );
        return Json::object([
            ("byte_length", Json::int(range.len())),
            ("reconstructed_sha256", sha256::hex(&digest).into()),
            ("packets", Json::Array(vec![p])),
            ("spans", Json::Array(vec![sp])),
        ]);
    }
    let first = source.spans().partition_point(|s| s.end <= range.start);
    let spans: Vec<SourceSpan> = if with_spans {
        source.spans()[first..]
            .iter()
            .take_while(|s| s.start < range.end)
            .map(|s| {
                let a = range.start.max(s.start);
                let b = range.end.min(s.end);
                SourceSpan {
                    start: a - range.start,
                    end: b - range.start,
                    packet: s.packet,
                    packet_start: s.packet_start + (a - s.start),
                }
            })
            .collect()
    } else {
        Vec::new()
    };
    let mut packets: Vec<_> = spans.iter().map(|s| s.packet).collect();
    packets.sort();
    packets.dedup();
    Evidence {
        spans,
        packets,
        reconstructed_sha256: Some(digest),
        byte_length: range.len(),
    }
    .json()
}

pub(crate) fn fail(code: ErrorCode, at: usize, field: &'static str) -> Error {
    Error::new(
        code,
        at as u64,
        field,
        "semantic subset stopped; tail retained without resynchronization",
    )
}
pub(crate) fn need(bytes: &[u8], at: usize, count: usize, field: &'static str) -> Result<()> {
    if at.checked_add(count).is_none_or(|n| n > bytes.len()) {
        Err(fail(ErrorCode::Truncated, at, field))
    } else {
        Ok(())
    }
}
pub(crate) fn uint(bytes: &[u8], at: usize, count: usize, little: bool) -> u64 {
    let mut n = 0u64;
    if little {
        for i in (0..count).rev() {
            n = (n << 8) | u64::from(bytes[at + i]);
        }
    } else {
        for &b in &bytes[at..at + count] {
            n = (n << 8) | u64::from(b);
        }
    }
    n
}
/// The output object for an [`Error`], [`Error::json`]: `code` and `field`.
/// Every report that carries an error uses this writer.
pub fn error_json(error: &Error) -> Json {
    error.json()
}

/// Safe nested JSON adapter: a failure is data, never a silently missing extension.
pub fn as_json(result: Result<Report<'_>>) -> Json {
    match result.and_then(|r| r.json()) {
        Ok(value) => value,
        Err(e) => Json::object(
            [
                ("schema", SCHEMA.into()),
                (
                    "status",
                    if e.code == ErrorCode::LimitExceeded {
                        "limit_exceeded"
                    } else {
                        "rejected"
                    }
                    .into(),
                ),
                ("error", error_json(&e)),
            ]
            .into_iter()
            .chain(crate::claims::members(crate::claims::DEVICE_EFFECT)),
        ),
    }
}
