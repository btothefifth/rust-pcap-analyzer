//! Bounded interval queries. All conflicting bytes and placement hypotheses survive.
use crate::{
    bad,
    generation::GenerationId,
    index::{Index, Row},
    journal::{self, Reader},
    model::{Config, SourceIdentity, TcpInput},
    pipeline::{decode_tcp_record, PacketRow},
    state::Decision,
    workspace::{self, Seal, JOURNAL, PACKETS, RANGES},
    Error, Result,
};
use pcap_evidence_core::json::LegacyNumber;
use pcap_evidence_core::{
    json::Json,
    provenance::{EvidenceBytes, PacketId},
    sha256,
};
use std::{
    collections::BTreeSet,
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

/// One page read by [`History::evidence_page`].
#[derive(Debug)]
pub enum Page {
    Read(Vec<EvidencePiece>),
    /// The page exceeded a query work budget (`query_work`, `query_scan`,
    /// `query_intervals`, `query_evidence_references`) and read nothing; a
    /// narrower page may fit.
    OverBudget(Error),
}

/// A failed range read: a query work budget, which a narrower page may fit,
/// or anything else, which is final.
enum PageFailure {
    Budget(Error),
    Fatal(Error),
}
impl PageFailure {
    fn budget(field: &'static str) -> Self {
        Self::Budget(Error::limit(field))
    }
    fn error(self) -> Error {
        match self {
            Self::Budget(error) | Self::Fatal(error) => error,
        }
    }
}
impl From<Error> for PageFailure {
    fn from(error: Error) -> Self {
        Self::Fatal(error)
    }
}
impl From<std::io::Error> for PageFailure {
    fn from(error: std::io::Error) -> Self {
        Self::Fatal(error.into())
    }
}

pub struct History {
    source: File,
    journal: Reader,
    index: Index,
    packets: File,
    pub config: Config,
    pub identity: SourceIdentity,
}

impl History {
    /// Checks complete chain and source/index hashes, NOT normative correctness or
    /// semantic replay. Use pipeline::verify_file for same-engine source-derived replay.
    pub fn open(source: &Path, workspace: &Path) -> Result<Self> {
        let mut reader = Reader::open(&workspace.join(JOURNAL))?;
        let config = reader.header.profile.config.clone();
        if workspace::hash_file(source, config.max_source_bytes)? != reader.header.source {
            return Err(bad("history_source", "source identity mismatch"));
        }
        let mut seal = None;
        while let Some(r) = reader.next_record()? {
            if r.kind == journal::SEAL {
                seal = Some(r.body);
            }
        }
        let body = seal.ok_or_else(|| {
            bad(
                "history_incomplete",
                "no complete seal; do not present partial history as verified",
            )
        })?;
        let seal = Seal::decode(&body)?;
        let range = workspace::hash_file(&workspace.join(RANGES), config.max_disk_bytes)?;
        let packet = workspace::hash_file(&workspace.join(PACKETS), config.max_disk_bytes)?;
        if range != seal.ranges
            || packet != seal.packet_index
            || range.bytes
                != seal
                    .intervals
                    .checked_mul(crate::index::WIDTH as u64)
                    .ok_or_else(|| Error::limit("index_count"))?
            || packet.bytes
                != seal
                    .packets
                    .checked_mul(PacketRow::WIDTH as u64)
                    .ok_or_else(|| Error::limit("packet_count"))?
        {
            return Err(bad(
                "history_index",
                "sealed index identities/counts disagree",
            ));
        }
        let mut index = Index::open(&workspace.join(RANGES))?;
        let mut previous = None;
        for n in 0..index.count {
            let row = index.at(n)?;
            if previous.as_ref().is_some_and(|old| old >= &row) {
                return Err(bad("history_index", "index is not sorted"));
            }
            previous = Some(row);
        }
        let identity = reader.header.source.clone();
        Ok(Self {
            source: File::open(source)?,
            journal: reader,
            index,
            packets: File::open(workspace.join(PACKETS))?,
            config,
            identity,
        })
    }
    fn source_witnesses(
        &mut self,
        input: &TcpInput,
        work: &mut u64,
    ) -> std::result::Result<(), PageFailure> {
        for w in input.witnesses() {
            let p = PacketRow::get(&mut self.packets, w.frame)?;
            let n = (w.end - w.start) as usize;
            if p.record_offset != w.record_offset
                || u64::from(w.packet_start) + n as u64 > u64::from(p.cap)
                || p.data_offset.checked_add(u64::from(w.packet_start)) != Some(w.source_offset)
            {
                return Err(bad("history_witness", "witness outside canonical packet").into());
            }
            *work = work
                .checked_add(n as u64)
                .ok_or_else(|| PageFailure::budget("query_work"))?;
            if *work > self.config.max_query_work {
                return Err(PageFailure::budget("query_work"));
            }
            let mut bytes = vec![0; n];
            self.source.seek(SeekFrom::Start(w.source_offset))?;
            self.source.read_exact(&mut bytes)?;
            if input.raw()[w.start as usize..w.end as usize] != bytes {
                return Err(bad(
                    "history_witness",
                    "stored transport bytes disagree with original source",
                )
                .into());
            }
        }
        Ok(())
    }
    pub fn generations(
        &mut self,
        after: Option<GenerationId>,
        limit: usize,
    ) -> Result<Vec<GenerationId>> {
        let after = after.map(|id| id.bytes());
        if !(1..=200).contains(&limit) {
            return Err(Error::limit("generation_page"));
        }
        let mut at = match after {
            Some(id) => self.index.lower_bound(id, 1, i64::MAX)?,
            None => 0,
        };
        let mut out = Vec::new();
        let mut seen = 0u64;
        while at < self.index.count && out.len() < limit {
            let row = self.index.at(at)?;
            at += 1;
            seen += 1;
            if seen > self.config.max_query_intervals as u64 {
                return Err(Error::limit("generation_scan"));
            }
            if after.is_some_and(|id| row.generation <= id) {
                continue;
            }
            if out.last() != Some(&GenerationId::new(row.generation)) {
                out.push(GenerationId::new(row.generation));
            }
            // Jump over all intervals for this generation rather than scan it.
            at = self.index.lower_bound(row.generation, 1, i64::MAX)?.max(at);
        }
        Ok(out)
    }
    pub fn range(
        &mut self,
        generation: GenerationId,
        direction: u8,
        start: i64,
        end: i64,
    ) -> Result<RangeReport> {
        self.range_with_next_start(generation, direction, start, end)
            .map(|(report, _)| report)
            .map_err(PageFailure::error)
    }

    fn range_with_next_start(
        &mut self,
        generation: GenerationId,
        direction: u8,
        start: i64,
        end: i64,
    ) -> std::result::Result<(RangeReport, Option<i64>), PageFailure> {
        let size = end
            .checked_sub(start)
            .filter(|n| *n > 0)
            .ok_or_else(|| bad("query_range", "positive ordered range required"))?;
        if direction > 1 || size as u64 > self.config.max_query_bytes as u64 {
            return Err(Error::limit("query_bytes").into());
        }
        let low = start.saturating_sub(65535);
        let generation = generation.bytes();
        let mut at = self.index.lower_bound(generation, direction, low)?;
        let mut observations = Vec::<Observation>::new();
        let mut work = 0u64;
        let mut scanned = 0usize;
        let mut boundaries = BTreeSet::from([start, end]);
        let mut next_start = None;
        while at < self.index.count {
            // Charge the index scan before filtering: short intervals preceding
            // start are still reads, even though they produce no observation.
            if scanned >= self.config.max_query_intervals {
                return Err(PageFailure::budget("query_scan"));
            }
            scanned += 1;
            work = work
                .checked_add(crate::index::WIDTH as u64)
                .filter(|n| *n <= self.config.max_query_work)
                .ok_or_else(|| PageFailure::budget("query_work"))?;
            let row = self.index.at(at)?;
            at += 1;
            if row.generation != generation || row.direction != direction {
                break;
            }
            if row.start >= end {
                next_start = Some(row.start);
                break;
            }
            if row.end <= start {
                continue;
            }
            if observations.len() >= self.config.max_query_intervals {
                return Err(PageFailure::budget("query_intervals"));
            }
            let record = self.journal.indexed(row.record_offset, row.record_digest)?;
            if record.kind != journal::TCP || record.sequence != row.ordinal {
                return Err(bad("history_index", "index targets wrong record").into());
            }
            work = work
                .checked_add(record.body.len() as u64)
                .ok_or_else(|| PageFailure::budget("query_work"))?;
            if work > self.config.max_query_work {
                return Err(PageFailure::budget("query_work"));
            }
            let (input, decision) = decode_tcp_record(&record.body, &self.config)?;
            if row.end - row.start != input.payload().len() as i64
                || !decision.placements.iter().any(|p| {
                    p.generation == generation
                        && p.direction == direction
                        && p.offset == row.start
                        && p.selected == row.selected
                })
            {
                return Err(bad(
                    "history_index",
                    "index placement is not emitted by journal decision",
                )
                .into());
            }
            self.source_witnesses(&input, &mut work)?;
            boundaries.insert(row.start.max(start));
            boundaries.insert(row.end.min(end));
            observations.push(Observation {
                row,
                input,
                decision,
            });
        }
        let cuts: Vec<_> = boundaries.into_iter().collect();
        let mut pieces = Vec::new();
        let mut references = 0usize;
        for pair in cuts.windows(2) {
            let (a, b) = (pair[0], pair[1]);
            let mut selected: Option<&[u8]> = None;
            let mut conflicts: Vec<bool> = Vec::new();
            let mut uncertain = false;
            let mut ids = Vec::new();
            for (i, o) in observations.iter().enumerate() {
                work = work
                    .checked_add(1)
                    .ok_or_else(|| PageFailure::budget("query_work"))?;
                if work > self.config.max_query_work {
                    return Err(PageFailure::budget("query_work"));
                }
                if o.row.start <= a && o.row.end >= b {
                    let raw =
                        &o.input.payload()[(a - o.row.start) as usize..(b - o.row.start) as usize];
                    work = work
                        .checked_add(raw.len() as u64)
                        .ok_or_else(|| PageFailure::budget("query_work"))?;
                    if work > self.config.max_query_work {
                        return Err(PageFailure::budget("query_work"));
                    }
                    if let Some(first) = selected {
                        if !conflicts.is_empty() || first != raw {
                            conflicts.resize(raw.len(), false);
                            for ((differs, left), right) in conflicts.iter_mut().zip(first).zip(raw)
                            {
                                *differs |= left != right;
                            }
                        }
                    } else {
                        selected = Some(raw);
                    }
                    uncertain |= !o.row.selected;
                    ids.push(i);
                }
            }
            // Placement is constant over this interval, but its observations
            // may agree on only part of the payload. Split at byte disagreements.
            let mut emit =
                |lo: usize, hi: usize, conflict: bool| -> std::result::Result<(), PageFailure> {
                    references = references
                        .checked_add(ids.len())
                        .filter(|&n| n <= self.config.max_query_intervals.saturating_mul(4))
                        .ok_or_else(|| PageFailure::budget("query_evidence_references"))?;
                    let status = if conflict {
                        PieceStatus::ConflictingBytes
                    } else if uncertain {
                        PieceStatus::AmbiguousSequencePlacement
                    } else if selected.is_some() {
                        PieceStatus::Candidate
                    } else {
                        PieceStatus::Gap
                    };
                    let bytes = selected.filter(|_| !conflict && !uncertain);
                    pieces.push(RangePiece {
                        start: a + lo as i64,
                        end: a + hi as i64,
                        status,
                        observations: if hi == (b - a) as usize {
                            std::mem::take(&mut ids)
                        } else {
                            ids.clone()
                        },
                        bytes: bytes.map(|raw| raw[lo..hi].to_vec()),
                    });
                    Ok(())
                };
            if conflicts.is_empty() {
                emit(0, (b - a) as usize, false)?;
            } else {
                let mut lo = 0;
                for run in conflicts.chunk_by(|x, y| x == y) {
                    let hi = lo + run.len();
                    emit(lo, hi, run[0])?;
                    lo = hi;
                }
            }
        }
        let report = RangeReport {
            source: self.identity.sha256,
            generation: GenerationId::new(generation),
            direction,
            pieces,
            observations,
        };
        report.json().encode_bounded(self.config.max_record_bytes)?;
        Ok((report, next_start))
    }

    /// Every piece of a range with the source-addressed bytes of each
    /// candidate piece.
    pub fn evidence_range(
        &mut self,
        generation: GenerationId,
        direction: u8,
        start: i64,
        end: i64,
    ) -> Result<EvidenceRange> {
        let report = self.range(generation, direction, start, end)?;
        let pieces = self.evidence(&report)?;
        Ok(EvidenceRange { pieces, report })
    }

    /// Read one page of a selection. A trailing gap extends to the next indexed
    /// placement or the selection end without reading empty pages in between.
    pub fn evidence_page(
        &mut self,
        generation: GenerationId,
        direction: u8,
        start: i64,
        end: i64,
        page_bytes: usize,
    ) -> Result<Page> {
        if page_bytes == 0 || page_bytes > self.config.max_query_bytes {
            return Err(Error::limit("query_bytes"));
        }
        let page_end = start.saturating_add_unsigned(page_bytes as u64).min(end);
        let (report, next) =
            match self.range_with_next_start(generation, direction, start, page_end) {
                Ok(read) => read,
                Err(PageFailure::Budget(error)) => return Ok(Page::OverBudget(error)),
                Err(PageFailure::Fatal(error)) => return Err(error),
            };
        let mut pieces = self.evidence(&report)?;
        if let Some(gap) = pieces.last_mut().filter(|p| p.status == PieceStatus::Gap) {
            gap.end = next.unwrap_or(end).min(end);
        }
        Ok(Page::Read(pieces))
    }

    /// Address each candidate piece's bytes in the source through the first
    /// observation that holds it. The range query already compared every
    /// observation's witnessed bytes with the source.
    fn evidence(&self, report: &RangeReport) -> Result<Vec<EvidencePiece>> {
        let limit = self.config.max_query_bytes;
        let mut copied = 0usize;
        let mut out = Vec::with_capacity(report.pieces.len());
        for piece in &report.pieces {
            let mut bytes = None;
            if piece.status == PieceStatus::Candidate {
                let o = piece
                    .observations
                    .first()
                    .and_then(|&id| report.observations.get(id))
                    .ok_or_else(|| bad("typed_range", "no source observation"))?;
                let header = o.input.header_bytes();
                let offset = |at: i64| -> Result<usize> {
                    usize::try_from(at - o.row.start)
                        .ok()
                        .and_then(|n| n.checked_add(header))
                        .ok_or_else(|| Error::limit("typed_offset"))
                };
                let (raw_start, raw_end) = (offset(piece.start)?, offset(piece.end)?);
                copied = copied
                    .checked_add(raw_end - raw_start)
                    .filter(|n| *n <= limit)
                    .ok_or_else(|| Error::limit("typed_range_bytes"))?;
                let mut joined = EvidenceBytes::default();
                for w in o.input.witnesses() {
                    let (w_start, w_end) = (w.start as usize, w.end as usize);
                    let (lo, hi) = (w_start.max(raw_start), w_end.min(raw_end));
                    if hi <= lo {
                        continue;
                    }
                    let packet = PacketId {
                        capture: self.identity.sha256,
                        frame: w.frame,
                        record_offset: w.record_offset,
                    };
                    let packet_start = w.packet_start as usize + (lo - w_start);
                    let part =
                        EvidenceBytes::from_packet(&o.input.raw()[lo..hi], packet, packet_start);
                    joined.append(&part, limit)?;
                }
                bytes = Some(joined);
            }
            out.push(EvidencePiece {
                start: piece.start,
                end: piece.end,
                status: piece.status,
                bytes,
            });
        }
        Ok(out)
    }

    /// Streaming index scan with a caller-visible work cap. No capture-sized
    /// allocations; a limit failure cannot be treated as a shortened extent.
    pub fn extent(
        &mut self,
        generation: GenerationId,
        direction: u8,
        max_rows: u64,
    ) -> Result<Option<(i64, i64)>> {
        if direction > 1 || max_rows == 0 {
            return Err(Error::limit("extent_scan"));
        }
        let generation = generation.bytes();
        let mut at = self.index.lower_bound(generation, direction, i64::MIN)?;
        let mut found: Option<(i64, i64)> = None;
        let mut scanned = 0;
        while at < self.index.count {
            let row = self.index.at(at)?;
            if row.generation != generation || row.direction != direction {
                break;
            }
            scanned += 1;
            if scanned > max_rows {
                return Err(Error::limit("extent_scan"));
            }
            found = Some(match found {
                Some((a, b)) => (a.min(row.start), b.max(row.end)),
                None => (row.start, row.end),
            });
            at += 1;
        }
        Ok(found)
    }
}

/// What the bytes of one piece of a range are.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PieceStatus {
    /// Every observation covering the piece agrees and its placement was selected.
    Candidate,
    /// No observation covers the piece.
    Gap,
    /// Observations covering the piece disagree on its bytes.
    ConflictingBytes,
    /// An observation covering the piece has an unselected placement.
    AmbiguousSequencePlacement,
}

impl PieceStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Candidate => "candidate",
            Self::Gap => "gap",
            Self::ConflictingBytes => "conflicting_bytes",
            Self::AmbiguousSequencePlacement => "ambiguous_sequence_placement",
        }
    }
}

/// A maximal part of a range over which the covering observations and their
/// agreement do not change.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RangePiece {
    pub start: i64,
    pub end: i64,
    pub status: PieceStatus,
    /// Indexes into [`RangeReport::observations`] of every observation covering the piece.
    pub observations: Vec<usize>,
    /// The agreed bytes of a [`PieceStatus::Candidate`] piece.
    pub bytes: Option<Vec<u8>>,
}

/// One journalled TCP observation that overlaps the range, with the index
/// row that placed it there.
#[derive(Clone, Debug)]
pub struct Observation {
    pub row: Row,
    pub input: TcpInput,
    pub decision: Decision,
}

/// The pieces of one generation direction between two stream offsets and
/// every observation they come from.
#[derive(Clone, Debug)]
pub struct RangeReport {
    pub source: [u8; 32],
    pub generation: GenerationId,
    pub direction: u8,
    pub pieces: Vec<RangePiece>,
    pub observations: Vec<Observation>,
}

impl RangeReport {
    /// The `pcap-evidence.history-range.v1` document.
    pub fn json(&self) -> Json {
        let pieces = self.pieces.iter().map(|p| {
            Json::object([
                ("start", p.start.to_string().into()),
                ("end", p.end.to_string().into()),
                ("status", p.status.as_str().into()),
                (
                    "observation_ids",
                    Json::array(p.observations.iter().map(|&i| LegacyNumber::number(i))),
                ),
                (
                    "bytes_hex",
                    p.bytes
                        .as_ref()
                        .map_or(Json::Null, |b| sha256::hex(b).into()),
                ),
            ])
        });
        let observations = self.observations.iter().enumerate().map(|(i, o)| {
            Json::object([
                ("id", i.number()),
                ("journal_sequence", o.row.ordinal.to_string().into()),
                ("packet", o.input.frame().to_string().into()),
                ("start", o.row.start.to_string().into()),
                ("end", o.row.end.to_string().into()),
                ("placement_selected", o.row.selected.into()),
                ("policy_assumption", o.decision.policy_assumption.into()),
                (
                    "decision_reasons",
                    Json::array(o.decision.reasons.iter().map(|r| Json::from(r.as_str()))),
                ),
                (
                    "state_before_sha256",
                    sha256::hex(&o.decision.before).into(),
                ),
                ("state_after_sha256", sha256::hex(&o.decision.after).into()),
                ("tcp_header_bytes", o.input.header_bytes().number()),
                (
                    "payload_sha256",
                    sha256::hex(&sha256::digest(o.input.payload())).into(),
                ),
                (
                    "witnesses",
                    Json::array(o.input.witnesses().iter().map(|w| {
                        Json::object([
                            ("frame", w.frame.to_string().into()),
                            ("source_offset", w.source_offset.to_string().into()),
                            ("packet_start", w.packet_start.into()),
                            ("raw_start", w.start.into()),
                            ("raw_end", w.end.into()),
                        ])
                    })),
                ),
            ])
        });
        Json::object([
            ("schema", "pcap-evidence.history-range.v1".into()),
            ("source_sha256", sha256::hex(&self.source).into()),
            ("generation", self.generation.to_string().into()),
            ("direction", self.direction.into()),
            ("integrity_checked", true.into()),
            ("semantic_replay_verified", false.into()),
            ("pieces", Json::array(pieces)),
            ("observations", Json::array(observations)),
        ])
    }
}

/// A piece of a range with the source-addressed bytes of a candidate piece.
#[derive(Clone, Debug)]
pub struct EvidencePiece {
    pub start: i64,
    pub end: i64,
    pub status: PieceStatus,
    pub bytes: Option<EvidenceBytes>,
}

#[derive(Clone, Debug)]
pub struct EvidenceRange {
    pub pieces: Vec<EvidencePiece>,
    pub report: RangeReport,
}
