//! A document retains its exact session table row. Its ID and searchable
//! fields depend on evidence, never on a staging index or projection manifest.
mod key;
mod row;
pub use key::{SessionKey, SessionScope};
#[cfg(test)]
mod tests;

use crate::{bad, hash, name, Digest, Documents, Limits};
use pcap_evidence_core::{json::Json, publish, sha256, Error, Result};
use pcap_evidence_index::{
    build::{FORMAT_REVISION, RECEIPT, SESSIONS},
    chain::cursor::{Entry, Status},
    receipt::Receipt,
};
use row::Row;
use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufRead, BufReader, Read},
    path::Path,
};

const TEMPLATE: &[u8] = include_bytes!("../../../docs/search/session-template.v1.json");

pub fn template_digest() -> Digest {
    hash(TEMPLATE)
}

/// Earliest and latest exact timestamps of assigned packets in this member,
/// keyed by original session identity. Missing keys mean no local observation
/// was supplied. Cumulative times alone cannot recover a carried session's
/// local extrema.
pub type MemberTimes = BTreeMap<String, (Option<i128>, Option<i128>)>;

/// Build from a verified worker directory or a resolved committed member.
pub fn build(dir: &Path, entry: Entry, limits: &Limits) -> Result<Documents> {
    build_with_times(dir, entry, limits, &MemberTimes::new())
}

pub fn build_with_times(
    dir: &Path,
    entry: Entry,
    limits: &Limits,
    times: &MemberTimes,
) -> Result<Documents> {
    if entry.member == 0 || entry.member > limits.max_members {
        return Err(Error::limit("projection_members"));
    }
    table(dir, entry.member, entry.status, limits, times, None)
}

/// A standalone run has no chain cursor. Verify its session table against
/// the ingest receipt under the run key. Member zero is reserved for it.
pub fn build_single(dir: &Path, limits: &Limits) -> Result<Documents> {
    let bytes = publish::read_bounded(&dir.join(RECEIPT), limits.max_document_bytes)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| bad("projection_receipt"))?;
    let r = Receipt::parse(
        text.strip_suffix('\n')
            .ok_or_else(|| bad("projection_receipt"))?,
    )?;
    let run = r.string("run")?;
    if r.string("schema")? != "pcap-evidence.ingest-receipt.v1"
        || r.raw("format_revision")? != FORMAT_REVISION.to_string()
        || !pcap_evidence_core::hex::is_digest(&run)
        || dir.file_name().and_then(|s| s.to_str()) != Some(&run)
        || r.string("outputs.1.name")? != SESSIONS
    {
        return Err(bad("projection_receipt"));
    }
    let digest = r.string("outputs.1.sha256")?;
    table(
        dir,
        0,
        Status::Committed,
        limits,
        &MemberTimes::new(),
        Some(&digest),
    )
}

fn charge(total: &mut usize, len: usize, limits: &Limits) -> Result<()> {
    if len > limits.max_document_bytes {
        return Err(Error::limit("projection_document_bytes"));
    }
    *total = total
        .checked_add(64)
        .and_then(|n| n.checked_add(len))
        .filter(|&n| n <= limits.max_projection_bytes)
        .ok_or_else(|| Error::limit("projection_bytes"))?;
    Ok(())
}

fn table(
    dir: &Path,
    member: u32,
    status: Status,
    limits: &Limits,
    times: &MemberTimes,
    expected: Option<&str>,
) -> Result<Documents> {
    let path = dir.join(SESSIONS);
    if !path.symlink_metadata()?.is_file() {
        return Err(bad("projection_sessions"));
    }
    let mut input = BufReader::new(File::open(path)?);
    let mut hasher = expected.map(|_| sha256::Sha256::new());
    let mut docs = Documents::new();
    let mut total = 0;
    let mut supplied = 0;
    let mut bytes = Vec::new();
    let bound = limits.max_document_bytes.min(limits.max_projection_bytes);
    loop {
        bytes.clear();
        if input
            .by_ref()
            .take((bound as u64).saturating_add(1))
            .read_until(b'\n', &mut bytes)?
            == 0
        {
            break;
        }
        if docs.len() >= limits.max_documents {
            return Err(Error::limit("projection_documents"));
        }
        if let Some(hasher) = &mut hasher {
            hasher.update(&bytes);
        }
        let line = bytes
            .strip_suffix(b"\n")
            .ok_or_else(|| bad("projection_line"))?;
        let line = std::str::from_utf8(line).map_err(|_| bad("projection_line"))?;
        let row = Row::parse(line)?;
        if row.member != member || row.gap() != (status == Status::Gap) {
            return Err(bad("projection_member"));
        }
        let local = times.get(&row.identity).copied();
        supplied += usize::from(local.is_some());
        let text = row.document(line, local)?;
        charge(&mut total, text.len(), limits)?;
        if docs.insert(row.id(), text).is_some() {
            return Err(bad("projection_duplicate"));
        }
    }
    if times.len() != supplied {
        return Err(bad("projection_times"));
    }
    if let (Some(hasher), Some(expected)) = (hasher, expected) {
        if name(&hasher.finalize()) != expected {
            return Err(bad("projection_sessions"));
        }
    }
    Ok(docs)
}

/// A complete visible history grouped by its original session identity.
#[derive(Debug, PartialEq, Eq)]
pub struct Session {
    pub identity: String,
    /// Exact lookup fields. The search result JSON retains its original summary shape.
    pub key: SessionKey,
    /// Members contributing assigned packets, in capture order.
    pub members: Vec<u32>,
    /// Still in the ledger. A final ACK may follow a TCP close.
    pub open: bool,
    pub frame_count: u64,
    pub payload_bytes: u64,
    pub first_timestamp_ns: Option<i128>,
    pub last_timestamp_ns: Option<i128>,
    pub end_reason: String,
    pub tcp_closed: Option<bool>,
    /// The first TCP segment had no observed opening handshake.
    pub midstream: bool,
}

impl Session {
    pub fn json(&self) -> Json {
        Json::object([
            ("identity", self.identity.as_str().into()),
            (
                "members",
                Json::array(self.members.iter().copied().map(Json::from)),
            ),
            ("open", self.open.into()),
            ("frame_count", Json::int(self.frame_count)),
            ("payload_bytes", Json::int(self.payload_bytes)),
            ("first_timestamp_ns", Json::opt_int(self.first_timestamp_ns)),
            ("last_timestamp_ns", Json::opt_int(self.last_timestamp_ns)),
            ("end_reason", self.end_reason.as_str().into()),
            ("tcp_closed", self.tcp_closed.map_or(Json::Null, Json::from)),
        ])
    }
}

/// Fold the entire visible document set. Sorting by the physical document
/// IDs would put closures and their owning segments in arbitrary order.
pub fn summarize(docs: &Documents, limits: &Limits) -> Result<Vec<Session>> {
    if docs.len() > limits.max_documents {
        return Err(Error::limit("projection_documents"));
    }
    let mut rows = Vec::new();
    let mut total = 0;
    for (id, text) in docs {
        charge(&mut total, text.len(), limits)?;
        let row = Row::from_document(text)?;
        if row.id() != *id || row.member > limits.max_members {
            return Err(bad("projection_document"));
        }
        rows.push(row);
    }
    rows.sort_unstable_by(|a, b| (&a.identity, a.member).cmp(&(&b.identity, b.member)));
    rows.chunk_by(|a, b| a.identity == b.identity)
        .map(row::summarize_group)
        .collect()
}
