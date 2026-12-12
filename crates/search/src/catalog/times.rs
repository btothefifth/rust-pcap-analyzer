//! A carried session's cumulative extrema cannot be subtracted. Resolve the
//! member's frames once and seal just their extrema for source-free rebuilds.
use super::*;
use document::MemberTimes;
use pcap_evidence_core::{hex, sealed};
use pcap_evidence_export::retrieval::{Plan, Usage};
use pcap_evidence_index::{
    build::{RANGE_INDEX, SESSIONS, SESSION_FRAMES},
    chain::cursor::Status,
    range::RangeIndex,
};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufRead, BufReader, Read, Seek, SeekFrom},
};

fn seal(entry: Entry, bytes: &[u8]) -> Digest {
    sealed::digest(&[b"pcap-evidence.member-times.v1\0", &entry.receipt, bytes])
}
fn decode(entry: Entry, bytes: &[u8], limits: &Limits) -> Result<MemberTimes> {
    let (rows, end) = bytes.split_at(bytes.len().saturating_sub(32));
    if end != seal(entry, rows) || rows.len() % 64 != 0 || rows.len() / 64 > limits.max_documents {
        return Err(bad("member_times"));
    }
    let mut result = MemberTimes::new();
    for row in rows.chunks_exact(64) {
        let read = |i| i128::from_le_bytes(row[i..i + 16].try_into().expect("sixteen bytes"));
        if result
            .insert(hex::encode(&row[..32]), (Some(read(32)), Some(read(48))))
            .is_some()
        {
            return Err(bad("member_times"));
        }
    }
    Ok(result)
}
fn number(row: &Receipt<'_>, key: &str) -> Result<u64> {
    row.string(key)?.parse().map_err(|_| bad("member_frames"))
}

impl Catalog<'_> {
    pub(super) fn times(&self, entry: Entry, dir: &Path) -> Result<MemberTimes> {
        if entry.member == 1 || entry.status == Status::Gap {
            return Ok(MemberTimes::new());
        }
        let key = format!("times/{}", name(&entry.receipt));
        if let Some(bytes) = self.db.read(&key)? {
            return decode(entry, &bytes, self.limits());
        }
        let l = self.limits();
        let caps = pcap_evidence_export::Limits {
            max_bytes: l.max_projection_bytes as u64,
            ..Default::default()
        };
        let mut input = BufReader::new(File::open(dir.join(SESSIONS))?);
        let mut frames = BufReader::new(File::open(dir.join(SESSION_FRAMES))?);
        let mut owners = BTreeMap::new();
        let mut line = String::new();
        let mut left = l.max_projection_bytes;
        loop {
            line.clear();
            let n = input
                .by_ref()
                .take((left.min(l.max_document_bytes) as u64).saturating_add(1))
                .read_line(&mut line)?;
            if n == 0 {
                break;
            }
            if n > left || n > l.max_document_bytes {
                return Err(Error::limit("member_times"));
            }
            left -= n;
            let row = Receipt::parse(line.trim_end())?;
            if row.raw("birth_member")? == row.raw("member")? {
                continue;
            }
            let id: Digest =
                hex::decode_array(&row.string("identity")?).ok_or_else(|| bad("member_frames"))?;
            frames.seek(SeekFrom::Start(
                number(&row, "frames.offset")?
                    .checked_mul(8)
                    .ok_or_else(|| bad("member_frames"))?,
            ))?;
            for _ in 0..number(&row, "frames.count")? {
                if owners.len() >= caps.max_packets {
                    return Err(Error::limit("member_timestamps"));
                }
                let mut buf = [0; 8];
                frames.read_exact(&mut buf)?;
                if owners.insert(u64::from_le_bytes(buf), id).is_some() {
                    return Err(bad("member_frames"));
                }
            }
        }
        let mut times = BTreeMap::<Digest, (i128, i128)>::new();
        if !owners.is_empty() {
            let mut index = RangeIndex::open(&dir.join(RANGE_INDEX), caps.max_metadata_records)?;
            let plan = Plan::build(
                &self.objects,
                entry.member,
                &mut index,
                owners.keys().copied(),
                &caps,
                &mut Usage::default(),
            )?;
            for packet in plan.fetch(&self.objects)? {
                if let Some(t) = packet.time.and_then(|t| t.unix_nanos().ok()) {
                    let a = times.entry(owners[&packet.entry.frame]).or_insert((t, t));
                    *a = (a.0.min(t), a.1.max(t));
                }
            }
        }
        let mut bytes = Vec::new();
        for (id, (first, last)) in times {
            bytes.extend(id);
            bytes.extend(first.to_le_bytes());
            bytes.extend(last.to_le_bytes());
        }
        bytes.extend(seal(entry, &bytes));
        self.db.create(&key, &bytes)?;
        decode(entry, &bytes, l)
    }
}
