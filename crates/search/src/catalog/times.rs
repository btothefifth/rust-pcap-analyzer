//! A carried session's cumulative extrema cannot be subtracted. Resolve the
//! member's frames once and seal just their extrema for source-free rebuilds.
use super::*;
use document::MemberTimes;
use pcap_evidence_core::{hex, sealed};
use pcap_evidence_export::retrieval::{each_packet, frame_numbers};
use pcap_evidence_index::{
    build::{RANGE_INDEX, SESSIONS, SESSION_FRAMES},
    chain::cursor::Status,
    range::RangeIndex,
};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufRead, BufReader, Read},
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
        let mut frames = File::open(dir.join(SESSION_FRAMES))?;
        let mut index = None;
        // One bit for each frame. A frame has one owner.
        let mut seen = Vec::new();
        let mut times = BTreeMap::<Digest, (i128, i128)>::new();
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
            let offset = number(&row, "frames.offset")?;
            let count = number(&row, "frames.count")?;
            let index = match &mut index {
                Some(index) => index,
                none => {
                    let path = dir.join(RANGE_INDEX);
                    none.insert(RangeIndex::open(&path, caps.max_metadata_records)?)
                }
            };
            seen.resize((index.packets() / 64 + 1) as usize, 0u64);
            let next = |position: u64, most: usize| {
                let first = offset
                    .checked_add(position)
                    .ok_or_else(|| bad("member_frames"))?;
                let wanted = (count - position).min(most as u64) as usize;
                frame_numbers(&mut frames, first, wanted)
            };
            let mut shared = false;
            let mut span: Option<(i128, i128)> = None;
            each_packet(&self.objects, entry.member, index, &caps, next, |packet| {
                let frame = packet.entry.frame;
                let (word, bit) = (&mut seen[(frame / 64) as usize], 1 << (frame % 64));
                shared |= *word & bit != 0;
                *word |= bit;
                if let Some(t) = packet.time.and_then(|t| t.unix_nanos().ok()) {
                    let (first, last) = span.unwrap_or((t, t));
                    span = Some((first.min(t), last.max(t)));
                }
            })?;
            if shared {
                return Err(bad("member_frames"));
            }
            if let Some(span) = span {
                times.insert(id, span);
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
