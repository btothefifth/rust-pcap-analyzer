//! Canonical little-endian records, sealed independently under a versioned
//! domain. Tail counts are checked before allocation.
use super::*;
use crate::config::{IndexCodec, IndexEncoder};
use pcap_evidence_core::{codec::Decoder, sealed::digest};
use repair::Repair;

pub(super) type Reader<'a> = Decoder<'a, IndexCodec>;
pub(super) type Writer = IndexEncoder;
const DOMAIN: &[u8] = b"pcap-evidence.chain.cursor.v1\0";
pub(super) const REVISION: u8 = 1;
pub(super) const PAGE: u8 = 2;
pub(super) const END: u8 = 3;
const CURSOR: u8 = 4;

pub(super) fn begin(kind: u8, header: Digest) -> Writer {
    let mut w = Writer::default();
    w.u8(kind);
    w.hash(&header);
    w
}

pub(super) fn seal(mut w: Writer) -> (Vec<u8>, Digest) {
    let hash = digest(&[DOMAIN, &w.0]);
    w.hash(&hash);
    (w.0, hash)
}

pub(super) fn open(
    bytes: &[u8],
    kind: u8,
    header: Digest,
    expected: Option<Digest>,
) -> Result<Reader<'_>> {
    if !(65..=MAX_RECORD_BYTES).contains(&bytes.len()) {
        return Err(invalid("cursor_size"));
    }
    let (body, terminal) = bytes.split_at(bytes.len() - 32);
    let hash = digest(&[DOMAIN, body]);
    if hash != terminal || expected.is_some_and(|e| e != hash) {
        return Err(invalid("cursor_seal"));
    }
    let mut r = Reader::new(body);
    if r.u8()? != kind || r.hash()? != header {
        return Err(invalid("checkpoint_declaration_mismatch"));
    }
    Ok(r)
}

pub(super) fn root(w: &mut Writer, value: Root) {
    w.u64(value.revision);
    w.hash(&value.digest);
}

pub(super) fn read_root(r: &mut Reader<'_>) -> Result<Root> {
    let revision = r.u64()?;
    if revision == 0 {
        return Err(invalid("cursor_revision"));
    }
    Ok(Root {
        revision,
        digest: r.hash()?,
    })
}

fn entry(w: &mut Writer, item: Entry) {
    w.u64(item.revision);
    w.u32(item.member);
    w.u8(u8::from(item.status == Status::Gap));
    w.hash(&item.receipt);
    w.hash(&item.checkpoint);
}

pub(super) fn read_entry(r: &mut Reader<'_>, revision: u64, member: u32) -> Result<Entry> {
    let producer = r.u64()?;
    if producer == 0 || producer > revision || r.u32()? != member {
        return Err(invalid("cursor_entry"));
    }
    Ok(Entry {
        revision: producer,
        member,
        status: if r.boolean()? {
            Status::Gap
        } else {
            Status::Committed
        },
        receipt: r.hash()?,
        checkpoint: r.hash()?,
    })
}

pub(super) fn entries(w: &mut Writer, items: &[Entry]) {
    w.u32(items.len() as u32);
    for item in items {
        entry(w, *item);
    }
}

fn branch(w: &mut Writer, b: &Branch) {
    root(w, b.root);
    w.u32(b.next);
    if let Some(head) = b.head {
        entry(w, head);
    }
    entries(w, &b.tail);
    w.u32(b.last.map_or(0, |l| l.number));
    if let Some(last) = b.last {
        w.hash(&last.digest);
    }
}

fn read_branch(r: &mut Reader<'_>, inherited: bool) -> Result<Branch> {
    let root = read_root(r)?;
    let next = r.u32()?;
    let count = next.checked_sub(1).ok_or_else(|| invalid("cursor_next"))?;
    let head = (count > 0)
        .then(|| read_entry(r, root.revision, count))
        .transpose()?;
    if !inherited && head.is_none_or(|h| h.revision != root.revision) {
        return Err(invalid("cursor_head"));
    }
    let n = r.u32()?;
    if n >= PAGE_SIZE || n > count.saturating_sub(1) {
        return Err(invalid("cursor_tail"));
    }
    let tail = (count - n..count)
        .map(|m| read_entry(r, root.revision, m))
        .collect::<Result<Vec<_>>>()?;
    let number = r.u32()?;
    let covered = number
        .checked_mul(PAGE_SIZE)
        .ok_or_else(|| invalid("cursor_page"))?;
    // At a fork on a page boundary the inherited head is already on disk.
    let sealed_head =
        inherited && head.is_some_and(|h| h.revision < root.revision) && covered == count;
    if covered != count.saturating_sub(1) - n && !(sealed_head && n == 0) {
        return Err(invalid("cursor_page"));
    }
    let last = (number > 0)
        .then(|| r.hash().map(|digest| Link { number, digest }))
        .transpose()?;
    Ok(Branch {
        root,
        next,
        head,
        tail,
        last,
    })
}

pub(super) fn encode(state: &State) -> Result<Vec<u8>> {
    let mut w = begin(CURSOR, state.header);
    w.u64(state.sequence);
    branch(&mut w, &state.current);
    w.u8(u8::from(state.repair.is_some()));
    if let Some(repair) = &state.repair {
        branch(&mut w, &repair.branch);
        w.u32(repair.first);
        w.u32(repair.target);
        w.u32(repair.drain);
        w.u8(u8::from(repair.fence_due));
        w.u32(repair.attempts);
        w.option_u32(repair.lag);
        w.u32(repair.failed_swaps);
    }
    match state.outcome {
        None => w.u8(0),
        Some(Outcome::Switched {
            revision,
            before_fence,
            lag,
            failed_swaps,
        }) => {
            w.u8(1);
            w.u64(revision);
            w.u32(before_fence);
            w.u32(lag);
            w.u32(failed_swaps);
        }
        Some(Outcome::RepairFailed {
            revision,
            reason,
            failed_swaps,
        }) => {
            w.u8(2);
            w.u64(revision);
            w.u8(match reason {
                Failure::FenceContention => 0,
                Failure::MemberGone => 1,
                Failure::IndexingFailed => 2,
            });
            w.u32(failed_swaps);
        }
    }
    let (bytes, _) = seal(w);
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(Error::limit("cursor_size"));
    }
    Ok(bytes)
}

pub(super) fn decode(bytes: &[u8], header: Digest) -> Result<State> {
    let mut r = open(bytes, CURSOR, header, None)?;
    let sequence = r.u64()?;
    let current = read_branch(&mut r, false)?;
    if sequence < u64::from(current.next - 1) {
        return Err(invalid("cursor_sequence"));
    }
    let repair = if r.boolean()? {
        let p = Repair {
            branch: read_branch(&mut r, true)?,
            first: r.u32()?,
            target: r.u32()?,
            drain: r.u32()?,
            fence_due: r.boolean()?,
            attempts: r.u32()?,
            lag: r.option_u32()?,
            failed_swaps: r.u32()?,
        };
        p.validate(&current)?;
        Some(p)
    } else {
        None
    };
    let outcome = match r.u8()? {
        0 => None,
        1 => Some(Outcome::Switched {
            revision: r.u64()?,
            before_fence: r.u32()?,
            lag: r.u32()?,
            failed_swaps: r.u32()?,
        }),
        2 => Some(Outcome::RepairFailed {
            revision: r.u64()?,
            reason: match r.u8()? {
                0 => Failure::FenceContention,
                1 => Failure::MemberGone,
                2 => Failure::IndexingFailed,
                _ => return Err(invalid("repair_failed")),
            },
            failed_swaps: r.u32()?,
        }),
        _ => return Err(invalid("repair_outcome")),
    };
    r.finish()?;
    match outcome {
        Some(Outcome::Switched { revision, .. }) if revision != current.root.revision => {
            return Err(invalid("repair_revision"))
        }
        Some(Outcome::RepairFailed { revision, .. })
            if revision <= current.root.revision
                || repair
                    .as_ref()
                    .is_some_and(|p| p.branch.root.revision <= revision) =>
        {
            return Err(invalid("repair_revision"))
        }
        _ => {}
    }
    Ok(State {
        header,
        sequence,
        current,
        repair,
        outcome,
    })
}
