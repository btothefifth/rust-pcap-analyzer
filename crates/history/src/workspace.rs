//! A history workspace: the files it holds, the disk quota they share, and
//! the seal that makes them a complete history.
use crate::{
    bad,
    codec::{Decoder, Encoder},
    journal::{self, Writer},
    model::SourceIdentity,
    Error, Result,
};
use pcap_evidence_core::sha256::Sha256;
use std::{
    cell::RefCell,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    rc::Rc,
};

/// The append-only journal; its seal record names the two indexes.
pub const JOURNAL: &str = "journal.bin";
/// Fixed-width packet rows, one per capture packet.
pub const PACKETS: &str = "packets.idx";
/// Sorted placement rows.
pub const RANGES: &str = "ranges.idx";
/// Unsorted placement rows; the external sort consumes and removes them.
pub const PLACEMENTS: &str = "placements.raw";
/// Spilled tuple states, a disposable cache.
pub const STATE: &str = "state";
/// Sort runs, removed when the sort finishes.
pub const SORT: &str = "sort";
/// The files a sealed workspace is compared by.
pub const SEALED: [&str; 3] = [JOURNAL, RANGES, PACKETS];

/// Logical bytes the workspace's files hold. Filesystem metadata and
/// allocation blocks are not counted.
#[derive(Debug)]
pub struct DiskBudget {
    pub used: u64,
    pub peak: u64,
    pub maximum: u64,
}
impl DiskBudget {
    pub fn charge(&mut self, n: u64) -> Result<()> {
        let next = self
            .used
            .checked_add(n)
            .ok_or_else(|| Error::limit("history_disk"))?;
        if next > self.maximum {
            return Err(Error::limit("history_disk"));
        }
        self.used = next;
        self.peak = self.peak.max(next);
        Ok(())
    }
    pub fn release(&mut self, n: u64) -> Result<()> {
        self.used = self
            .used
            .checked_sub(n)
            .ok_or_else(|| bad("history_disk", "budget accounting underflow"))?;
        Ok(())
    }
}
pub type Quota = Rc<RefCell<DiskBudget>>;
pub fn quota(maximum: u64) -> Quota {
    Rc::new(RefCell::new(DiskBudget {
        used: 0,
        peak: 0,
        maximum,
    }))
}
pub fn regular(path: &Path) -> Result<()> {
    if !fs::symlink_metadata(path)?.file_type().is_file() {
        return Err(bad("history_path", "regular non-symlink file required"));
    }
    Ok(())
}
pub fn write_new(path: &Path, bytes: &[u8], q: &Quota) -> Result<()> {
    q.borrow_mut().charge(bytes.len() as u64)?;
    let mut f = OpenOptions::new().write(true).create_new(true).open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}
pub fn remove_owned(path: &Path, q: &Quota) -> Result<()> {
    regular(path)?;
    let n = fs::metadata(path)?.len();
    fs::remove_file(path)?;
    q.borrow_mut().release(n)
}
pub fn hash_file(path: &Path, max: u64) -> Result<SourceIdentity> {
    regular(path)?;
    let mut f = File::open(path)?;
    hash_reader(&mut f, max)
}
pub fn hash_reader(r: &mut impl Read, max: u64) -> Result<SourceIdentity> {
    let mut hash = Sha256::new();
    let mut total = 0u64;
    let mut b = [0u8; 65536];
    loop {
        let n = r.read(&mut b)?;
        if n == 0 {
            break;
        }
        total = total
            .checked_add(n as u64)
            .ok_or_else(|| Error::limit("source_bytes"))?;
        if total > max || total > u64::MAX / 8 {
            return Err(Error::limit("source_bytes"));
        }
        hash.update(&b[..n]);
    }
    Ok(SourceIdentity {
        sha256: hash.finalize(),
        bytes: total,
    })
}
pub fn sync_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        File::open(path)?.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// What a seal record binds: the record counters and both index identities.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Seal {
    pub packets: u64,
    pub tcp_records: u64,
    pub notices: u64,
    pub intervals: u64,
    pub ranges: SourceIdentity,
    pub packet_index: SourceIdentity,
}
impl Seal {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::default();
        e.u64(self.packets);
        e.u64(self.tcp_records);
        e.u64(self.notices);
        e.u64(self.intervals);
        e.hash(&self.ranges.sha256);
        e.u64(self.ranges.bytes);
        e.hash(&self.packet_index.sha256);
        e.u64(self.packet_index.bytes);
        e.0
    }
    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(body);
        let seal = Self {
            packets: d.u64()?,
            tcp_records: d.u64()?,
            notices: d.u64()?,
            intervals: d.u64()?,
            ranges: SourceIdentity {
                sha256: d.hash()?,
                bytes: d.u64()?,
            },
            packet_index: SourceIdentity {
                sha256: d.hash()?,
                bytes: d.u64()?,
            },
        };
        d.finish()?;
        Ok(seal)
    }
}

/// A workspace being built. It is created exclusively and every file in it
/// is charged to one quota.
pub struct Workspace {
    root: PathBuf,
    quota: Quota,
}
impl Workspace {
    /// Create `root`, which must not exist, under a non-symlink directory.
    pub fn create(root: &Path, max_disk_bytes: u64) -> Result<Self> {
        let parent = root
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if !fs::symlink_metadata(parent)?.file_type().is_dir() {
            return Err(bad("history_parent", "stable non-symlink parent required"));
        }
        fs::create_dir(root)?;
        Ok(Self {
            root: root.to_path_buf(),
            quota: quota(max_disk_bytes),
        })
    }
    pub fn root(&self) -> &Path {
        &self.root
    }
    pub fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }
    pub fn quota(&self) -> &Quota {
        &self.quota
    }
    /// Append the seal record binding `counts` to the finished indexes, and
    /// make it durable.
    pub fn seal(&self, journal: &mut Writer, counts: [u64; 4]) -> Result<Seal> {
        let maximum = self.quota.borrow().maximum;
        let [packets, tcp_records, notices, intervals] = counts;
        let seal = Seal {
            packets,
            tcp_records,
            notices,
            intervals,
            ranges: hash_file(&self.path(RANGES), maximum)?,
            packet_index: hash_file(&self.path(PACKETS), maximum)?,
        };
        journal.append(journal::SEAL, &seal.encode())?;
        sync_directory(&self.root)?;
        Ok(seal)
    }
}
