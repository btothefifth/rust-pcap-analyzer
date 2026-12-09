//! A bounded external sort, and the disk budget every file the index writes is
//! charged to.
//!
//! Items are a `u128` key and a byte payload. They are buffered up to a memory
//! budget, written out as sorted runs when it is reached, and merged in key
//! order at the end, a bounded number of runs at a time. An item larger than
//! the memory budget, or a write past the disk budget, fails with a named
//! limit; an output is never truncated.
use pcap_evidence_core::{Error, ErrorCode, Result};
use std::cell::Cell;
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;

/// The bytes every index file may still use, shared by all writers of one run.
#[derive(Clone, Debug)]
pub struct DiskBudget {
    remaining: Rc<Cell<u64>>,
    limit: u64,
}

impl DiskBudget {
    pub fn new(limit: u64) -> Self {
        Self {
            remaining: Rc::new(Cell::new(limit)),
            limit,
        }
    }
    /// Charge `bytes`, or fail with `index_work_bytes` and charge nothing.
    pub fn charge(&self, bytes: u64) -> Result<()> {
        let left = self
            .remaining
            .get()
            .checked_sub(bytes)
            .ok_or_else(|| Error::limit("index_work_bytes"))?;
        self.remaining.set(left);
        Ok(())
    }
    /// Return `bytes` charged for a file that was removed.
    pub fn release(&self, bytes: u64) {
        self.remaining
            .set(self.remaining.get().saturating_add(bytes).min(self.limit));
    }
    /// The bytes charged and not yet released.
    pub fn used(&self) -> u64 {
        self.limit - self.remaining.get()
    }
}

/// A file writer that charges each write to a [`DiskBudget`] before making it.
pub struct Charged {
    inner: BufWriter<File>,
    budget: DiskBudget,
    written: u64,
}

impl Charged {
    pub fn create(path: &Path, budget: &DiskBudget) -> Result<Self> {
        Ok(Self {
            inner: BufWriter::new(pcap_evidence_core::publish::create_new(path)?),
            budget: budget.clone(),
            written: 0,
        })
    }
    /// Charge `bytes`, then write them. A refused charge writes nothing.
    pub fn write_all(&mut self, bytes: &[u8]) -> Result<()> {
        self.budget.charge(bytes.len() as u64)?;
        self.written += bytes.len() as u64;
        self.inner.write_all(bytes)?;
        Ok(())
    }
    pub fn written(&self) -> u64 {
        self.written
    }
    pub fn finish(mut self) -> Result<u64> {
        self.inner.flush()?;
        Ok(self.written)
    }
}

/// Bytes a buffered item is charged against the memory budget beyond its
/// payload: the key, the payload's vector header and the buffer slot.
const ITEM_OVERHEAD: usize = 16 + 24 + 8;
/// The most runs merged at once.
const FAN_IN: usize = 64;

pub struct ExternalSort {
    directory: PathBuf,
    label: &'static str,
    memory: usize,
    budget: DiskBudget,
    buffer: Vec<(u128, Vec<u8>)>,
    buffered: usize,
    runs: Vec<(PathBuf, u64)>,
    next_run: usize,
    /// The most bytes the buffer held at once.
    pub peak_buffered: usize,
}

impl ExternalSort {
    /// Runs are written under `directory` with `label` in their names.
    pub fn new(directory: &Path, label: &'static str, memory: usize, budget: &DiskBudget) -> Self {
        Self {
            directory: directory.to_owned(),
            label,
            memory,
            budget: budget.clone(),
            buffer: Vec::new(),
            buffered: 0,
            runs: Vec::new(),
            next_run: 0,
            peak_buffered: 0,
        }
    }

    pub fn push(&mut self, key: u128, payload: Vec<u8>) -> Result<()> {
        let cost = payload.len() + ITEM_OVERHEAD;
        if cost > self.memory {
            return Err(Error::limit("index_sort_memory"));
        }
        if self.buffered + cost > self.memory {
            self.spill()?;
        }
        self.buffered += cost;
        self.peak_buffered = self.peak_buffered.max(self.buffered);
        self.buffer.push((key, payload));
        Ok(())
    }

    fn run_path(&mut self) -> PathBuf {
        self.next_run += 1;
        self.directory
            .join(format!("{}-run-{:06}", self.label, self.next_run))
    }

    fn spill(&mut self) -> Result<()> {
        if self.buffer.is_empty() {
            return Ok(());
        }
        self.buffer.sort_unstable();
        let path = self.run_path();
        let mut out = Charged::create(&path, &self.budget)?;
        for (key, payload) in self.buffer.drain(..) {
            write_item(&mut out, key, &payload)?;
        }
        self.buffered = 0;
        let bytes = out.finish()?;
        self.runs.push((path, bytes));
        Ok(())
    }

    /// Every item in key order (then payload order).
    pub fn finish(mut self) -> Result<Sorted> {
        if self.runs.is_empty() {
            self.buffer.sort_unstable();
            let items = std::mem::take(&mut self.buffer);
            return Ok(Sorted::Memory(items.into_iter()));
        }
        self.spill()?;
        while self.runs.len() > FAN_IN {
            let group: Vec<_> = self.runs.drain(..FAN_IN).collect();
            let path = self.run_path();
            let mut out = Charged::create(&path, &self.budget)?;
            let mut merge = Merge::open(group, &self.budget)?;
            while let Some((key, payload)) = merge.next_item()? {
                write_item(&mut out, key, &payload)?;
            }
            let bytes = out.finish()?;
            self.runs.push((path, bytes));
        }
        let runs = std::mem::take(&mut self.runs);
        Ok(Sorted::Runs(Merge::open(runs, &self.budget)?))
    }
}

impl Drop for ExternalSort {
    fn drop(&mut self) {
        for (path, bytes) in self.runs.drain(..) {
            if fs::remove_file(&path).is_ok() {
                self.budget.release(bytes);
            }
        }
    }
}

fn write_item(out: &mut Charged, key: u128, payload: &[u8]) -> Result<()> {
    let length = u32::try_from(payload.len()).map_err(|_| Error::limit("index_sort_item"))?;
    out.write_all(&key.to_le_bytes())?;
    out.write_all(&length.to_le_bytes())?;
    out.write_all(payload)?;
    Ok(())
}

fn read_item(input: &mut impl Read) -> Result<Option<(u128, Vec<u8>)>> {
    let mut key = [0u8; 16];
    match input.read_exact(&mut key) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let mut length = [0u8; 4];
    input.read_exact(&mut length)?;
    let mut payload = vec![0u8; u32::from_le_bytes(length) as usize];
    input.read_exact(&mut payload).map_err(|_| {
        Error::new(
            ErrorCode::Truncated,
            0,
            "index_sort_run",
            "a sort run ended inside an item",
        )
    })?;
    Ok(Some((u128::from_le_bytes(key), payload)))
}

/// The sorted items of an [`ExternalSort`].
pub enum Sorted {
    Memory(std::vec::IntoIter<(u128, Vec<u8>)>),
    Runs(Merge),
}

impl Sorted {
    pub fn next_item(&mut self) -> Result<Option<(u128, Vec<u8>)>> {
        match self {
            Self::Memory(items) => Ok(items.next()),
            Self::Runs(merge) => merge.next_item(),
        }
    }
}

/// A k-way merge of sorted runs; each run file is removed once read.
pub struct Merge {
    readers: Vec<BufReader<File>>,
    heap: BinaryHeap<Reverse<(u128, Vec<u8>, usize)>>,
    runs: Vec<(PathBuf, u64)>,
    budget: DiskBudget,
}

impl Merge {
    fn open(runs: Vec<(PathBuf, u64)>, budget: &DiskBudget) -> Result<Self> {
        let mut merge = Self {
            readers: Vec::with_capacity(runs.len()),
            heap: BinaryHeap::with_capacity(runs.len()),
            runs,
            budget: budget.clone(),
        };
        for (index, (path, _)) in merge.runs.iter().enumerate() {
            let mut reader = BufReader::new(File::open(path)?);
            if let Some((key, payload)) = read_item(&mut reader)? {
                merge.heap.push(Reverse((key, payload, index)));
            }
            merge.readers.push(reader);
        }
        Ok(merge)
    }

    pub fn next_item(&mut self) -> Result<Option<(u128, Vec<u8>)>> {
        let Some(Reverse((key, payload, index))) = self.heap.pop() else {
            return Ok(None);
        };
        if let Some((next, data)) = read_item(&mut self.readers[index])? {
            self.heap.push(Reverse((next, data, index)));
        }
        Ok(Some((key, payload)))
    }
}

impl Drop for Merge {
    fn drop(&mut self) {
        self.readers.clear();
        for (path, bytes) in self.runs.drain(..) {
            if fs::remove_file(&path).is_ok() {
                self.budget.release(bytes);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "pcap-index-sort-{label}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn drain(mut sorted: Sorted) -> Vec<(u128, Vec<u8>)> {
        let mut out = Vec::new();
        while let Some(item) = sorted.next_item().unwrap() {
            out.push(item);
        }
        out
    }

    #[test]
    fn spills_merge_in_key_order_and_remove_their_runs() {
        let dir = scratch("order");
        let budget = DiskBudget::new(1 << 20);
        // Room for three items per run: 200 items give 67 runs, past one fan-in.
        let mut sort = ExternalSort::new(&dir, "t", 3 * (ITEM_OVERHEAD + 2), &budget);
        let keys: Vec<u128> = (0..200u128).map(|i| (i * 7919) % 200).collect();
        for &key in &keys {
            sort.push(key, (key as u16).to_le_bytes().to_vec()).unwrap();
        }
        assert!(sort.peak_buffered <= 3 * (ITEM_OVERHEAD + 2));
        let out = drain(sort.finish().unwrap());
        let mut expected = keys.clone();
        expected.sort_unstable();
        assert_eq!(out.iter().map(|(k, _)| *k).collect::<Vec<_>>(), expected);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        assert_eq!(budget.used(), 0);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn disk_and_item_budgets_fail_by_name() {
        let dir = scratch("budget");
        // One run of two items is 2 * (16 + 4 + 1) bytes.
        for (limit, ok) in [(42, true), (41, false)] {
            let budget = DiskBudget::new(limit);
            let mut sort = ExternalSort::new(&dir, "b", 2 * (ITEM_OVERHEAD + 1), &budget);
            sort.push(1, vec![1]).unwrap();
            sort.push(2, vec![2]).unwrap();
            let result = sort.push(3, vec![3]);
            assert_eq!(result.is_ok(), ok, "limit {limit}");
            if let Err(e) = result {
                assert_eq!(e.field, "index_work_bytes");
            }
        }
        let budget = DiskBudget::new(1024);
        let mut sort = ExternalSort::new(&dir, "i", ITEM_OVERHEAD + 3, &budget);
        assert_eq!(
            sort.push(1, vec![0; 4]).unwrap_err().field,
            "index_sort_memory"
        );
        drop(sort);
        fs::remove_dir_all(dir).unwrap();
    }
}
