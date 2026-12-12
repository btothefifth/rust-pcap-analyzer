//! A bounded external sort, and the disk budget every file the index writes is
//! charged to.
//!
//! Items are a `u128` key and a byte payload. They are buffered up to a memory
//! budget, written out as sorted runs when it is reached, and merged in key
//! order, as many runs at a time as the same budget allows ([`ExternalSort`]).
//! An item larger than the memory budget, a budget too small to merge two
//! runs, or a write past the disk budget fails with a named limit; an output
//! is never truncated.
use pcap_evidence_core::{Error, ErrorCode, Result};
use std::cell::{Cell, RefCell};
use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::collections::BinaryHeap;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;

/// Logical bytes charged during one build. Each completed run is read
/// once by a successful merge, including intermediate merge runs.
#[derive(Clone, Debug, Default)]
pub struct DiskUsage {
    pub peak_bytes: u64,
    pub spill_bytes: BTreeMap<&'static str, u64>,
}

/// The bytes every index file may still use, shared by all writers of one run.
#[derive(Clone, Debug)]
pub struct DiskBudget {
    remaining: Rc<Cell<u64>>,
    usage: Option<Rc<RefCell<DiskUsage>>>,
    limit: u64,
}

impl DiskBudget {
    pub fn new(limit: u64) -> Self {
        Self {
            remaining: Rc::new(Cell::new(limit)),
            usage: None,
            limit,
        }
    }
    pub(crate) fn measured(limit: u64) -> Self {
        Self {
            usage: Some(Rc::default()),
            ..Self::new(limit)
        }
    }

    pub(crate) fn usage(&self) -> DiskUsage {
        self.usage
            .as_ref()
            .map(|u| u.borrow().clone())
            .unwrap_or_default()
    }

    fn spill(&self, label: &'static str, bytes: u64) {
        if let Some(usage) = &self.usage {
            let mut usage = usage.borrow_mut();
            let total = usage.spill_bytes.entry(label).or_default();
            *total = total.saturating_add(bytes);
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
        if let Some(usage) = &self.usage {
            let mut usage = usage.borrow_mut();
            usage.peak_bytes = usage.peak_bytes.max(self.used());
        }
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

/// Bytes an item is charged against the memory budget beyond its payload:
/// the larger merge slot covers the key, payload vector and run index.
/// A boxed payload shrinks a buffered slot without changing when it spills.
const ITEM_OVERHEAD: usize = 16 + 24 + 8;
const _: () = assert!(std::mem::size_of::<(u128, Box<[u8]>)>() <= ITEM_OVERHEAD);
const _: () = assert!(std::mem::size_of::<Reverse<(u128, Vec<u8>, usize)>>() <= ITEM_OVERHEAD);
/// Bytes a merge is charged for each run it reads, beyond the run's read
/// buffer and the one item it holds: the heap slot, the reader and the run's
/// path and length.
const MERGE_SLOT: usize = 256;
/// The most runs merged at once, whatever the memory allows, to bound the
/// files held open.
const MAX_FAN_IN: usize = 64;
/// The smallest and largest read buffer a merge gives one run.
const MIN_READ_BUFFER: usize = 512;
const MAX_READ_BUFFER: usize = 8 << 10;
// Keep the read cache per merge bounded even as the number of runs grows.
const MERGE_CACHE: usize = 64 << 10;

/// A sort run on disk, named by its number. Runs of one level are merged into
/// one run of the next once there are as many as one merge takes, so the runs
/// held at once grow with the logarithm of the items, not with the spills.
struct Run {
    number: usize,
    bytes: u64,
    level: u32,
}

/// Sorts items within a memory budget, spilling sorted runs to disk.
///
/// The budget covers the item buffer while items are pushed: every payload
/// and every slot the buffer has allocated, used or not, so the buffer grows
/// only as far as the budget leaves, and room for one more item as large as
/// any pushed so far, which the caller holds while a full buffer spills. It
/// covers every merge too: each run a merge reads is charged its read buffer,
/// the largest item and a fixed slot, and the merge two more largest items,
/// the one in flight while the next is read and the one being pushed or last
/// returned; so the most runs one merge takes is what is left over those
/// charges. A sort that spills with room to merge fewer than two fails with
/// `index_sort_memory`. The buffer is released when it spills, so the two
/// never overlap.
///
/// Outside the budget: the buffer of the file a spill or merge writes
/// (8 KiB); 24 bytes for each run on disk; and, once, an item larger than
/// any before it, by the difference.
pub struct ExternalSort {
    directory: PathBuf,
    label: &'static str,
    memory: usize,
    budget: DiskBudget,
    buffer: Vec<(u128, Box<[u8]>)>,
    buffered: usize,
    runs: Vec<Run>,
    next_run: usize,
    /// The largest item cost pushed.
    max_cost: usize,
    /// The most memory the buffer held or a merge reserved at once.
    pub peak_memory: usize,
    /// The most runs held on disk between merges.
    pub peak_runs: usize,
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
            max_cost: ITEM_OVERHEAD,
            peak_memory: 0,
            peak_runs: 0,
        }
    }

    pub fn push(&mut self, key: u128, payload: Vec<u8>) -> Result<()> {
        // A payload is charged its length, so it holds no more.
        let payload = payload.into_boxed_slice();
        self.max_cost = self.max_cost.max(payload.len() + ITEM_OVERHEAD);
        // What the buffer would hold with this item, a slot for it if the
        // buffer is full, and room for the next item.
        let needed = |sort: &Self| {
            let slot = if sort.buffer.len() == sort.buffer.capacity() {
                ITEM_OVERHEAD
            } else {
                0
            };
            sort.buffered + payload.len() + slot + sort.max_cost
        };
        if needed(self) > self.memory {
            self.spill()?;
            if needed(self) > self.memory {
                return Err(Error::limit("index_sort_memory"));
            }
        }
        if self.buffer.len() == self.buffer.capacity() {
            // Double the slots, or take as many as the budget leaves: at
            // least one, as `needed` showed.
            let room =
                (self.memory - self.max_cost - self.buffered - payload.len()) / ITEM_OVERHEAD;
            let before = self.buffer.capacity();
            self.buffer.reserve_exact(before.max(16).min(room));
            self.buffered += (self.buffer.capacity() - before) * ITEM_OVERHEAD;
        }
        self.buffered += payload.len();
        self.peak_memory = self.peak_memory.max(self.buffered + self.max_cost);
        self.buffer.push((key, payload));
        Ok(())
    }

    /// The memory a merge may give its runs: the budget less two items, the
    /// one in flight and the one being pushed or last returned.
    fn merge_memory(&self) -> usize {
        self.memory.saturating_sub(2 * self.max_cost)
    }

    /// The runs one merge may take within the memory budget.
    fn fan_in(&self) -> usize {
        (self.merge_memory() / (MIN_READ_BUFFER + self.max_cost + MERGE_SLOT)).min(MAX_FAN_IN)
    }

    fn run_path(&self, number: usize) -> PathBuf {
        self.directory
            .join(format!("{}-run-{number:06}", self.label))
    }

    /// A new run, numbered and created empty.
    fn new_run(&mut self) -> Result<(usize, Charged)> {
        self.next_run += 1;
        let out = Charged::create(&self.run_path(self.next_run), &self.budget)?;
        Ok((self.next_run, out))
    }

    fn spill(&mut self) -> Result<()> {
        if self.buffer.is_empty() {
            return Ok(());
        }
        self.buffer.sort_unstable();
        self.buffered = 0;
        let buffer = std::mem::take(&mut self.buffer);
        self.write_run(buffer.into_iter())
    }

    fn write_run(&mut self, items: impl Iterator<Item = (u128, Box<[u8]>)>) -> Result<()> {
        let (number, mut out) = self.new_run()?;
        for (key, payload) in items {
            write_item(&mut out, key, &payload)?;
        }
        let bytes = out.finish()?;
        self.budget.spill(self.label, bytes);
        self.runs.push(Run {
            number,
            bytes,
            level: 0,
        });
        self.compact()?;
        self.peak_runs = self.peak_runs.max(self.runs.len());
        Ok(())
    }

    /// Merge a full level into one run of the next, until no level is full.
    fn compact(&mut self) -> Result<()> {
        loop {
            let fan_in = self.fan_in();
            if fan_in < 2 {
                return Err(Error::limit("index_sort_memory"));
            }
            let mut full = None;
            for run in &self.runs {
                let count = self.runs.iter().filter(|r| r.level == run.level).count();
                if count >= fan_in && full.is_none_or(|level| run.level < level) {
                    full = Some(run.level);
                }
            }
            let Some(level) = full else {
                return Ok(());
            };
            let group = self.take(fan_in, |run| run.level == level);
            self.merge_into_run(group, level + 1)?;
        }
    }

    /// Remove and return up to `count` runs that `keep` selects, oldest first.
    fn take(&mut self, count: usize, keep: impl Fn(&Run) -> bool) -> Vec<Run> {
        let mut taken = Vec::new();
        let mut index = 0;
        while index < self.runs.len() && taken.len() < count {
            if keep(&self.runs[index]) {
                taken.push(self.runs.remove(index));
            } else {
                index += 1;
            }
        }
        taken
    }

    fn open(&mut self, runs: Vec<Run>) -> Result<Merge> {
        let per_run = self.merge_memory() / runs.len().max(1);
        let read_buffer = per_run
            .saturating_sub(self.max_cost + MERGE_SLOT)
            .min(MAX_READ_BUFFER)
            .min(MERGE_CACHE / runs.len().max(1));
        debug_assert!(read_buffer >= MIN_READ_BUFFER);
        let reserved = runs.len() * (read_buffer + self.max_cost + MERGE_SLOT) + 2 * self.max_cost;
        self.peak_memory = self.peak_memory.max(reserved);
        let max_payload = self.max_cost - ITEM_OVERHEAD;
        let runs = runs
            .into_iter()
            .map(|run| (self.run_path(run.number), run.bytes))
            .collect();
        Merge::open(runs, read_buffer, max_payload, &self.budget)
    }

    fn merge_into_run(&mut self, group: Vec<Run>, level: u32) -> Result<()> {
        let (number, mut out) = self.new_run()?;
        let mut merge = self.open(group)?;
        while let Some((key, payload)) = merge.next_item()? {
            write_item(&mut out, key, &payload)?;
        }
        let bytes = out.finish()?;
        self.budget.spill(self.label, bytes);
        drop(merge);
        self.runs.push(Run {
            number,
            bytes,
            level,
        });
        Ok(())
    }

    /// Every item in key order (then payload order).
    pub fn finish(mut self) -> Result<Sorted> {
        if self.runs.is_empty() {
            self.buffer.sort_unstable();
            let items = std::mem::take(&mut self.buffer);
            return Ok(Sorted {
                items: Items::Memory(items.into_iter()),
                peak_memory: self.peak_memory,
            });
        }
        self.spill()?;
        self.finish_runs()
    }

    fn finish_runs(mut self) -> Result<Sorted> {
        // Lower levels are the smaller runs; merge them first.
        while self.runs.len() > self.fan_in() {
            self.runs.sort_by_key(|run| run.level);
            let group = self.take(self.fan_in(), |_| true);
            let level = group.iter().map(|run| run.level).max().unwrap_or(0) + 1;
            self.merge_into_run(group, level)?;
        }
        let runs = std::mem::take(&mut self.runs);
        let merge = self.open(runs)?;
        Ok(Sorted {
            items: Items::Runs(merge),
            peak_memory: self.peak_memory,
        })
    }
}

/// Frame assignment and the partition check sort only keys. Keep the original
/// spill threshold so the same input still fits the same disk budget. Only
/// the in-memory slots shrink, from a key and empty vector to a key.
pub(crate) struct KeySort {
    inner: ExternalSort,
    keys: Vec<u128>,
    limit: usize,
}

impl KeySort {
    pub(crate) fn new(
        directory: &Path,
        label: &'static str,
        memory: usize,
        budget: &DiskBudget,
    ) -> Self {
        Self {
            inner: ExternalSort::new(directory, label, memory, budget),
            keys: Vec::new(),
            limit: (memory / ITEM_OVERHEAD).saturating_sub(1),
        }
    }

    pub(crate) fn push(&mut self, key: u128) -> Result<()> {
        if self.limit == 0 {
            return Err(Error::limit("index_sort_memory"));
        }
        if self.keys.len() == self.limit {
            self.spill()?;
            // Once saturated, each new run reuses the same allocation size.
            self.keys = Vec::with_capacity(self.limit);
        }
        let used = self.keys.len();
        if used == self.keys.capacity() {
            self.keys.reserve_exact(used.max(16).min(self.limit - used));
        }
        self.keys.push(key);
        self.inner.peak_memory = self
            .inner
            .peak_memory
            .max(self.keys.capacity() * std::mem::size_of::<u128>() + ITEM_OVERHEAD);
        Ok(())
    }

    fn spill(&mut self) -> Result<()> {
        self.keys.sort_unstable();
        let keys = std::mem::take(&mut self.keys);
        self.inner
            .write_run(keys.into_iter().map(|key| (key, Box::default())))
    }

    pub(crate) fn finish(mut self) -> Result<Sorted> {
        if self.inner.runs.is_empty() {
            self.keys.sort_unstable();
            return Ok(Sorted {
                items: Items::Keys(self.keys.into_iter()),
                peak_memory: self.inner.peak_memory,
            });
        }
        self.spill()?;
        self.inner.finish_runs()
    }
}

impl Drop for ExternalSort {
    fn drop(&mut self) {
        for run in std::mem::take(&mut self.runs) {
            if fs::remove_file(self.run_path(run.number)).is_ok() {
                self.budget.release(run.bytes);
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

fn truncated() -> Error {
    Error::new(
        ErrorCode::Truncated,
        0,
        "index_sort_run",
        "a sort run ended inside an item",
    )
}

/// Fill `buffer`, or report that the input ended before its first byte.
fn read_full(input: &mut impl Read, buffer: &mut [u8]) -> Result<bool> {
    let mut filled = 0;
    while filled < buffer.len() {
        match input.read(&mut buffer[filled..]) {
            Ok(0) if filled == 0 => return Ok(false),
            Ok(0) => return Err(truncated()),
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(true)
}

/// The next item of a run, `None` at its clean end. An item cut short, or one
/// longer than any item the sort was given, fails before its payload is
/// allocated.
fn read_item(input: &mut impl Read, max_payload: usize) -> Result<Option<(u128, Vec<u8>)>> {
    let mut key = [0u8; 16];
    if !read_full(input, &mut key)? {
        return Ok(None);
    }
    let mut length = [0u8; 4];
    if !read_full(input, &mut length)? {
        return Err(truncated());
    }
    let length = u32::from_le_bytes(length) as usize;
    if length > max_payload {
        return Err(Error::new(
            ErrorCode::InvalidLength,
            0,
            "index_sort_run",
            "a sort run item is longer than any item sorted",
        ));
    }
    let mut payload = vec![0u8; length];
    if length > 0 && !read_full(input, &mut payload)? {
        return Err(truncated());
    }
    Ok(Some((u128::from_le_bytes(key), payload)))
}

enum Items {
    Keys(std::vec::IntoIter<u128>),
    Memory(std::vec::IntoIter<(u128, Box<[u8]>)>),
    Runs(Merge),
}

/// The sorted items of an [`ExternalSort`].
pub struct Sorted {
    items: Items,
    /// The most memory the sort held or reserved at once, this merge included.
    pub peak_memory: usize,
}

impl Sorted {
    pub fn next_item(&mut self) -> Result<Option<(u128, Vec<u8>)>> {
        match &mut self.items {
            Items::Keys(keys) => Ok(keys.next().map(|key| (key, Vec::new()))),
            Items::Memory(items) => Ok(items.next().map(|(key, bytes)| (key, bytes.into_vec()))),
            Items::Runs(merge) => merge.next_item(),
        }
    }
}

/// A k-way merge of sorted runs, by path and length; each run file is removed
/// once read.
struct Merge {
    readers: Vec<BufReader<File>>,
    heap: BinaryHeap<Reverse<(u128, Vec<u8>, usize)>>,
    runs: Vec<(PathBuf, u64)>,
    budget: DiskBudget,
    max_payload: usize,
}

impl Merge {
    fn open(
        runs: Vec<(PathBuf, u64)>,
        read_buffer: usize,
        max_payload: usize,
        budget: &DiskBudget,
    ) -> Result<Self> {
        let mut merge = Self {
            readers: Vec::with_capacity(runs.len()),
            heap: BinaryHeap::with_capacity(runs.len()),
            runs,
            budget: budget.clone(),
            max_payload,
        };
        for (index, (path, _)) in merge.runs.iter().enumerate() {
            let mut reader = BufReader::with_capacity(read_buffer, File::open(path)?);
            if let Some((key, payload)) = read_item(&mut reader, max_payload)? {
                merge.heap.push(Reverse((key, payload, index)));
            }
            merge.readers.push(reader);
        }
        Ok(merge)
    }

    fn next_item(&mut self) -> Result<Option<(u128, Vec<u8>)>> {
        let Some(Reverse((key, payload, index))) = self.heap.pop() else {
            return Ok(None);
        };
        if let Some((next, data)) = read_item(&mut self.readers[index], self.max_payload)? {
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

    /// The memory for a merge of `fan_in` runs of items with `payload` bytes,
    /// and the two items beside it.
    fn memory_for(fan_in: usize, payload: usize) -> usize {
        fan_in * (MIN_READ_BUFFER + ITEM_OVERHEAD + payload + MERGE_SLOT)
            + 2 * (ITEM_OVERHEAD + payload)
    }

    #[test]
    fn compact_keys_keep_run_bytes_order_and_limits() {
        let dir = scratch("keys");
        let memory = memory_for(2, 0);
        let capacity = memory / ITEM_OVERHEAD - 1;
        for count in [0, 1, capacity, capacity + 1, 23 * capacity] {
            let a = DiskBudget::measured(1 << 20);
            let b = DiskBudget::measured(1 << 20);
            let mut original = ExternalSort::new(&dir, "keys", memory, &a);
            let mut keys = KeySort::new(&dir, "keys", memory, &b);
            let input = (0..count).rev().map(|n| (n as u128 % 7) << 100);
            for k in input.clone() {
                original.push(k, Vec::new()).unwrap();
            }
            let expected = drain(original.finish().unwrap());
            for k in input {
                keys.push(k).unwrap();
            }
            if count == capacity {
                assert_eq!(keys.inner.peak_memory, capacity * 16 + ITEM_OVERHEAD);
            }
            assert_eq!(drain(keys.finish().unwrap()), expected);
            assert_eq!(a.usage().spill_bytes, b.usage().spill_bytes);
            assert_eq!(a.usage().peak_bytes, b.usage().peak_bytes);
            assert_eq!(b.used(), 0);
        }
        let budget = DiskBudget::new(1 << 20);
        let mut tiny = KeySort::new(&dir, "tiny", 2 * ITEM_OVERHEAD - 1, &budget);
        assert_eq!(tiny.push(1).unwrap_err().field, "index_sort_memory");
        let mut short = KeySort::new(
            &dir,
            "short",
            memory,
            &DiskBudget::new((capacity * 20 - 1) as u64),
        );
        for _ in 0..capacity {
            short.push(1).unwrap();
        }
        assert_eq!(short.push(1).unwrap_err().field, "index_work_bytes");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn many_runs_share_the_read_cache_and_sort_equal_keys_by_payload() {
        let dir = scratch("read-cache");
        let budget = DiskBudget::new(1 << 20);
        let mut sort = ExternalSort::new(&dir, "runs", 1 << 20, &budget);
        for n in (1..64u8).rev() {
            let mut bytes = Vec::with_capacity(4096);
            bytes.push(n);
            sort.push(0, bytes).unwrap();
            sort.spill().unwrap();
        }
        let sorted = sort.finish().unwrap();
        let Items::Runs(merge) = &sorted.items else {
            panic!("expected spilled runs");
        };
        assert_eq!(merge.readers.len(), 63);
        assert!(merge.readers.iter().map(BufReader::capacity).sum::<usize>() <= 64 << 10);
        let expected: Vec<_> = (1..64u8).map(|n| (0, vec![n])).collect();
        assert_eq!(drain(sorted), expected);
        assert_eq!(budget.used(), 0);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn spills_merge_in_key_order_within_memory_and_remove_their_runs() {
        let dir = scratch("order");
        let budget = DiskBudget::new(1 << 22);
        // A fan-in of three; a run holds 49 items, so 2,000 items spill 41
        // runs over four levels.
        let memory = memory_for(3, 2);
        let mut sort = ExternalSort::new(&dir, "t", memory, &budget);
        let keys: Vec<u128> = (0..2_000u128).map(|i| (i * 7_919) % 2_000).collect();
        for &key in &keys {
            sort.push(key, (key as u16).to_le_bytes().to_vec()).unwrap();
        }
        assert_eq!(sort.fan_in(), 3);
        // One byte less, and the two items beside a merge leave room for two
        // runs.
        let mut less = ExternalSort::new(&dir, "u", memory - 1, &budget);
        less.push(0, vec![0; 2]).unwrap();
        assert_eq!(less.fan_in(), 2);
        drop(less);
        // Two runs a level, and the run just spilled, at most.
        assert!(sort.peak_runs <= 2 * 4 + 1, "{} runs", sort.peak_runs);
        let sorted = sort.finish().unwrap();
        assert!(sorted.peak_memory <= memory, "{}", sorted.peak_memory);
        let out = drain(sorted);
        let mut expected = keys.clone();
        expected.sort_unstable();
        assert_eq!(out.iter().map(|(k, _)| *k).collect::<Vec<_>>(), expected);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        assert_eq!(budget.used(), 0);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_buffer_is_charged_its_slots_and_released_when_it_spills() {
        let dir = scratch("slots");
        let budget = DiskBudget::new(1 << 20);
        let memory = memory_for(2, 8);
        let mut sort = ExternalSort::new(&dir, "s", memory, &budget);
        sort.push(1, vec![0; 8]).unwrap();
        assert_eq!(sort.buffer.capacity(), 16);
        assert_eq!(sort.buffered, 16 * ITEM_OVERHEAD + 8);
        // A payload with spare capacity holds, and is charged, its length.
        let mut spare = Vec::with_capacity(4_096);
        spare.extend_from_slice(&[0; 8]);
        sort.push(2, spare).unwrap();
        assert_eq!(sort.buffer[1].1.len(), 8);
        assert_eq!(sort.buffered, 16 * ITEM_OVERHEAD + 16);
        // The slots never outgrow the budget, and a spill releases them: the
        // item that caused it is alone in a new buffer of 16 slots.
        let mut key = 3;
        while sort.runs.is_empty() {
            sort.push(key, vec![0; 8]).unwrap();
            assert!(sort.buffer.capacity() * ITEM_OVERHEAD + sort.max_cost <= memory);
            key += 1;
        }
        assert_eq!(
            (sort.buffer.len(), sort.buffered),
            (1, 16 * ITEM_OVERHEAD + 8)
        );
        assert!(sort.peak_memory <= memory);
        drop(sort);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn disk_and_memory_budgets_fail_by_name() {
        let dir = scratch("budget");
        // The buffer's slots grow 16, 32, then by the 2 the budget leaves,
        // so the 35th item spills a run of 34 one-byte items: 34 * (16 + 4 +
        // 1) bytes on disk.
        let memory = memory_for(2, 1);
        for (limit, ok) in [(714, true), (713, false)] {
            let budget = DiskBudget::new(limit);
            let mut sort = ExternalSort::new(&dir, "b", memory, &budget);
            for key in 0..34 {
                sort.push(key, vec![1]).unwrap();
            }
            assert_eq!(
                sort.buffered,
                34 * (ITEM_OVERHEAD + 1),
                "34 payloads and slots"
            );
            let result = sort.push(34, vec![3]);
            assert_eq!(result.is_ok(), ok, "limit {limit}");
            if let Err(e) = result {
                assert_eq!(e.field, "index_work_bytes");
            }
        }
        let budget = DiskBudget::new(1 << 20);
        let mut sort = ExternalSort::new(&dir, "i", ITEM_OVERHEAD + 3, &budget);
        assert_eq!(
            sort.push(1, vec![0; 4]).unwrap_err().field,
            "index_sort_memory"
        );
        // Room to buffer items but not to merge two runs.
        let mut sort = ExternalSort::new(&dir, "m", memory_for(2, 1) - 1, &budget);
        let failed = (0..100).find_map(|key| sort.push(key, vec![1]).err());
        assert_eq!(failed.unwrap().field, "index_sort_memory");
        drop(sort);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_run_cut_inside_an_item_or_holding_a_longer_item_is_refused() {
        let item = |key: u128, payload: &[u8]| {
            let mut bytes = key.to_le_bytes().to_vec();
            bytes.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            bytes.extend_from_slice(payload);
            bytes
        };
        let whole = item(7, b"abc");
        assert_eq!(
            read_item(&mut &whole[..], 3).unwrap(),
            Some((7, b"abc".to_vec()))
        );
        assert_eq!(read_item(&mut &[][..], 3).unwrap(), None);
        for cut in [1, 15, 16, 19, 20, 22] {
            let error = read_item(&mut &whole[..cut], 3).unwrap_err();
            assert_eq!(
                (error.code, error.field),
                (ErrorCode::Truncated, "index_sort_run")
            );
        }
        let error = read_item(&mut &item(7, &[0; 4])[..], 3).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidLength);
    }
}
