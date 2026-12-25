//! An index is an append-only series of successful item batches. A final
//! empty batch is the refresh barrier. Refresh and bulk compete for the same
//! next slot, so a late writer can never change a refreshed view.
use super::*;
use pcap_evidence_core::{codec::Decoder, hex};
use pcap_evidence_index::{
    config::{IndexCodec, IndexEncoder},
    receipt::Receipt,
};
use std::time::SystemTime;

#[derive(Default)]
struct Index {
    docs: Documents,
    generation: u64,
    bytes: usize,
    refreshed: bool,
}

impl Index {
    fn check(&self, limits: &Limits, body: &str) -> Result<usize> {
        if body.len() > limits.max_document_bytes {
            return Err(Error::limit("document_bytes"));
        }
        if self.docs.len() >= limits.max_documents {
            return Err(Error::limit("documents"));
        }
        let size = self
            .bytes
            .checked_add(64)
            .and_then(|n| n.checked_add(body.len()))
            .filter(|n| *n <= limits.max_projection_bytes)
            .ok_or_else(|| Error::limit("projection_bytes"))?;
        Ok(size)
    }

    fn add(
        &mut self,
        limits: &Limits,
        key: &str,
        body: &str,
        batch: &mut IndexEncoder,
    ) -> Result<()> {
        let id = hex::decode_array::<32>(key).ok_or_else(|| bad("document_id"))?;
        if let Some(existing) = self.docs.get(key) {
            return if existing == body {
                Ok(())
            } else {
                Err(bad("document_conflict"))
            };
        }
        if self.refreshed {
            return Err(bad("index_refreshed"));
        }
        let size = self.check(limits, body)?;
        Receipt::parse(body)?;
        u32::try_from(body.len()).map_err(|_| Error::limit("document_bytes"))?;
        batch.hash(&id);
        batch.text(body)?;
        self.docs.insert(key.into(), body.into());
        self.bytes = size;
        Ok(())
    }

    fn load(log: &Log, limits: &Limits) -> Result<Self> {
        let index = Self::read(log, limits)?;
        for body in index.docs.values() {
            Receipt::parse(body)?;
        }
        Ok(index)
    }

    fn into_documents(self) -> Result<Documents> {
        if !self.refreshed {
            return Err(bad("index_not_refreshed"));
        }
        Ok(self.docs)
    }

    fn read(log: &Log, limits: &Limits) -> Result<Self> {
        if !log.dir.try_exists()? {
            return Err(bad("projection_unavailable"));
        }
        let generation = log.last()?;
        if generation > (limits.max_documents as u64).saturating_add(1) {
            return Err(Error::limit("documents"));
        }
        let mut index = Self {
            generation,
            ..Default::default()
        };
        for n in 1..=generation {
            let (_, batch) = log.read(n)?.ok_or_else(|| bad("index_batch"))?;
            if batch.is_empty() {
                if n != generation {
                    return Err(bad("index_refreshed"));
                }
                index.refreshed = true;
                break;
            }
            let mut r = Decoder::<IndexCodec>::new(&batch);
            while r.position() < batch.len() {
                let key = name(&r.hash()?);
                let body = r.text(limits.max_document_bytes)?;
                index.bytes = index.check(limits, &body)?;
                if index.docs.insert(key, body).is_some() {
                    return Err(bad("document_conflict"));
                }
            }
        }
        Ok(index)
    }
}

impl Native {
    /// Verify every batch and its refresh barrier. The query fold checks the
    /// JSON of every row after validating the complete projection digest.
    pub(crate) fn sealed_batch(&self, id: Digest) -> Result<Documents> {
        Index::read(&self.index(id), &self.limits)?.into_documents()
    }

    /// Missing or interrupted staging can be rebuilt. An unreadable or
    /// inconsistent generation must propagate its error to the caller.
    pub(crate) fn refreshed(&self, id: Digest) -> Result<Option<Documents>> {
        let log = self.index(id);
        if !log.dir.try_exists()? {
            return Ok(None);
        }
        let index = Index::load(&log, &self.limits)?;
        Ok(index.refreshed.then_some(index.docs))
    }

    /// Has staging finished? Only the refresh barrier is read here. A reader
    /// checks the documents themselves.
    pub(crate) fn sealed(&self, id: Digest) -> Result<bool> {
        let log = self.index(id);
        if !log.dir.try_exists()? {
            return Ok(false);
        }
        let last = log.read(log.last()?)?;
        Ok(last.is_some_and(|(_, batch)| batch.is_empty()))
    }

    fn index(&self, id: Digest) -> Log {
        Log::new(
            self.root.join("indices").join(name(&id)),
            b"index",
            &id,
            self.limits.max_projection_bytes,
        )
    }

    fn alias(&self) -> Log {
        Log::new(
            self.root.join("visibility"),
            b"alias",
            &[0; 32],
            self.limits.max_projection_bytes,
        )
    }

    /// Check a pinned marker without requiring its old projection to survive
    /// collection. A prepared manifest alone has no visibility sequence.
    pub(crate) fn alias_at(&self, sequence: u64) -> Result<Alias> {
        let (token, bytes) = self
            .alias()
            .read(sequence)?
            .ok_or_else(|| bad("alias_sequence"))?;
        let mut r = Decoder::<IndexCodec>::new(&bytes);
        if r.u64()? != sequence {
            return Err(bad("alias_sequence"));
        }
        let manifest = r.hash()?;
        let count = r.u32()? as usize;
        self.check_count(count)?;
        let mut indices = BTreeSet::new();
        for _ in 0..count {
            let id = r.hash()?;
            if indices.last().is_some_and(|v| *v >= id) {
                return Err(bad("alias_order"));
            }
            indices.insert(id);
        }
        r.finish()?;
        Ok(Alias {
            sequence,
            manifest,
            indices,
            token,
        })
    }

    fn check_count(&self, count: usize) -> Result<()> {
        if count > self.limits.max_indices {
            return Err(Error::limit("indices"));
        }
        if count > self.limits.max_shards {
            return Err(Error::limit("shards"));
        }
        Ok(())
    }

    // A losing bulk reloads and compares each item again. An identical retry
    // is successful even if another writer has meanwhile refreshed the index.
    fn write_batch(&self, id: Digest, docs: Option<&Documents>) -> Result<Vec<Result<()>>> {
        let log = self.index(id);
        for _ in 0..self.limits.max_attempts {
            let mut index = Index::load(&log, &self.limits)?;
            let mut batch = IndexEncoder::default();
            let mut results = Vec::new();
            if let Some(docs) = docs {
                if docs.len() > self.limits.max_documents {
                    return Err(Error::limit("documents"));
                }
                for (key, body) in docs {
                    #[cfg(test)]
                    if self.take_fault(tests::Fault::Item(results.len())) {
                        results.push(Err(bad("bulk_failed")));
                        continue;
                    }
                    results.push(index.add(&self.limits, key, body, &mut batch));
                }
            }
            if batch.0.is_empty() && (docs.is_some() || index.refreshed) {
                sync(&log.dir)?;
                return Ok(results);
            }
            if log.append(index.generation, &batch.0)?.is_some() {
                return Ok(results);
            }
        }
        Err(bad("generation_conflict"))
    }
}

impl DocumentSink for Native {
    fn stage(&self, id: Digest) -> Result<()> {
        directory(&self.index(id).dir)
    }

    fn bulk(&self, id: Digest, docs: &Documents) -> Result<Vec<Result<()>>> {
        self.write_batch(id, Some(docs))
    }

    fn refresh(&self, id: Digest) -> Result<()> {
        #[cfg(test)]
        if self.take_fault(tests::Fault::Refresh) {
            return Err(bad("refresh_delayed"));
        }
        self.write_batch(id, None).map(|_| ())
    }

    fn documents(&self, id: Digest) -> Result<Documents> {
        Index::load(&self.index(id), &self.limits)?.into_documents()
    }

    fn read_alias(&self) -> Result<Option<Alias>> {
        let sequence = self.alias().last()?;
        (sequence != 0).then(|| self.alias_at(sequence)).transpose()
    }

    fn update_alias(
        &self,
        expected: Option<&Alias>,
        remove: &[Digest],
        add: &[Digest],
        next_manifest: Digest,
    ) -> Result<Alias> {
        let current = self.read_alias()?;
        if current.as_ref() != expected {
            return Err(crate::conflict("alias_conflict"));
        }
        let last = expected.map_or(0, |a| a.sequence);
        let sequence = last
            .checked_add(1)
            .ok_or_else(|| Error::limit("alias_sequence"))?;
        let mut indices = current.map(|a| a.indices).unwrap_or_default();
        for id in remove {
            if !indices.remove(id) {
                return Err(crate::conflict("alias_conflict"));
            }
        }
        self.check_count(add.len())?;
        for &id in add {
            indices.insert(id);
            self.check_count(indices.len())?;
            self.documents(id)?;
            // An applier can observe another process's refresh link before
            // that process syncs the directory. Finish it before publication.
            sync(&self.index(id).dir)?;
        }
        let mut record = IndexEncoder::default();
        record.u64(sequence);
        record.hash(&next_manifest);
        record.u32(u32::try_from(indices.len()).map_err(|_| Error::limit("indices"))?);
        for id in &indices {
            record.hash(id);
        }

        // Grant a fresh grace period when retiring a previously visible
        // index. A lost swap can only extend that period.
        for &id in remove {
            let path = self.index(id).dir;
            if path.try_exists()? {
                fs::File::open(&path)?.set_modified(SystemTime::now())?;
                sync(&path)?;
            }
        }
        #[cfg(test)]
        if self.take_fault(tests::Fault::BeforeSwap) {
            return Err(bad("before_swap"));
        }
        let token = self
            .alias()
            .append(last, &record.0)?
            .ok_or_else(|| crate::conflict("alias_conflict"))?;
        #[cfg(test)]
        if self.take_fault(tests::Fault::AfterSwap) {
            return Err(bad("after_swap"));
        }
        Ok(Alias {
            sequence,
            indices,
            manifest: next_manifest,
            token,
        })
    }

    fn indices(&self) -> Result<Vec<Digest>> {
        let mut ids = BTreeSet::new();
        let bound = self
            .limits
            .max_indices
            .saturating_add(self.limits.max_members as usize);
        for item in fs::read_dir(self.root.join("indices"))? {
            let entry = item?;
            if !entry.file_type()?.is_dir() {
                return Err(bad("index_entry"));
            }
            let key = entry
                .file_name()
                .into_string()
                .map_err(|_| bad("index_entry"))?;
            let key = key.strip_prefix("retired-").unwrap_or(&key);
            ids.insert(hex::decode_array(key).ok_or_else(|| bad("index_entry"))?);
            if ids.len() > bound {
                return Err(Error::limit("physical_indices"));
            }
        }
        Ok(ids.into_iter().collect())
    }

    fn remove_index(&self, id: Digest, grace_seconds: u64) -> Result<bool> {
        let parent = self.root.join("indices");
        let live = self.index(id).dir;
        let retired = parent.join(format!("retired-{}", name(&id)));
        // Move out of the active namespace first. If a process stops while
        // deleting the now-private files, the next offline sweep can finish.
        if retired.try_exists()? {
            discard(&parent, &retired)?;
        }
        if !live.try_exists()? || self.read_alias()?.is_some_and(|a| a.indices.contains(&id)) {
            return Ok(false);
        }
        let age = fs::symlink_metadata(&live)?
            .modified()?
            .elapsed()
            .unwrap_or_default();
        if age.as_secs() < grace_seconds {
            return Ok(false);
        }
        fs::rename(&live, &retired)?;
        sync(&parent)?;
        discard(&parent, &retired)?;
        Ok(true)
    }
}

fn discard(parent: &Path, retired: &Path) -> Result<()> {
    if !fs::symlink_metadata(retired)?.is_dir() {
        return Err(bad("index_entry"));
    }
    for item in fs::read_dir(retired)? {
        fs::remove_file(item?.path())?;
    }
    sync(retired)?;
    fs::remove_dir(retired)?;
    sync(parent)
}
