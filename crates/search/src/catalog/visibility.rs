use super::*;
use pcap_evidence_index::chain::{
    cursor::{History, Snapshot},
    Token,
};

struct Change {
    expected: Option<Alias>,
    manifest: Digest,
    desired: BTreeSet<Digest>,
}

impl Catalog<'_> {
    pub fn reconcile(&self) -> Result<Option<Pin>> {
        self.publish(None, &mut |_| Ok(()))
    }
    pub fn compact(&self, horizon: u32) -> Result<Pin> {
        self.publish(Some(horizon), &mut |_| Ok(()))?
            .ok_or_else(|| bad("cursor_empty"))
    }

    pub(super) fn publish(&self, horizon: Option<u32>, hook: &mut Hook<'_>) -> Result<Option<Pin>> {
        for _ in 0..self.limits().max_attempts {
            let Some(change) = self.plan(horizon, hook)? else {
                return Ok(None);
            };
            match self.apply(change, hook) {
                Err(e) if e.code == pcap_evidence_core::ErrorCode::OutputExists => continue,
                result => return result.map(Some),
            }
        }
        Err(crate::conflict("alias_conflict"))
    }
    fn apply(&self, change: Change, hook: &mut Hook<'_>) -> Result<Pin> {
        let Change {
            expected,
            manifest,
            desired,
        } = change;
        let empty = BTreeSet::new();
        let before = expected.as_ref().map_or(&empty, |a| &a.indices);
        if let Some(a) = expected
            .as_ref()
            .filter(|a| a.manifest == manifest && a.indices == desired)
        {
            if self.db.read_alias()?.as_ref() != Some(a) {
                return Err(crate::conflict("alias_conflict"));
            }
            return Ok(Pin::from(a));
        }
        let remove: Vec<_> = before.difference(&desired).copied().collect();
        let add: Vec<_> = desired.difference(before).copied().collect();
        let alias = self
            .db
            .update_alias(expected.as_ref(), &remove, &add, manifest)?;
        hook(Step::Alias)?;
        Ok(Pin::from(&alias))
    }

    // Read the marker first. A competing swap invalidates this entire plan,
    // including compaction and cleanup of stray alias members.
    fn plan(&self, horizon: Option<u32>, hook: &mut Hook<'_>) -> Result<Option<Change>> {
        let expected = self.db.read_alias()?;
        let old = expected.as_ref().map(|a| self.manifest(a)).transpose()?;
        let cursor = self.chain.snapshot()?;
        if old
            .as_ref()
            .is_some_and(|m| m.cursor_sequence > cursor.sequence())
        {
            return Err(bad("cursor_rollback"));
        }
        if cursor.next_member() == 1 {
            return Ok(None);
        }
        let pin = self.chain.pin(cursor.revision(), Some(cursor.sequence()))?;
        let mut history = pin.active_history(self.limits().max_members)?;
        let entries = std::mem::take(&mut history.entries);
        let mut parts = Vec::new();
        let mut offset = 0;
        if let Some(m) = old.as_ref().filter(|m| m.current_builder()) {
            for part in &m.parts {
                let end = offset + part.receipts.len();
                if entries.get(offset..end) != m.entries.get(offset..end) {
                    break;
                }
                self.resolve(&pin, &entries[offset..end], part)?;
                parts.push(part.clone());
                offset = end;
            }
        }
        for entry in &entries[offset..] {
            if let Some(part) = self.prepared(*entry)? {
                self.resolve(&pin, std::slice::from_ref(entry), &part)?;
                parts.push(part);
            } else {
                let item = pin.resolve(entry.member)?;
                if item.entry != *entry {
                    return Err(bad("projection_member"));
                }
                parts.push(self.stage(*entry, &item.directory, hook)?);
            }
        }
        let mut m = self.describe(&cursor, History { entries, ..history }, parts);
        m.supersedes = old.as_ref().and_then(|m| m.supersedes);
        // Compact only a prefix still represented by the observed marker.
        // Commit the merge and catch-up together so even a full alias can
        // recover without a temporary increase to the shard allowance.
        if let (Some(horizon), Some(a)) = (horizon, &expected) {
            if m.parts
                .iter()
                .take_while(|p| a.indices.contains(&p.id))
                .map(|p| p.receipts.len())
                .sum::<usize>()
                >= offset
            {
                let keep = horizon.max((m.entries.len() - offset) as u32);
                self.merge_prefix(&mut m, keep, a.manifest, hook)?;
            }
        }
        let desired = m.indices().collect();
        let manifest = if old.as_ref() == Some(&m) {
            expected
                .as_ref()
                .ok_or_else(|| bad("alias_missing"))?
                .manifest
        } else {
            m.supersedes = expected.as_ref().map(|a| a.manifest);
            // A successful alias update must leave a readable aggregate.
            let docs = self.collect(&m.parts)?;
            document::summarize(&docs, self.limits())?;
            let bytes = m.bytes(self.limits())?;
            let digest = hash(&bytes);
            self.db
                .create(&format!("manifests/{}", name(&digest)), &bytes)?;
            hook(Step::Manifest)?;
            digest
        };
        Ok(Some(Change {
            expected,
            manifest,
            desired,
        }))
    }
    pub(super) fn describe(
        &self,
        cursor: &Snapshot<Token>,
        history: History,
        parts: Vec<Part>,
    ) -> Manifest {
        let header = &self.chain.declaration().header;
        let mut m = Manifest {
            capture_point: header.capture_point.clone(),
            epoch: header.epoch,
            revision: cursor.revision(),
            cursor_sequence: cursor.sequence(),
            last_page: history.last_page,
            entries: history.entries,
            supersedes: None,
            parts,
            template: [0; 32],
            builder: String::new(),
            format: 0,
        };
        m.identity();
        m
    }
    pub(super) fn history(&self) -> Result<(Snapshot<Token>, History)> {
        let cursor = self.chain.snapshot()?;
        if cursor.next_member() == 1 {
            return Err(bad("cursor_empty"));
        }
        let history = self
            .chain
            .pin(cursor.revision(), Some(cursor.sequence()))?
            .active_history(self.limits().max_members)?;
        Ok((cursor, history))
    }

    fn merge_prefix(
        &self,
        m: &mut Manifest,
        horizon: u32,
        from: Digest,
        hook: &mut Hook<'_>,
    ) -> Result<()> {
        let mut eligible = m.entries.len().saturating_sub(horizon as usize);
        let count = m
            .parts
            .iter()
            .take_while(|p| {
                if p.receipts.len() > eligible {
                    return false;
                }
                eligible -= p.receipts.len();
                true
            })
            .count();
        if count < 2 {
            return Ok(());
        }
        let sources = &m.parts[..count];
        let docs = self.collect(sources)?;
        let receipts = sources
            .iter()
            .flat_map(|p| p.receipts.iter().copied())
            .collect();
        let ids = sources.iter().map(|p| p.id).collect();
        let merged = Part::new(receipts, &docs, ids, Some(from), self.limits())?;
        self.upload(&merged, &docs, hook)?;
        hook(Step::Merged)?;
        m.parts.splice(..count, [merged]);
        Ok(())
    }

    /// Offline collection. Stop all writers first. Only physical search
    /// indices are candidates. Keep staged receipts ahead of visibility.
    pub fn cleanup(&self) -> Result<usize> {
        let mut keep = BTreeSet::new();
        let mut represented = BTreeSet::new();
        if let Some(a) = self.db.read_alias()? {
            let m = self.manifest(&a)?;
            keep.extend(a.indices);
            keep.extend(m.indices());
            represented.extend(m.entries.iter().map(|e| e.receipt));
        }
        let cursor = self.chain.snapshot()?;
        if cursor.next_member() > 1 {
            let pin = self.chain.pin(cursor.revision(), Some(cursor.sequence()))?;
            for entry in pin.active_history(self.limits().max_members)?.entries {
                if !represented.contains(&entry.receipt) {
                    if let Some(p) = self.prepared(entry)? {
                        keep.insert(p.id);
                    }
                }
            }
        }
        let mut n = 0;
        for id in self.db.indices()? {
            if !keep.contains(&id) && self.db.remove_index(id, self.limits().grace_seconds)? {
                n += 1;
            }
        }
        Ok(n)
    }
}
