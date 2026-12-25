//! The chain cursor commits evidence. The alias publishes a projection of
//! that cursor. Readers never enumerate staging indices or infer commitment
//! from an object name.
mod reader;
#[cfg(test)]
mod tests;
mod times;
mod visibility;
use crate::{
    bad, document, hash,
    manifest::Part,
    name,
    native::{Alias, DocumentSink, Native, ObjectSink},
    source::Objects,
    Digest, Documents, Limits, Manifest,
};
use pcap_evidence_core::{Error, Result};
use pcap_evidence_index::{
    chain::{cursor::Entry, Chain, Pinned, Worker},
    receipt::Receipt,
};
pub use reader::{Pin, View};
use std::{collections::BTreeSet, path::Path};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Step {
    Bulk,
    Receipt,
    Cursor,
    Merged,
    Manifest,
    Alias,
}

pub struct Catalog<'a> {
    db: Native,
    chain: &'a Chain,
    objects: Objects,
}
type Hook<'a> = dyn FnMut(Step) -> Result<()> + 'a;

impl<'a> Catalog<'a> {
    pub fn open(root: &Path, chain: &'a Chain, limits: Limits) -> Result<Self> {
        let db = Native::open(root, limits.clone())?;
        db.create("header", &chain.declaration().header.digest()?)?;
        Ok(Self {
            db,
            chain,
            objects: Objects::open(root, limits)?,
        })
    }
    pub fn objects(&self) -> &Objects {
        &self.objects
    }
    fn limits(&self) -> &Limits {
        self.db.limits()
    }

    /// Notifications are hints. Select work using only the chain's cursor.
    pub fn ingest_available(&self) -> Result<u32> {
        self.ingest_prefix(None, u32::MAX)
    }

    /// Rebind committed ledger members after a stop between index and search
    /// publication. The verified range index supplies the authoritative digest.
    pub fn recover_spool(&self, spool: &Path) -> Result<Option<Pin>> {
        let snapshot = self.chain.snapshot()?;
        if snapshot.head().is_none() {
            return self.reconcile();
        }
        let pin = self
            .chain
            .pin(snapshot.revision(), Some(snapshot.sequence()))?;
        for entry in pin.active_history(self.limits().max_members)?.entries {
            self.register(&pin, entry, spool)?;
        }
        self.reconcile()
    }

    fn register(&self, pin: &Pinned<'_>, entry: Entry, spool: &Path) -> Result<()> {
        if entry.status == pcap_evidence_index::chain::cursor::Status::Gap {
            return Ok(());
        }
        let declaration = self.chain.declaration();
        let m = declaration
            .members
            .get(entry.member as usize - 1)
            .ok_or_else(|| bad("projection_member"))?;
        if self.objects.registered(&m.object)? {
            return Ok(());
        }
        let (_, ranges) = pin.resolve_with_ranges(
            entry.member,
            pcap_evidence_export::Limits::default().max_metadata_records,
        )?;
        let ranges = ranges.ok_or_else(|| bad("projection_member"))?;
        self.objects.import_expected(
            ranges.object(),
            &spool.join(format!("{}.pcap", entry.member)),
            Some(&declaration.header.capture_point),
            None,
            Some(ranges.source_sha256()),
        )?;
        Ok(())
    }

    /// Stage each committed member whose projection is missing or unfinished,
    /// and check that the whole history can be read. Publishes nothing.
    pub fn restage(&self, spool: &Path) -> Result<(Pin, Manifest)> {
        let (cursor, history) = self.history()?;
        let pin = self.chain.pin(cursor.revision(), Some(cursor.sequence()))?;
        for entry in history.entries {
            if let Some(part) = self.prepared(entry)? {
                if self.db.sealed(part.id)? {
                    continue;
                }
            }
            self.register(&pin, entry, spool)?;
            let item = pin.resolve(entry.member)?;
            if item.entry != entry {
                return Err(bad("projection_member"));
            }
            self.stage(entry, &item.directory, &mut |_| Ok(()))?;
        }
        let (pin, manifest) = self.committed()?;
        document::summarize(&self.collect(&manifest.parts)?, self.limits())?;
        Ok((pin, manifest))
    }

    /// Commit every available file in order, without publishing a view.
    pub fn ingest_unpublished(&self, spool: &Path) -> Result<(Pin, Manifest)> {
        self.prepare_prefix(Some(spool), u32::MAX)?;
        self.restage(spool)
    }

    /// Consume a bounded prefix of a recorder spool. Each N.pcap is immutable
    /// once renamed into place. Never register a later file across a hole.
    pub fn ingest_batch(&self, spool: &Path, maximum: std::num::NonZeroU32) -> Result<u32> {
        let next = self.chain.snapshot()?.next_member();
        self.ingest_through(spool, next.saturating_add(maximum.get() - 1))
    }

    /// Limit this worker to an absolute watermark, even if another worker
    /// advances the cursor between discovering and consuming a file.
    pub fn ingest_through(&self, spool: &Path, through: u32) -> Result<u32> {
        self.ingest_prefix(Some(spool), through)
    }

    fn ingest_prefix(&self, spool: Option<&Path>, through: u32) -> Result<u32> {
        let count = self.prepare_prefix(spool, through)?;
        self.reconcile()?;
        Ok(count)
    }

    fn prepare_prefix(&self, spool: Option<&Path>, through: u32) -> Result<u32> {
        let mut count = 0;
        loop {
            let snapshot = self.chain.snapshot()?;
            if snapshot.next_member() > through
                || snapshot.pending().is_some_and(|p| p.switch_pending)
            {
                break;
            }
            let d = self.chain.declaration();
            let Some(member) = d.members.get(snapshot.next_member() as usize - 1) else {
                break;
            };
            if let Some(root) = spool {
                let path = root.join(format!("{}.pcap", member.sequence));
                if !path.try_exists()? {
                    break;
                }
                if member.sequence > self.limits().max_members {
                    return Err(Error::limit("projection_members"));
                }
                self.objects.import_expected(
                    &member.object,
                    &path,
                    Some(&d.header.capture_point),
                    None,
                    member.expected_sha256,
                )?;
            } else if !self.objects.registered(&member.object)? {
                break;
            }
            self.prepare_member(member.sequence, None, &mut |_| Ok(()))?;
            count += 1;
        }
        Ok(count)
    }
    pub fn ingest_next(&self) -> Result<Pin> {
        self.advance(None, &mut |_| Ok(()))
    }
    pub fn gap(&self, waited: u64, deadline: u64) -> Result<Pin> {
        self.advance(Some((waited, deadline)), &mut |_| Ok(()))
    }

    fn advance(&self, gap: Option<(u64, u64)>, hook: &mut Hook<'_>) -> Result<Pin> {
        self.prepare_next(gap, hook)?;
        self.publish(None, hook)?.ok_or_else(|| bad("cursor_empty"))
    }
    fn prepare_next(&self, gap: Option<(u64, u64)>, hook: &mut Hook<'_>) -> Result<()> {
        self.prepare_member(self.chain.snapshot()?.next_member(), gap, hook)
    }
    fn prepare_member(&self, n: u32, gap: Option<(u64, u64)>, hook: &mut Hook<'_>) -> Result<()> {
        if n > self.limits().max_members {
            return Err(Error::limit("projection_members"));
        }
        let d = self.chain.declaration();
        let member = d
            .members
            .get(n as usize - 1)
            .ok_or_else(|| bad("chain_end"))?;
        let worker = if let Some((waited, deadline)) = gap {
            self.chain.prepare_gap(n, waited, deadline)?
        } else {
            let path = self
                .objects
                .verified_path(&member.object, Some(&d.header.capture_point))?;
            self.chain.prepare(n, &path)?
        };
        self.commit(worker, hook)
    }

    fn commit(&self, worker: Worker<'_>, hook: &mut Hook<'_>) -> Result<()> {
        let entry = worker.entry();
        let dir = worker.prepared_directory()?;
        self.stage(entry, &dir, hook)?;
        if !worker.commit()? {
            return Err(bad("cursor_conflict"));
        }
        hook(Step::Cursor)
    }

    fn upload(&self, part: &Part, docs: &Documents, hook: &mut Hook<'_>) -> Result<()> {
        self.db.stage(part.id)?;
        let results = self.db.bulk(part.id, docs)?;
        if results.len() != docs.len() {
            return Err(bad("bulk_count"));
        }
        for result in results {
            result?
        }
        hook(Step::Bulk)?;
        self.db.refresh(part.id)?;
        part.check(&self.db.documents(part.id)?, self.limits())
    }

    fn staging_key(entry: Entry) -> String {
        format!(
            "prepared/{}/{}/{}/{}",
            env!("CARGO_PKG_VERSION"),
            pcap_evidence_index::build::FORMAT_REVISION,
            name(&document::template_digest()),
            name(&entry.receipt)
        )
    }

    fn prepared(&self, entry: Entry) -> Result<Option<Part>> {
        let Some(bytes) = self.db.read(&Self::staging_key(entry))? else {
            return Ok(None);
        };
        let r =
            Receipt::parse(std::str::from_utf8(&bytes).map_err(|_| bad("projection_receipt"))?)?;
        let part = Part::parse(&r)?;
        if part.receipts != [entry.receipt]
            || part.from.is_some()
            || !part.sources.is_empty()
            || part.json().encode().as_bytes() != bytes
        {
            return Err(bad("projection_receipt"));
        }
        Ok(Some(part))
    }
    fn build(&self, entry: Entry, dir: &Path) -> Result<Documents> {
        let times = self.times(entry, dir)?;
        document::build_with_times(dir, entry, self.limits(), &times)
    }
    fn stage(&self, entry: Entry, dir: &Path, hook: &mut Hook<'_>) -> Result<Part> {
        if entry.status == pcap_evidence_index::chain::cursor::Status::Committed {
            let index = pcap_evidence_index::range::RangeIndex::open(
                &dir.join(pcap_evidence_index::build::RANGE_INDEX),
                pcap_evidence_export::Limits::default().max_metadata_records,
            )?;
            let source = self.objects.binding(index.object())?;
            if source.bytes != index.source_bytes() || source.sha256 != index.source_sha256() {
                return Err(Error::new(
                    pcap_evidence_core::ErrorCode::SourceMismatch,
                    0,
                    "object_version",
                    "prepared input differs from registered version",
                ));
            }
        }
        let docs = self.build(entry, dir)?;
        let part = Part::new(vec![entry.receipt], &docs, vec![], None, self.limits())?;
        self.upload(&part, &docs, hook)?;
        self.db
            .create(&Self::staging_key(entry), part.json().encode().as_bytes())?;
        hook(Step::Receipt)?;
        Ok(part)
    }
    fn resolve(&self, pin: &Pinned<'_>, entries: &[Entry], part: &Part) -> Result<()> {
        match self.db.refreshed(part.id)? {
            Some(docs) => part.check(&docs, self.limits()),
            None => {
                let mut all = Collection::new(self.limits());
                for entry in entries {
                    let item = pin.resolve(entry.member)?;
                    if item.entry != *entry {
                        return Err(bad("projection_member"));
                    }
                    all.add(self.build(*entry, &item.directory)?)?;
                }
                part.check(&all.docs, self.limits())?;
                self.upload(part, &all.docs, &mut |_| Ok(()))
            }
        }
    }
}

// Charge the combined view, even if all individual indices fit.
struct Collection<'a> {
    left: usize,
    limits: &'a Limits,
    docs: Documents,
}
impl<'a> Collection<'a> {
    fn new(limits: &'a Limits) -> Self {
        Self {
            left: limits.max_projection_bytes,
            limits,
            docs: Documents::new(),
        }
    }
    fn add(&mut self, docs: Documents) -> Result<()> {
        for (id, doc) in docs {
            self.left = self
                .left
                .checked_sub(id.len() + doc.len() + 16)
                .ok_or_else(|| Error::limit("projection_bytes"))?;
            if self.docs.len() >= self.limits.max_documents {
                return Err(Error::limit("projection_documents"));
            }
            if self.docs.insert(id, doc).is_some() {
                return Err(bad("projection_duplicate"));
            }
        }
        Ok(())
    }
}
