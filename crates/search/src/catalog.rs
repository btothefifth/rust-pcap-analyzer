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
        let mut count = 0;
        loop {
            let snapshot = self.chain.snapshot()?;
            if snapshot.pending().is_some_and(|p| p.switch_pending) {
                break;
            }
            let d = self.chain.declaration();
            let Some(member) = d.members.get(snapshot.next_member() as usize - 1) else {
                break;
            };
            match self
                .objects
                .registered_path(&member.object, Some(&d.header.capture_point))
            {
                Err(e) if e.field == "missing_key" => break,
                result => {
                    result?;
                }
            }
            self.prepare_next(None, &mut |_| Ok(()))?;
            count += 1;
        }
        self.reconcile()?;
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
        let n = self.chain.snapshot()?.next_member();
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
        match self.db.documents(part.id) {
            Ok(docs) => part.check(&docs, self.limits()),
            Err(e) if matches!(e.field, "projection_unavailable" | "index_not_refreshed") => {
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
            Err(e) => Err(e),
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
