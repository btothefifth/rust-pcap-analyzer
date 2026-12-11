//! Removal is opt-in and separate from commit. The adapter supplies a guard
//! over the pin registry and object references for the whole operation.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Holder {
    CaseRevision { case: Digest, revision: u64 },
    UserSnapshot(Digest),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Item {
    History(Key),
    Artifact { revision: u64, digest: Digest },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetentionDecision {
    RetainedPinnedByCase(Holder),
    RetainedReferenced,
    Removed,
}

impl RetentionDecision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RetainedPinnedByCase(_) => "retained_pinned_by_case",
            Self::RetainedReferenced => "retained_referenced",
            Self::Removed => "removed",
        }
    }
}

/// An exclusive retention transaction. Include indirect references (e.g.
/// inherited pages and receipts) and pins on containing revisions.
pub trait Retention {
    fn pin(&self, item: Item) -> Result<Option<Holder>>;
    fn referenced(&self, item: Item) -> Result<bool>;
    fn record_pinned(&mut self, item: Item, holder: Holder) -> Result<()>;
    fn delete(&mut self, item: Item) -> Result<()>;
}

/// Only superseded revisions are eligible. Any lookup failure preserves the item.
pub fn remove<T>(
    snapshot: &Snapshot<T>,
    guard: &mut impl Retention,
    item: Item,
) -> Result<RetentionDecision> {
    let revision = match item {
        Item::History(Key::Revision(r, _) | Key::Page(r, _) | Key::End(r)) => r,
        Item::Artifact { revision, .. } => revision,
    };
    if revision == 0 || revision >= snapshot.revision() {
        return Err(invalid("retention_revision"));
    }
    if let Some(holder) = guard.pin(item)? {
        guard.record_pinned(item, holder)?;
        Ok(RetentionDecision::RetainedPinnedByCase(holder))
    } else if guard.referenced(item)? {
        Ok(RetentionDecision::RetainedReferenced)
    } else {
        guard.delete(item)?;
        Ok(RetentionDecision::Removed)
    }
}
