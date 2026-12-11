//! The cursor is the only commit point. Store instances are scoped to one
//! capture point and epoch. Workers supply already verified receipt bindings.
mod codec;
mod history;
mod projection;
mod repair;
mod retention;
#[cfg(test)]
mod tests;

use crate::{Error, ErrorCode, Result};
pub use history::{historical, History};
pub use repair::{fence, Failure, Outcome, Pending, RepairLimits, Start};
pub use retention::{remove, Holder, Item, Retention, RetentionDecision};

type Digest = [u8; 32];
/// A page spans these many members, starting at member 1.
pub const PAGE_SIZE: u32 = 64;
/// Adapters must bound reads before allocation, including for corrupt records.
pub const MAX_RECORD_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Key {
    /// Two competing repair proposals may share a revision number before
    /// either one wins the cursor swap. Only the winning digest is reachable.
    Revision(u64, Digest),
    Page(u64, u32),
    End(u64),
}

/// Storage for one epoch. Reads and conditional writes must be linearizable.
/// Tokens are opaque. Every accepted replacement gets a fresh token.
pub trait Store {
    type Token;
    fn read_cursor(&self) -> Result<Option<(Self::Token, Vec<u8>)>>;
    /// None means create if absent. False means a lost race, with no write.
    fn compare_and_swap(&self, expected: Option<&Self::Token>, bytes: &[u8]) -> Result<bool>;
    fn read(&self, key: Key) -> Result<Vec<u8>>;
    /// Create only. Verify an existing object byte for byte, failing on conflict.
    fn create(&self, key: Key, bytes: &[u8]) -> Result<()>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Committed,
    /// Member absent when the wait horizon expired.
    Gap,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Entry {
    /// Producer revision. A later revision can inherit an earlier receipt.
    pub revision: u64,
    pub member: u32,
    pub status: Status,
    /// Receipt digest, or the gap record digest for a missing member.
    pub receipt: Digest,
    pub checkpoint: Digest,
}

/// Values from a sealed receipt or gap record, checked by the preparing worker.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Prepared {
    pub header: Digest,
    pub revision: u64,
    pub predecessor: Option<Digest>,
    pub entry: Entry,
}

#[derive(Clone, Copy)]
struct Root {
    revision: u64,
    digest: Digest,
}

#[derive(Clone, Copy)]
struct Link {
    number: u32,
    digest: Digest,
}

#[derive(Clone)]
struct Branch {
    root: Root,
    next: u32,
    head: Option<Entry>,
    tail: Vec<Entry>,
    last: Option<Link>,
}

#[derive(Clone)]
struct State {
    header: Digest,
    sequence: u64,
    current: Branch,
    repair: Option<repair::Repair>,
    outcome: Option<Outcome>,
}

/// One consistent view. Reload after each CAS (including a lost race).
#[derive(Clone)]
pub struct Snapshot<T> {
    token: Option<T>,
    state: State,
}

fn invalid(field: &'static str) -> Error {
    Error::new(
        ErrorCode::InvalidIndex,
        0,
        field,
        "invalid chain state or transition",
    )
}

/// An empty store schedules revision 1, member 1. The first commit binds the
/// header. An existing epoch can never be reopened under a changed header.
pub fn load<S: Store>(store: &S, header: Digest) -> Result<Snapshot<S::Token>> {
    match store.read_cursor()? {
        Some((token, bytes)) => Ok(Snapshot {
            token: Some(token),
            state: codec::decode(&bytes, header)?,
        }),
        None => Ok(Snapshot {
            token: None,
            state: State {
                header,
                sequence: 0,
                current: Branch {
                    root: history::initial(header),
                    next: 1,
                    head: None,
                    tail: Vec::new(),
                    last: None,
                },
                repair: None,
                outcome: None,
            },
        }),
    }
}

impl<T> Snapshot<T> {
    pub fn revision(&self) -> u64 {
        self.state.current.root.revision
    }

    pub fn next_member(&self) -> u32 {
        self.state.current.next
    }

    pub fn head(&self) -> Option<Entry> {
        self.state.current.head
    }

    pub fn sequence(&self) -> u64 {
        self.state.sequence
    }

    fn replace(&self, store: &impl Store<Token = T>, mut next: State) -> Result<bool> {
        next.sequence = self
            .sequence()
            .checked_add(1)
            .ok_or_else(|| Error::limit("cursor_sequence"))?;
        store.compare_and_swap(self.token.as_ref(), &codec::encode(&next)?)
    }

    /// Commit only to the receipt's scheduled branch and predecessor. A
    /// repeated call using the original snapshot loses CAS. Re-preparing an
    /// already committed member against a fresh snapshot fails validation.
    pub fn commit(&self, store: &impl Store<Token = T>, prepared: Prepared) -> Result<bool> {
        let mut next = self.state.clone();
        if prepared.header != next.header || prepared.entry.revision != prepared.revision {
            return Err(invalid("cursor_declaration_mismatch"));
        }
        let branch = if prepared.revision == self.revision() {
            if self.pending().is_some_and(|p| p.switch_pending) {
                return Err(invalid("switch_pending"));
            }
            &mut next.current
        } else {
            let repair = next
                .repair
                .as_mut()
                .filter(|r| r.branch.root.revision == prepared.revision)
                .ok_or_else(|| invalid("cursor_revision"))?;
            if self.needs_fence() || repair.branch.next >= next.current.next {
                return Err(invalid("repair_fence"));
            }
            if repair.branch.next == repair.first && prepared.entry.status != Status::Committed {
                return Err(invalid("repair_late_member"));
            }
            &mut repair.branch
        };
        if prepared.entry.member != branch.next
            || prepared.predecessor != branch.head.map(|e| e.checkpoint)
        {
            return Err(invalid("cursor_predecessor"));
        }
        if self.token.is_none() {
            history::write_initial(store, next.header)?;
        }
        branch.append(store, next.header, prepared.entry)?;
        if let Some(p) = &mut next.repair {
            // Once due, racing ingestion cannot push the repair back out of the drain.
            p.fence_due |= p.branch.next > p.target || next.current.next - p.branch.next <= p.drain;
        }
        self.replace(store, next)
    }

    /// Pending and merely prepared receipts are never visible to readers.
    pub fn lookup(&self, store: &impl Store, revision: u64, member: u32) -> Result<Entry> {
        if revision == self.revision() {
            self.state.current.lookup(store, self.state.header, member)
        } else if revision > 0 && revision < self.revision() {
            historical(store, self.state.header, revision, member)
        } else {
            Err(invalid("cursor_revision"))
        }
    }
}
