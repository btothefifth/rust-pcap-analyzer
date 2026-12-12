//! Immutable pages. Locating one page walks only revision roots, never a
//! prefix of the member history.
use super::*;
use codec::{begin, entries, open, read_entry, read_root, root, seal, END, PAGE, REVISION};

fn page(member: u32) -> u32 {
    member.div_ceil(PAGE_SIZE)
}

fn revision_record(
    header: Digest,
    revision: u64,
    first: u32,
    base: Option<Root>,
) -> (Vec<u8>, Digest) {
    let mut w = begin(REVISION, header);
    w.u64(revision);
    w.u32(first);
    if let Some(base) = base {
        root(&mut w, base);
    }
    seal(w)
}

pub(super) fn initial(header: Digest) -> Root {
    Root {
        revision: 1,
        digest: revision_record(header, 1, 1, None).1,
    }
}

pub(super) fn write_initial(store: &impl Store, header: Digest) -> Result<()> {
    let (bytes, digest) = revision_record(header, 1, 1, None);
    store.create(Key::Revision(1, digest), &bytes)
}

fn owner(store: &impl Store, header: Digest, mut root: Root, number: u32) -> Result<u64> {
    loop {
        let bytes = store.read(Key::Revision(root.revision, root.digest))?;
        let mut r = open(&bytes, REVISION, header, Some(root.digest))?;
        if r.u64()? != root.revision {
            return Err(invalid("history_revision"));
        }
        let first = r.u32()?;
        if first == 0 || (root.revision == 1 && first != 1) {
            return Err(invalid("history_first_page"));
        }
        let base = (root.revision != 1)
            .then(|| read_root(&mut r))
            .transpose()?;
        r.finish()?;
        if number >= first {
            return Ok(root.revision);
        }
        root = base
            .filter(|b| b.revision < root.revision)
            .ok_or_else(|| invalid("history_base"))?;
    }
}

struct Page {
    previous: Option<Link>,
    entries: Vec<Entry>,
}

fn read_page(
    store: &impl Store,
    header: Digest,
    root: Root,
    last: Link,
    number: u32,
    count: u32,
) -> Result<Page> {
    let revision = owner(store, header, root, number)?;
    let bytes = store.read(Key::Page(revision, number))?;
    let mut r = open(
        &bytes,
        PAGE,
        header,
        (number == last.number).then_some(last.digest),
    )?;
    if r.u64()? != revision || r.u32()? != number {
        return Err(invalid("history_page"));
    }
    let previous = if number > 1 {
        Some(Link {
            number: number - 1,
            digest: r.hash()?,
        })
    } else {
        None
    };
    if r.u32()? != count || !(1..=PAGE_SIZE).contains(&count) {
        return Err(invalid("history_page_size"));
    }
    let offset = (number - 1) * PAGE_SIZE;
    let entries = (1..=count)
        .map(|i| read_entry(&mut r, revision, offset + i))
        .collect::<Result<Vec<_>>>()?;
    r.finish()?;
    Ok(Page { previous, entries })
}

impl Branch {
    fn write_page(&self, store: &impl Store, header: Digest, items: &[Entry]) -> Result<Link> {
        let revision = self.root.revision;
        let number = self.last.map_or(1, |l| l.number + 1);
        let mut w = begin(PAGE, header);
        w.u64(revision);
        w.u32(number);
        if let Some(last) = self.last {
            w.hash(&last.digest);
        }
        entries(&mut w, items);
        let (bytes, digest) = seal(w);
        store.create(Key::Page(revision, number), &bytes)?;
        Ok(Link { number, digest })
    }

    pub(super) fn append(&mut self, store: &impl Store, header: Digest, item: Entry) -> Result<()> {
        self.next = self
            .next
            .checked_add(1)
            .ok_or_else(|| Error::limit("cursor_next"))?;
        if let Some(old) = self.head.replace(item) {
            if self.last.is_none_or(|l| l.number * PAGE_SIZE < old.member) {
                self.tail.push(old);
            }
        }
        if self.tail.len() == PAGE_SIZE as usize {
            self.last = Some(self.write_page(store, header, &self.tail)?);
            self.tail.clear();
        }
        Ok(())
    }

    fn get_page(&self, store: &impl Store, header: Digest, member: u32) -> Result<Page> {
        if member == 0 || member >= self.next {
            return Err(invalid("history_member"));
        }
        let number = page(member);
        if let Some(last) = self.last.filter(|l| number <= l.number) {
            return read_page(store, header, self.root, last, number, PAGE_SIZE);
        }
        let mut entries = self.tail.clone();
        entries.push(self.head.ok_or_else(|| invalid("history_member"))?);
        Ok(Page {
            previous: self.last,
            entries,
        })
    }

    pub(super) fn lookup(&self, store: &impl Store, header: Digest, member: u32) -> Result<Entry> {
        let p = self.get_page(store, header, member)?;
        Ok(p.entries[((member - 1) % PAGE_SIZE) as usize])
    }

    pub(super) fn fork(
        &self,
        store: &impl Store,
        header: Digest,
        first: u32,
        revision: u64,
    ) -> Result<Self> {
        let mut p = self.get_page(store, header, first)?;
        let index = ((first - 1) % PAGE_SIZE) as usize;
        if p.entries[index].status != Status::Gap {
            return Err(invalid("repair_expected_gap"));
        }
        p.entries.truncate(index);
        let head = if index == 0 && first > 1 {
            Some(self.lookup(store, header, first - 1)?)
        } else {
            p.entries.pop()
        };
        let (bytes, digest) = revision_record(header, revision, page(first), Some(self.root));
        store.create(Key::Revision(revision, digest), &bytes)?;
        Ok(Self {
            root: Root { revision, digest },
            next: first,
            head,
            tail: p.entries,
            last: p.previous,
        })
    }

    pub(super) fn finish(&self, store: &impl Store, header: Digest) -> Result<()> {
        let mut items = self.tail.clone();
        let head = self.head.ok_or_else(|| invalid("history_member"))?;
        items.push(head);
        let last = self.write_page(store, header, &items)?;
        let mut w = begin(END, header);
        root(&mut w, self.root);
        w.u32(head.member);
        w.u32(last.number);
        w.hash(&last.digest);
        store.create(Key::End(self.root.revision), &seal(w).0)
    }
}

/// Resolve a known superseded revision without access to a live cursor.
/// Discover committed revisions through a snapshot, never by listing objects.
pub fn historical(store: &impl Store, header: Digest, revision: u64, member: u32) -> Result<Entry> {
    let bytes = store.read(Key::End(revision))?;
    let mut r = open(&bytes, END, header, None)?;
    let root = read_root(&mut r)?;
    let end = r.u32()?;
    let last = Link {
        number: r.u32()?,
        digest: r.hash()?,
    };
    r.finish()?;
    if root.revision != revision || member == 0 || member > end || last.number != page(end) {
        return Err(invalid("history_end"));
    }
    let number = page(member);
    let count = if number == last.number {
        (end - 1) % PAGE_SIZE + 1
    } else {
        PAGE_SIZE
    };
    let p = read_page(store, header, root, last, number, count)?;
    Ok(p.entries[((member - 1) % PAGE_SIZE) as usize])
}

/// Complete, ordered inputs of one committed revision. The first
/// `last_page.number * PAGE_SIZE` members are sealed history, followed by
/// the cursor tail and the current head. No pending entries are included.
pub struct History {
    pub last_page: Option<(u32, Digest)>,
    pub entries: Vec<Entry>,
}

impl<T> Snapshot<T> {
    pub(crate) fn history(&self, store: &impl Store, max_members: u32) -> Result<History> {
        let branch = &self.state.current;
        let count = branch.next - 1;
        if count > max_members {
            return Err(Error::limit("projection_members"));
        }
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(count as usize)
            .map_err(|_| Error::limit("projection_members"))?;
        entries.extend(branch.head);
        entries.extend(branch.tail.iter().rev().copied());
        let mut page = branch.last;
        while let Some(last) = page {
            let p = read_page(
                store,
                self.state.header,
                branch.root,
                last,
                last.number,
                PAGE_SIZE,
            )?;
            entries.extend(p.entries.into_iter().rev());
            page = p.previous;
        }
        entries.reverse();
        if entries.len() != count as usize
            || entries
                .iter()
                .enumerate()
                .any(|(i, e)| e.member as usize != i + 1)
        {
            return Err(invalid("history_member"));
        }
        Ok(History {
            last_page: branch.last.map(|p| (p.number, p.digest)),
            entries,
        })
    }
}
