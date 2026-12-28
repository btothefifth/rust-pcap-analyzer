//! Declared rotations, member checkpoints and committed revisions.
mod checkpoint;
pub mod cursor;
pub mod declaration;
mod store;
#[cfg(test)]
mod tests;

use crate::build::{
    create_durable,
    member::{Carry, Rotation, Stage},
};
use crate::{range::RangeIndex, Error, ErrorCode, IndexConfig, Result};
pub use checkpoint::{BINDING, CHECKPOINT};
use cursor::{Entry, Snapshot, Status};
use declaration::{Declaration, Member};
use pcap_evidence_core::{hex, publish, sealed};
use std::path::{Path, PathBuf};
pub use store::{Local, Token};

pub(crate) type Digest = [u8; 32];
pub(crate) fn bad(field: &'static str) -> Error {
    Error::new(
        ErrorCode::InvalidIndex,
        0,
        field,
        "inconsistent capture chain",
    )
}

/// The local implementation keeps sealed member directories separate from
/// cursor state. A directory name alone is never evidence of commitment.
pub struct Chain {
    root: PathBuf,
    declaration: Declaration,
    prefixes: Vec<Digest>,
    header: Digest,
    profile: IndexConfig,
    store: Local,
}

/// Durable boundaries exposed for crash-recovery tests.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Indexed,
    Checkpoint,
    Receipt,
    Prepared,
    Reused,
    Committed,
}

struct Generated {
    stage: Stage,
    entry: Entry,
    state: Carry,
    source: Option<(u64, Digest)>,
}

/// A worker's original cursor snapshot and the files it prepared.
/// Committing this after any other update loses the compare-and-swap.
pub struct Worker<'a> {
    chain: &'a Chain,
    view: Snapshot<Token>,
    prepared: cursor::Prepared,
}

impl Worker<'_> {
    pub fn entry(&self) -> Entry {
        self.prepared.entry
    }
    /// Sealed output for a staging consumer. It is outside committed history
    /// until this worker wins its cursor comparison.
    pub fn prepared_directory(&self) -> Result<PathBuf> {
        self.chain
            .restore(self.prepared.entry, self.prepared.predecessor, true)?;
        Ok(self.chain.path(self.prepared.entry))
    }

    pub fn commit(self) -> Result<bool> {
        self.chain
            .restore(self.prepared.entry, self.prepared.predecessor, true)?;
        self.view.commit(&self.chain.store, self.prepared)
    }
}

/// Returned only after resolving a receipt in committed history.
#[derive(Debug)]
pub struct Committed {
    pub entry: Entry,
    pub directory: PathBuf,
}

/// One committed revision as visible at a fixed cursor generation. A pending
/// repair and all later commits stay invisible for this reader's lifetime.
pub struct Pinned<'a> {
    chain: &'a Chain,
    view: Snapshot<Token>,
    revision: u64,
    members: u32,
}

impl Pinned<'_> {
    pub fn sequence(&self) -> u64 {
        self.view.sequence()
    }

    /// The active history at this exact cursor generation. Projection writers
    /// can pin the page frontier and copy the unsealed entries before a repair.
    pub fn active_history(&self, max_members: u32) -> Result<cursor::History> {
        if self.revision != self.view.revision() {
            return Err(bad("cursor_revision"));
        }
        self.view.history(&self.chain.store, max_members)
    }

    pub fn members(&self) -> u32 {
        self.members
    }

    pub fn resolve(&self, n: u32) -> Result<Committed> {
        self.chain.resolve_in(&self.view, self.revision, n)
    }

    /// Whether this member was declared missing. Nothing of it is opened.
    pub fn is_gap(&self, n: u32) -> Result<bool> {
        let entry = self.view.lookup(&self.chain.store, self.revision, n)?;
        Ok(entry.status == Status::Gap)
    }

    /// Resolve the member and check its range index during artifact verification.
    /// A declared gap has no range index.
    pub fn resolve_with_ranges(
        &self,
        n: u32,
        max_metadata: usize,
    ) -> Result<(Committed, Option<RangeIndex>)> {
        let chain = self.chain;
        let entry = self.view.lookup(&chain.store, self.revision, n)?;
        let directory = chain.path(entry);
        let previous = chain.previous(&self.view, self.revision, n)?;
        let context = chain.ctx(entry.member, entry.revision, previous)?;
        let index = context.open_ranges(&directory, entry, max_metadata)?;
        Ok((Committed { entry, directory }, index))
    }
}

impl Chain {
    /// Pin an existing committed generation. Find a superseded revision's last
    /// visible head by binary search through immutable local cursor generations.
    pub fn pin(&self, revision: u64, sequence: Option<u64>) -> Result<Pinned<'_>> {
        let load = |n| {
            let view = cursor::load(&self.store.at(n), self.header)?;
            if view.sequence() != n {
                return Err(bad("cursor_sequence"));
            }
            Ok(view)
        };
        let mut view = self.snapshot()?;
        if let Some(n) = sequence {
            if n == 0 || n > view.sequence() {
                return Err(bad("cursor_sequence"));
            }
            view = load(n)?;
        }
        if revision == 0 || revision > view.revision() {
            return Err(bad("cursor_revision"));
        }
        let members = if revision == view.revision() {
            view.next_member() - 1
        } else {
            let (mut low, mut high) = (0, view.sequence());
            while high - low > 1 {
                let mid = low + (high - low) / 2;
                if load(mid)?.revision() <= revision {
                    low = mid;
                } else {
                    high = mid;
                }
            }
            let last = load(low)?;
            if last.revision() != revision {
                return Err(bad("cursor_revision"));
            }
            last.next_member() - 1
        };
        Ok(Pinned {
            chain: self,
            view,
            revision,
            members,
        })
    }

    /// The declared point and each member's object replace the corresponding
    /// single-capture options. All remaining profile settings apply unchanged.
    pub fn open(root: &Path, declaration: Declaration, config: IndexConfig) -> Result<Self> {
        Self::open_at(root, declaration, config, None)
    }

    /// Open the chain as it was at one cursor sequence. Everything committed
    /// later stays invisible, and the declaration may end at that head. So a
    /// reader keeps working while the same ledger grows. It cannot commit.
    pub fn open_at(
        root: &Path,
        declaration: Declaration,
        config: IndexConfig,
        sequence: Option<u64>,
    ) -> Result<Self> {
        let mut chain = Self::new(root, declaration, config)?;
        if let Some(n) = sequence {
            if n == 0 || n > chain.snapshot()?.sequence() {
                return Err(bad("cursor_sequence"));
            }
            chain.store = chain.store.at(n);
        }
        let view = chain.snapshot()?;
        if sequence.is_some_and(|n| n != view.sequence()) {
            return Err(bad("cursor_sequence"));
        }
        chain.check_head(&view)?;
        Ok(chain)
    }

    /// Start with member one even if the last checkpoint is damaged. Never
    /// accept a misspelled or empty root as a verified empty chain.
    pub fn audit(
        root: &Path,
        declaration: Declaration,
        config: IndexConfig,
        locate: impl FnMut(&Member) -> Result<PathBuf>,
    ) -> Result<u32> {
        let chain = Self::new(root, declaration, config)?;
        let count = chain.verify(locate)?;
        if count == 0 {
            return Err(bad("chain_empty"));
        }
        Ok(count)
    }

    fn new(root: &Path, declaration: Declaration, mut config: IndexConfig) -> Result<Self> {
        declaration.validate()?;
        let header = declaration.header.digest()?;
        config.capture_point = Some(declaration.header.capture_point.clone());
        config.object = declaration
            .members
            .first()
            .ok_or_else(|| bad("chain_empty"))?
            .object
            .clone();
        config.validate()?;
        let mut prefixes = Vec::new();
        let mut digest = header;
        for m in &declaration.members {
            digest = sealed::digest(&[b"capture-chain-prefix.v1\0", &digest, &m.digest()?]);
            prefixes.push(digest);
        }
        let store = Local::new(
            root,
            &declaration.header.capture_point,
            declaration.header.epoch,
        )?;
        Ok(Self {
            root: root.to_owned(),
            declaration,
            prefixes,
            header,
            profile: config,
            store,
        })
    }

    // A handle can predate another worker's commit. Recheck the cumulative
    // declaration and profile of the active branch before forking or switching.
    fn check_head(&self, view: &Snapshot<Token>) -> Result<()> {
        if let Some(head) = view.head() {
            let previous = self.previous(view, view.revision(), head.member)?;
            self.restore(head, previous, false).map_err(|mut e| {
                e.offset = head.member as u64;
                e
            })?;
        }
        Ok(())
    }

    pub fn snapshot(&self) -> Result<Snapshot<Token>> {
        cursor::load(&self.store, self.header)
    }
    pub fn declaration(&self) -> &Declaration {
        &self.declaration
    }
    fn member(&self, n: u32) -> Result<&Member> {
        self.declaration
            .members
            .get(n.wrapping_sub(1) as usize)
            .ok_or_else(|| bad("checkpoint_declaration_mismatch"))
    }

    fn ctx(
        &self,
        n: u32,
        revision: u64,
        predecessor: Option<Digest>,
    ) -> Result<checkpoint::Context<'_>> {
        let member = self.member(n)?;
        Ok(checkpoint::Context {
            header: &self.declaration.header,
            member,
            declaration: self.prefixes[(n - 1) as usize],
            revision,
            predecessor,
            config: &self.profile,
        })
    }
    fn path(&self, entry: Entry) -> PathBuf {
        self.root.join("prepared").join(hex::encode(&entry.receipt))
    }
    fn restore(
        &self,
        entry: Entry,
        previous: Option<Digest>,
        verify_outputs: bool,
    ) -> Result<Carry> {
        self.ctx(entry.member, entry.revision, previous)?.restore(
            &self.path(entry),
            entry,
            verify_outputs,
        )
    }

    fn previous(&self, view: &Snapshot<Token>, revision: u64, n: u32) -> Result<Option<Digest>> {
        if n == 1 {
            return Ok(None);
        }
        let entry = if view.pending().is_some_and(|p| p.revision == revision) {
            view.pending_lookup(&self.store, n - 1)?
        } else {
            view.lookup(&self.store, revision, n - 1)?
        };
        Ok(Some(entry.checkpoint))
    }

    /// Resolve only through the requested committed revision.
    pub fn resolve(&self, revision: u64, n: u32) -> Result<Committed> {
        self.resolve_in(&self.snapshot()?, revision, n)
    }

    fn resolve_in(&self, view: &Snapshot<Token>, revision: u64, n: u32) -> Result<Committed> {
        let entry = view.lookup(&self.store, revision, n)?;
        self.restore(entry, self.previous(view, revision, n)?, true)?;
        Ok(Committed {
            entry,
            directory: self.path(entry),
        })
    }

    /// Normal ingestion. The caller supplies only the scheduled source. An
    /// out-of-order notification cannot advance the cursor past a missing file.
    pub fn prepare(&self, n: u32, path: &Path) -> Result<Worker<'_>> {
        self.prepare_next(self.snapshot()?, n, Some(path), false, &mut |_| {})
    }

    /// Commit a missing position only after the configured wait has elapsed.
    pub fn prepare_gap(&self, n: u32, waited: u64, limit: u64) -> Result<Worker<'_>> {
        if waited < limit {
            return Err(bad("chain_waiting"));
        }
        self.prepare_next(self.snapshot()?, n, None, false, &mut |_| {})
    }

    #[doc(hidden)]
    pub fn ingest_with_hook(
        &self,
        n: u32,
        path: &Path,
        hook: &mut dyn FnMut(Step),
    ) -> Result<bool> {
        let worker = self.prepare_next(self.snapshot()?, n, Some(path), false, hook)?;
        let committed = worker.commit()?;
        if committed {
            hook(Step::Committed);
        }
        Ok(committed)
    }

    fn prepare_next(
        &self,
        view: Snapshot<Token>,
        n: u32,
        path: Option<&Path>,
        repair: bool,
        hook: &mut dyn FnMut(Step),
    ) -> Result<Worker<'_>> {
        let (revision, next, head) = if repair {
            let p = view.pending().ok_or_else(|| bad("repair_missing"))?;
            (p.revision, p.next_member, p.head)
        } else {
            (view.revision(), view.next_member(), view.head())
        };
        if next != n {
            return Err(bad("chain_out_of_order"));
        }
        let predecessor = head.map(|e| e.checkpoint);
        let state = match head {
            Some(e) => self.restore(e, self.previous(&view, revision, e.member)?, false)?,
            None => Carry::new(&self.profile),
        };
        let context = self.ctx(n, revision, predecessor)?;
        let run = context.run(path.is_none())?;
        let ready = self.root.join("ready");
        let marker = ready.join(hex::encode(&run));
        let kept = if marker.try_exists()? {
            let bytes = publish::read_bounded(&marker, 64)?;
            let entry = Entry {
                revision,
                member: n,
                status: if path.is_some() {
                    Status::Committed
                } else {
                    Status::Gap
                },
                receipt: bytes
                    .get(..32)
                    .and_then(|d| d.try_into().ok())
                    .ok_or_else(|| bad("prepared_marker"))?,
                checkpoint: bytes
                    .get(32..)
                    .and_then(|d| d.try_into().ok())
                    .ok_or_else(|| bad("prepared_marker"))?,
            };
            match context.restore(&self.path(entry), entry, true) {
                Ok(_) => Some(entry),
                // An earlier program wrote a state that nobody can go on from. It was never
                // committed, so make the member anew.
                Err(e) if e.code == ErrorCode::Invariant => {
                    std::fs::remove_file(&marker)?;
                    None
                }
                Err(e) => return Err(e),
            }
        } else {
            None
        };
        let entry = if let Some(entry) = kept {
            // The receipt survived a crash before cursor publication. Verify the source binding
            // as well, without another packet walk.
            if let Some(source) = path {
                let config = context.config();
                let (len, digest) = crate::build::hash_source(source, config.max_source_bytes)?;
                crate::build::check_binding(&self.root, &config, len, &digest)?;
                context.check_source(&self.path(entry), digest)?;
            }
            hook(Step::Reused);
            entry
        } else {
            let Generated {
                stage,
                entry,
                source,
                ..
            } = self.generate(&context, state, path, hook)?;
            if let Some((bytes, digest)) = source {
                let config = context.config();
                if repair {
                    let old = view.lookup(&self.store, view.revision(), n)?;
                    if old.status == Status::Committed {
                        self.restore(old, self.previous(&view, view.revision(), n)?, false)?;
                        context.check_source(&self.path(old), digest)?;
                        crate::build::check_binding(&self.root, &config, bytes, &digest)?;
                    }
                }
                stage.bind(&self.root, &config, bytes, &digest)?;
            }
            let destination = self.path(entry);
            let parent = self.root.join("prepared");
            create_durable(&parent)?;
            match std::fs::rename(&stage.dir, &destination) {
                Ok(()) => {}
                Err(_) if destination.is_dir() => {
                    context.restore(&destination, entry, true)?;
                }
                Err(e) => return Err(e.into()),
            }
            publish::sync_directory(&parent)?;
            create_durable(&ready)?;
            let record = [entry.receipt, entry.checkpoint].concat();
            match publish::write_new(&marker, &record) {
                Ok(_) => {}
                Err(e)
                    if e.code == ErrorCode::OutputExists
                        && publish::read_bounded(&marker, 64)? == record => {}
                Err(e) => return Err(e),
            }
            entry
        };
        publish::sync_directory(&ready)?;
        hook(Step::Prepared);
        Ok(Worker {
            chain: self,
            view,
            prepared: cursor::Prepared {
                header: self.header,
                revision,
                predecessor,
                entry,
            },
        })
    }

    fn generate(
        &self,
        context: &checkpoint::Context<'_>,
        state: Carry,
        path: Option<&Path>,
        hook: &mut dyn FnMut(Step),
    ) -> Result<Generated> {
        let config = context.config();
        config.validate()?;
        let stage = Stage::new(&self.root)?;
        let mut rotation = Rotation {
            header: context.header,
            member: context.member,
            state,
            run: context.run(path.is_none())?,
            used: 0,
            observed_time: false,
            clock_boundary: false,
        };
        let source = if let Some(path) = path {
            Some(stage.index(&config, path, &mut rotation)?)
        } else {
            stage.gap(&config, &mut rotation)?;
            None
        };
        hook(Step::Indexed);
        let entry = context.save(
            &stage.dir,
            &rotation.state,
            source.map(|(_, digest)| digest),
            rotation.clock_boundary,
            rotation.used,
            hook,
        )?;
        Ok(Generated {
            stage,
            entry,
            state: rotation.state,
            source,
        })
    }

    /// Re-read source members in order, regenerating the checkpoint chain
    /// from scratch. The offset of an audit error names the first divergence.
    pub fn verify(&self, mut locate: impl FnMut(&Member) -> Result<PathBuf>) -> Result<u32> {
        let view = self.snapshot()?;
        let mut state = Carry::new(&self.profile);
        let mut predecessor = None;
        for n in 1..view.next_member() {
            let result = (|| {
                let expected = view.lookup(&self.store, view.revision(), n)?;
                let context = self.ctx(n, expected.revision, predecessor)?;
                let source = match expected.status {
                    Status::Gap => None,
                    Status::Committed => Some(locate(context.member)?),
                };
                let Generated {
                    entry,
                    state: next,
                    source,
                    ..
                } = self.generate(&context, state, source.as_deref(), &mut |_| {})?;
                if let Some((len, digest)) = source {
                    crate::build::check_binding(&self.root, &context.config(), len, &digest)?;
                }
                if entry != expected {
                    return Err(bad("chain_divergence"));
                }
                self.restore(entry, predecessor, true)?;
                predecessor = Some(entry.checkpoint);
                Ok(next)
            })();
            state = result.map_err(|mut e: Error| {
                e.offset = n as u64;
                e
            })?;
        }
        Ok(view.next_member() - 1)
    }
}

/// Result of resuming a late-member repair. Outside the repair horizon the
/// member goes to an independent single-capture run and leaves the epoch alone.
#[derive(Debug)]
pub enum RepairResult {
    Switched(u64),
    LateMemberOutsideHorizon(crate::Built),
    Contended,
}

impl Chain {
    /// A delivery wakes this scheduler, regardless of which object triggered
    /// it. Stop at the first absent source or lost compare-and-swap. Advancing
    /// past an absent object always requires an explicit wait decision.
    pub fn ingest_available(
        &self,
        mut locate: impl FnMut(&Member) -> Result<Option<PathBuf>>,
    ) -> Result<u32> {
        let mut indexed = 0;
        loop {
            let view = self.snapshot()?;
            if view.pending().is_some_and(|p| p.switch_pending) {
                break;
            }
            let Some(m) = self
                .declaration
                .members
                .get((view.next_member() - 1) as usize)
            else {
                break;
            };
            let Some(path) = locate(m)? else { break };
            if !self.prepare(m.sequence, &path)?.commit()? {
                break;
            }
            indexed += 1;
        }
        Ok(indexed)
    }

    /// Re-run from a committed gap. After interruption the pending branch
    /// tells the next invocation where to resume. A missing source that was
    /// previously committed is an error, never an implicit gap.
    pub fn repair(
        &self,
        n: u32,
        limits: cursor::RepairLimits,
        mut locate: impl FnMut(&Member) -> Result<Option<PathBuf>>,
    ) -> Result<RepairResult> {
        let initial = self.snapshot()?;
        self.check_head(&initial)?;
        if initial.pending().is_some_and(|p| p.first != n) {
            return Err(bad("repair_member"));
        }
        if initial.pending().is_none() {
            match initial.begin_repair(&self.store, n, limits)? {
                cursor::Start::Contended => return Ok(RepairResult::Contended),
                cursor::Start::LateMemberOutsideHorizon => {
                    let member = self.member(n)?;
                    let mut config = self.profile.clone();
                    config.object = member.object.clone();
                    let source = locate(member)?.ok_or_else(|| bad("member_gone"))?;
                    let mut standalone = self.declaration.header.clone();
                    standalone.epoch = sealed::digest(&[
                        b"late_member_outside_horizon\0",
                        &self.header,
                        &member.digest()?,
                    ]);
                    config.capture_point = Some(hex::encode(&standalone.epoch));
                    let built = crate::build::build_expected(
                        &source,
                        &self.root,
                        &config,
                        &mut |_| Ok(()),
                        member.expected_sha256,
                    )?;
                    return Ok(RepairResult::LateMemberOutsideHorizon(built));
                }
                cursor::Start::Pending => {}
            }
        }
        let mut validated = initial.head();
        loop {
            let view = self.snapshot()?;
            let p = view.pending().ok_or_else(|| bad("repair_missing"))?;
            if view.head() != validated {
                if let Err(e) = self.check_head(&view) {
                    view.fail(&self.store, cursor::Failure::IndexingFailed)?;
                    return Err(e);
                }
                validated = view.head();
            }
            if view.needs_fence() {
                if !cursor::fence(&self.store, self.header, p.revision)? {
                    return Err(bad("fence_contention"));
                }
                continue;
            }
            if p.next_member == view.next_member() {
                return Ok(if view.switch(&self.store)? {
                    RepairResult::Switched(p.revision)
                } else {
                    RepairResult::Contended
                });
            }
            let mut reason = cursor::Failure::IndexingFailed;
            let mut prepare = || {
                let m = self.member(p.next_member)?;
                let old = view.lookup(&self.store, view.revision(), m.sequence)?;
                let path = if old.status == Status::Gap && m.sequence != n {
                    None
                } else {
                    Some(locate(m)?.ok_or_else(|| {
                        reason = cursor::Failure::MemberGone;
                        bad("member_gone")
                    })?)
                };
                self.prepare_next(view.clone(), m.sequence, path.as_deref(), true, &mut |_| {})
            };
            match prepare().and_then(Worker::commit) {
                Ok(true) => {}
                Ok(false) => return Ok(RepairResult::Contended),
                Err(e) => {
                    if !view.fail(&self.store, reason)? {
                        return Ok(RepairResult::Contended);
                    }
                    return Err(e);
                }
            }
        }
    }
}
