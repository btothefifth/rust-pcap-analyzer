//! Pull consecutive sealed files. The publication watermark, rather than
//! notifications received by this process, grants credit to a recorder.
use super::{Catalog, Chain, Declaration, IndexConfig, Limits, J};
use pcap_evidence_core::{cli::usage, hex, Error, ErrorCode, Result};
use std::{
    io::{ErrorKind, Write},
    num::NonZeroU32,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

pub(super) struct Options {
    pub declaration: PathBuf,
    pub ledger: PathBuf,
    pub catalog: PathBuf,
    pub through: u32,
    pub queue: u32,
    pub polls: u32,
    pub interval_ms: u64,
}

#[derive(Default)]
struct Window {
    ready: u32,
    sealed: u32,
    oldest: Option<SystemTime>,
    unknown_time: bool,
}

fn inspect(spool: &Path, next: u32, end: u32) -> Result<Window> {
    let mut w = Window::default();
    for n in next..=end {
        let meta = match spool.join(format!("{n}.pcap")).metadata() {
            Ok(m) if m.is_file() => m,
            Ok(_) => return Err(usage("expected regular spool files")),
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        if n == next + w.ready {
            w.ready += 1;
        }
        w.sealed += 1;
        match meta.modified() {
            Ok(t) => w.oldest = Some(w.oldest.map_or(t, |old| old.min(t))),
            Err(_) => w.unknown_time = true,
        }
    }
    Ok(w)
}

impl Options {
    pub(super) fn run(
        self,
        spool: &Path,
        mut declaration: Declaration,
        config: IndexConfig,
        limits: Limits,
        batch: NonZeroU32,
    ) -> Result<()> {
        if !(1..=limits.max_members.min(16384)).contains(&self.through)
            || !(1..=16384).contains(&self.queue)
            || !(1..=100_000).contains(&self.polls)
            || !(1..=60_000).contains(&self.interval_ms)
        {
            return Err(usage("follow requires --through within the member limit, queue 1..16384, polls 1..100000, poll-ms 1..60000"));
        }
        let mut out = std::io::stdout().lock();
        let mut remaining = limits.max_projection_bytes;
        for poll in 1..=self.polls {
            if poll > 1 {
                let new = Declaration::read(&self.declaration)?;
                if new.header != declaration.header
                    || !new.members.starts_with(&declaration.members)
                {
                    return Err(Error::new(
                        ErrorCode::InvalidIndex,
                        0,
                        "declaration_changed",
                        "follow requires append-only declarations",
                    ));
                }
                declaration = new;
            }
            let declared = declaration.members.len() as u32;
            let chain = Chain::open(&self.ledger, declaration.clone(), config.clone())?;
            let db = Catalog::open(&self.catalog, &chain, limits.clone())?;
            let cursor = chain.snapshot()?;
            let prior = db.current()?.map(|pin| db.projection(pin)).transpose()?;
            if prior.as_ref().map_or(0, |m| m.cursor_sequence) != cursor.sequence() {
                db.recover_spool(spool)?;
            }
            let next = cursor.next_member();
            let end = self.through.min(declared).min(next + self.queue - 1);
            let available = inspect(spool, next, end)?;
            let take = available.ready.min(batch.get());
            let ingested = if take > 0 {
                db.ingest_through(spool, next + take - 1)?
            } else {
                0
            };
            let pin = db.current()?;
            let visible = pin.map(|p| db.projection(p)).transpose()?;
            let published = visible.as_ref().map_or(0, |m| m.entries.len() as u32);
            let after = chain.snapshot()?;
            let committed = after.next_member() - 1;
            let credit = self.through.min(published + self.queue);
            let pending = inspect(spool, published + 1, credit.min(declared))?;
            let age = if pending.unknown_time {
                None
            } else {
                pending
                    .oldest
                    .and_then(|t| t.elapsed().ok())
                    .map(|d| d.as_millis())
            };
            let state = if published >= self.through {
                "complete"
            } else if after.pending().is_some_and(|p| p.switch_pending) {
                "repair_pending"
            } else if committed > published {
                "publishing"
            } else if declared <= published {
                "waiting_for_declaration"
            } else if pending.ready == 0 {
                "waiting_for_file"
            } else {
                "draining"
            };
            let line = J::object([
                ("schema", "pcap-evidence.recorder-progress.v1".into()),
                ("poll", poll.into()),
                ("state", state.into()),
                ("through", self.through.into()),
                ("declared", declared.into()),
                ("ingested", ingested.into()),
                ("committed", committed.into()),
                ("published", published.into()),
                ("admit_through", credit.into()),
                ("window_sealed", pending.sealed.into()),
                ("window_ready", pending.ready.into()),
                ("oldest_pending_mtime_age_ms", J::opt_int(age)),
                ("visibility_sequence", J::opt_int(pin.map(|p| p.sequence))),
                (
                    "projection_manifest_sha256",
                    pin.map_or(J::Null, |p| hex::encode(&p.manifest).into()),
                ),
            ])
            .encode_bounded_line(remaining)?;
            remaining -= line.len();
            out.write_all(line.as_bytes())?;
            out.flush()?;
            if published >= self.through {
                return Ok(());
            }
            if poll < self.polls && (pending.ready == 0 || ingested == 0) {
                std::thread::sleep(Duration::from_millis(self.interval_ms));
            }
        }
        Err(Error::limit("recorder_polls"))
    }
}
