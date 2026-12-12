//! Repair has a fixed catch-up target followed by a fenced drain. A failed
//! repair consumes its revision number so its prepared objects stay isolated.
use super::*;

#[derive(Clone, Copy, Debug)]
pub struct RepairLimits {
    /// Number of most recent member positions eligible for repair. Zero disables it.
    pub horizon_members: u32,
    pub drain_members: u32,
    pub switch_attempts: u32,
}

impl Default for RepairLimits {
    fn default() -> Self {
        Self {
            horizon_members: 1024,
            drain_members: 8,
            switch_attempts: 4,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Start {
    Pending,
    Contended,
    /// Schedule a standalone epoch with reason late_member_outside_horizon.
    LateMemberOutsideHorizon,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    FenceContention,
    MemberGone,
    IndexingFailed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Switched {
        revision: u64,
        before_fence: u32,
        lag: u32,
        failed_swaps: u32,
    },
    RepairFailed {
        revision: u64,
        reason: Failure,
        failed_swaps: u32,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Pending {
    pub first: u32,
    pub revision: u64,
    pub next_member: u32,
    pub head: Option<Entry>,
    pub target: u32,
    pub switch_pending: bool,
}

#[derive(Clone)]
pub(super) struct Repair {
    pub branch: Branch,
    pub first: u32,
    pub target: u32,
    pub drain: u32,
    pub fence_due: bool,
    pub attempts: u32,
    pub lag: Option<u32>,
    pub failed_swaps: u32,
}

impl Repair {
    pub(super) fn validate(&self, current: &Branch) -> Result<()> {
        let next = self.branch.next;
        if self.first == 0
            || self.first > self.target
            || self.target >= current.next
            || self.first > next
            || next > current.next
            || self.branch.root.revision <= current.root.revision
            || self.failed_swaps >= self.attempts
            || (!self.fence_due
                && (self.lag.is_some() || next > self.target || current.next - next <= self.drain))
            || (self.fence_due && self.target.saturating_add(1).saturating_sub(next) > self.drain)
            || (next > self.first
                && self
                    .branch
                    .head
                    .is_none_or(|h| h.revision != self.branch.root.revision))
        {
            return Err(invalid("repair_state"));
        }
        match self.lag {
            None if next > self.target + 1 || self.failed_swaps != 0 => {
                Err(invalid("repair_target"))
            }
            Some(lag)
                if lag > current.next - self.first
                    || lag < current.next - next
                    || current.next - lag > self.target + 1 =>
            {
                Err(invalid("repair_lag"))
            }
            _ => Ok(()),
        }
    }
}

impl<T> Snapshot<T> {
    pub fn pending(&self) -> Option<Pending> {
        self.state.repair.as_ref().map(|p| Pending {
            first: p.first,
            revision: p.branch.root.revision,
            next_member: p.branch.next,
            head: p.branch.head,
            target: p.target,
            switch_pending: p.lag.is_some(),
        })
    }

    pub(crate) fn pending_lookup(&self, store: &impl Store, member: u32) -> Result<Entry> {
        let p = self
            .state
            .repair
            .as_ref()
            .ok_or_else(|| invalid("repair_missing"))?;
        p.branch.lookup(store, self.state.header, member)
    }

    pub fn outcome(&self) -> Option<Outcome> {
        self.state.outcome
    }

    /// Schedule a late member only if the authoritative revision records a gap.
    pub fn begin_repair(
        &self,
        store: &impl Store<Token = T>,
        member: u32,
        limits: RepairLimits,
    ) -> Result<Start> {
        if self.state.repair.is_some() || limits.switch_attempts == 0 {
            return Err(invalid("repair_start"));
        }
        let mut next = self.state.clone();
        if member == 0 || member >= self.next_member() {
            return Err(invalid("history_member"));
        }
        if self.next_member() - member > limits.horizon_members {
            if self.lookup(store, self.revision(), member)?.status != Status::Gap {
                return Err(invalid("repair_expected_gap"));
            }
            return Ok(Start::LateMemberOutsideHorizon);
        }
        let previous = match next.outcome {
            Some(Outcome::RepairFailed { revision, .. }) => revision,
            _ => self.revision(),
        };
        let revision = previous
            .checked_add(1)
            .ok_or_else(|| Error::limit("repair_revision"))?;
        next.repair = Some(Repair {
            branch: next.current.fork(store, next.header, member, revision)?,
            first: member,
            target: self.next_member() - 1,
            drain: limits.drain_members,
            fence_due: self.next_member() - member <= limits.drain_members,
            attempts: limits.switch_attempts,
            lag: None,
            failed_swaps: 0,
        });
        Ok(if self.replace(store, next)? {
            Start::Pending
        } else {
            Start::Contended
        })
    }

    /// Once true, index no further repair members until the fence succeeds.
    pub fn needs_fence(&self) -> bool {
        self.state
            .repair
            .as_ref()
            .is_some_and(|p| p.lag.is_none() && p.fence_due)
    }

    /// Abandon a repair, releasing the fence in the same cursor swap.
    /// Once caught up under the fence, only finalization is permitted.
    pub fn fail(&self, store: &impl Store<Token = T>, reason: Failure) -> Result<bool> {
        let mut next = self.state.clone();
        let p = next
            .repair
            .take()
            .ok_or_else(|| invalid("repair_missing"))?;
        if (reason == Failure::FenceContention && !self.needs_fence())
            || (p.lag.is_some() && p.branch.next == self.next_member())
        {
            return Err(invalid("repair_failure"));
        }
        next.outcome = Some(Outcome::RepairFailed {
            revision: p.branch.root.revision,
            reason,
            failed_swaps: if reason == Failure::FenceContention {
                p.attempts
            } else {
                p.failed_swaps
            },
        });
        self.replace(store, next)
    }

    /// Finalize the old revision before swapping in the complete replacement.
    pub fn switch(&self, store: &impl Store<Token = T>) -> Result<bool> {
        let mut next = self.state.clone();
        let p = next
            .repair
            .take()
            .ok_or_else(|| invalid("repair_missing"))?;
        let lag = p.lag.ok_or_else(|| invalid("repair_unfenced"))?;
        if p.branch.next != self.next_member() {
            return Err(invalid("repair_incomplete"));
        }
        next.current.finish(store, next.header)?;
        next.current = p.branch;
        next.outcome = Some(Outcome::Switched {
            revision: next.current.root.revision,
            before_fence: self.next_member() - lag - p.first,
            lag,
            failed_swaps: p.failed_swaps,
        });
        self.replace(store, next)
    }
}

/// Bound attempts to freeze ingestion, re-reading the latest head after each
/// lost race. False means the failure was recorded. If the separate outcome
/// write races too, retry only the failure record with [Snapshot::fail].
pub fn fence(store: &impl Store, header: Digest, revision: u64) -> Result<bool> {
    let mut failed_swaps = 0;
    loop {
        let snapshot = load(store, header)?;
        let mut next = snapshot.state.clone();
        let p = next
            .repair
            .as_mut()
            .filter(|r| r.branch.root.revision == revision)
            .ok_or_else(|| invalid("repair_revision"))?;
        if p.lag.is_some() {
            return Ok(true);
        }
        if failed_swaps >= p.attempts {
            return if snapshot.fail(store, Failure::FenceContention)? {
                Ok(false)
            } else {
                Err(invalid("repair_failure_contention"))
            };
        }
        if !snapshot.needs_fence() {
            return Err(invalid("repair_target"));
        }
        p.lag = Some(snapshot.next_member() - p.branch.next);
        p.failed_swaps = failed_swaps;
        if snapshot.replace(store, next)? {
            return Ok(true);
        }
        failed_swaps += 1;
    }
}
