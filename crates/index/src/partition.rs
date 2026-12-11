//! The check that every packet frame of the source appears exactly once in a
//! run's outputs: in one session's frames, or as one unassigned frame.
//!
//! Three ascending streams are merged: the source's packet frames, read from
//! the range index; the assigned frames, sorted; and the unassigned frames, in
//! the order they are written. Equal counts could let a duplicate cancel an
//! omission; the merge cannot, and it holds one frame of each stream at a time.
use pcap_evidence_core::{Error, ErrorCode, Result};

fn broken(frame: u64, detail: &'static str) -> Error {
    Error::new(ErrorCode::Invariant, frame, "frame_partition", detail)
}

struct Peek<I> {
    inner: I,
    next: Option<Option<u64>>,
}

impl<I: Iterator<Item = Result<u64>>> Peek<I> {
    fn peek(&mut self) -> Result<Option<u64>> {
        if self.next.is_none() {
            self.next = Some(self.inner.next().transpose()?);
        }
        Ok(self.next.flatten())
    }

    fn next(&mut self) -> Result<Option<u64>> {
        let next = self.peek()?;
        self.next = None;
        Ok(next)
    }
}

/// Checks the unassigned frames, given one at a time in ascending order,
/// against the source's packet frames and the assigned frames.
pub struct Partition<E, A> {
    expected: Peek<E>,
    assigned: Peek<A>,
}

impl<E, A> Partition<E, A>
where
    E: Iterator<Item = Result<u64>>,
    A: Iterator<Item = Result<u64>>,
{
    /// `expected` yields the source's packet frames and `assigned` every
    /// session's frames, each in ascending order.
    pub fn new(expected: E, assigned: A) -> Self {
        Self {
            expected: Peek {
                inner: expected,
                next: None,
            },
            assigned: Peek {
                inner: assigned,
                next: None,
            },
        }
    }

    /// The next unassigned frame.
    pub fn unassigned(&mut self, frame: u64) -> Result<()> {
        self.assigned_below(Some(frame))?;
        if self.expected.next()? != Some(frame) {
            return Err(broken(
                frame,
                "an unassigned frame is listed twice or is not a packet frame",
            ));
        }
        if self.assigned.peek()? == Some(frame) {
            return Err(broken(frame, "a frame is both assigned and unassigned"));
        }
        Ok(())
    }

    /// After the last unassigned frame.
    pub fn finish(mut self) -> Result<()> {
        self.assigned_below(None)?;
        match self.assigned.next()? {
            Some(frame) => Err(broken(
                frame,
                "an assigned frame is assigned twice or is not a packet frame",
            )),
            None => Ok(()),
        }
    }

    /// Every packet frame below `bound` must be the next assigned frame.
    fn assigned_below(&mut self, bound: Option<u64>) -> Result<()> {
        while let Some(frame) = self.expected.peek()? {
            if bound.is_some_and(|bound| frame >= bound) {
                break;
            }
            match self.assigned.next()? {
                Some(assigned) if assigned == frame => {
                    self.expected.next()?;
                }
                Some(assigned) if assigned < frame => {
                    return Err(broken(
                        assigned,
                        "an assigned frame is assigned twice or is not a packet frame",
                    ))
                }
                _ => {
                    return Err(broken(
                        frame,
                        "a packet frame is neither assigned nor unassigned",
                    ))
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(expected: &[u64], assigned: &[u64], unassigned: &[u64]) -> Result<()> {
        let mut assigned = assigned.to_vec();
        assigned.sort_unstable();
        let mut partition = Partition::new(
            expected.iter().copied().map(Ok),
            assigned.into_iter().map(Ok),
        );
        for &frame in unassigned {
            partition.unassigned(frame)?;
        }
        partition.finish()
    }

    #[test]
    fn an_exact_partition_passes() {
        check(&[1, 2, 3, 5, 9], &[9, 1, 3], &[2, 5]).unwrap();
        check(&[], &[], &[]).unwrap();
        check(&[4], &[], &[4]).unwrap();
        check(&[4], &[4], &[]).unwrap();
    }

    /// Each case has as many frames out as packet frames in, so a count
    /// would pass it.
    #[test]
    fn a_duplicate_omission_or_foreign_frame_fails_with_equal_counts() {
        for (case, expected, assigned, unassigned) in [
            (
                "assigned twice, one omitted",
                &[1, 2, 3][..],
                &[1, 1][..],
                &[3][..],
            ),
            ("assigned and unassigned", &[1, 2, 3], &[1, 2], &[2]),
            ("unassigned twice", &[1, 2, 3], &[1], &[2, 2]),
            (
                "an unassigned frame not in the source",
                &[1, 2, 3],
                &[1, 2],
                &[4],
            ),
            (
                "an assigned frame not in the source",
                &[1, 2, 3],
                &[1, 9],
                &[2],
            ),
            ("a frame between packet frames", &[1, 3], &[2], &[3]),
        ] {
            assert_eq!(expected.len(), assigned.len() + unassigned.len(), "{case}");
            let error = check(expected, assigned, unassigned).unwrap_err();
            assert_eq!(error.field, "frame_partition", "{case}");
        }
    }

    #[test]
    fn a_missing_or_extra_frame_fails() {
        assert!(check(&[1, 2], &[1], &[]).is_err());
        assert!(check(&[1], &[1], &[1]).is_err());
        assert!(check(&[1], &[1, 2], &[]).is_err());
    }
}
