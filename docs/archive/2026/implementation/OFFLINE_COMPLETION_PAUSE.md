# Offline completion: where the work stopped

Written on 2026-12-27, when the owner paused the work because it slowed down other jobs on the
computer. It says what is on `main`, what is built but not finished, which faults are known in it,
and how to go on. [What is still open](../../../product/OUTSTANDING.md) stays the list of all open
points; the numbers such as B2 are from there.

## On `main`

| Change | What it does |
| --- | --- |
| Plan ([#109](https://github.com/btothefifth/rust-pcap-analyzer/pull/109)) | The list of open points with their states, and [ADR 0008](../../../adr/0008-what-is-certain.md): when a pair of request and reply is certain |
| Storage design ([#110](https://github.com/btothefifth/rust-pcap-analyzer/pull/110)) | [ADR 0009](../../../adr/0009-storage-that-grows.md), a small model of its rules and a benchmark. Nothing of it is built |
| Connections ([#111](https://github.com/btothefifth/rust-pcap-analyzer/pull/111)) | A connection goes on after any pause, and its byte numbers decide which connection a packet is of (B3, B9, D9, D14, D16) |

## Built, but not finished

Each branch is on GitHub. None may be merged as it is. "On" names the branch below it.

| Branch | On | Goal | State |
| --- | --- | --- | --- |
| `fix/what-became-of-a-request` | `main` | Say of each request if it was answered, unanswered, open or unresolved, and why | All suites passed on the commits before the last move of the branch, two tests only when run alone, because of the load. Review: five findings open |
| `feature/one-damaged-file` | the one above | A damaged file stops only itself, and can be repaired (C4) | Moved to the new base, not all suites run there |
| `fix/damage-review-3` | an older state of the one above | Fixes of its third review | Unfinished: two tests fail, one table of cases has not passed |
| `feature/check-every-message` | `feature/one-damaged-file` | The check of a recorder compares every message, point, packet and session with a list of what was sent | Passed on its old base. Moved to the new one, not run there. The review of its last fixes was stopped at the beginning |
| `fix/certain-again-2` | `fix/what-became-of-a-request` | A connection becomes certain again after a loss, by proof only (B2, B7) | Moved to the new base. Nine findings open, tests for four of them written but never run |
| `fix/between-files-3-wip` | `feature/one-damaged-file` | A clock that was set back, a restart and a missing file between two files of a recorder (C10, C11, D3, D13, D17) | Three of six commits moved. The finished work on the old base is `fix/between-files-3` |
| `feature/one-line-two-ports` | an older state of `feature/check-every-message` | Two ports of a recorder can be declared as one line (B1, B8, D15) | Findings 1, 3 and 4 of the review are fixed but not fully tested; the others are open |

### Known faults in these branches

`fix/what-became-of-a-request`:

1. A reply inside a Modbus message with a wrong length is not noticed if the function has no known
   size (7, 8, 11, 12, 17, 43). The request is then called unanswered, and that is said to be certain.
2. A damaged request can hide another one with the same number. A wrong pair is then `verified`.
3. A baseline gives a certain "new peer" if all earlier traffic of that peer is missing, although the
   byte numbers show that there was some. Older than the branch.
4. The same if the earlier traffic was there but nobody could read it, and the rule asks for a part
   of the connections only.
5. In a case that names another version of the program, any text passes as the reason of a row.
6. Five single lines can be undone without a failing test. The truth test needs 126 s of processor
   time, near the limit of the mutation check; with `opt-level = 1` for tests it needs 38 s.

`fix/damage-review-3`: `test_a_job_that_they_made_fail_is_not_given_up` and
`test_a_question_reads_only_and_previews_the_exact_context` fail. The table of all combinations of
damaged records has to pass, and each fix has to be undone once to see its test fail.

`fix/certain-again-2`:

1. An IEC 104 command to all stations is confirmed by several of them. Each confirmation counts as a
   command of its own, and a wrong pair can be `verified`.
2. A gap with room for a full turn of the message numbers (32,768 in IEC 104) is taken for proved.
3. A Modbus reply that comes twice after a loss ends the certainty for good, and the saved state is
   lost without a word.
4. Planning gets slow with the square of the length: 40,000 polls take 78 s instead of 0.3 s.
5. A late pair in a single file can lose its certainty, because the file is now cut into parts.
6. `earlier_request` means different things in the register map, the timeline and the baseline.
7. After a loss, a reply whose number was answered a short time ago must be no proof.
8. Fourteen conditions can be removed without a failing test.
9. Some sentences in the guides are out of date.

`fix/between-files-3-wip`: the commits for pauses, restarts and the list of open work are to be moved.
Decision for the conflict: a request at the end of a storage group is `unresolved`, not `open`, and a
damaged input at the same place counts like a missing file.

`feature/one-line-two-ports`: two lines of one recorder count as one place; a contradiction is not
shown on any page; a side that never comes is explained wrongly; some hints claim more than was
compared. The page has no form for a declaration. Its ADR has to become 0010.

`feature/check-every-message` (only read by the reviewer, none tried):

1. If the same addresses exist in two VLANs, the comparison with TShark can perhaps pass although one
   of the two devices is missing.
2. After one lost file, a program that never becomes certain again on that connection passes too.
3. A wrong reason for `unresolved` passes. The guide says so.
4. A second signal, for example Ctrl-C after `SIGTERM`, can leave the folder of a run behind.
5. `test_recorder_messages` needs more than seven minutes on a busy computer.

## How to go on

1. Finish `fix/what-became-of-a-request`: the findings above, a short review of the fixes, the full
   local gate, a pull request on `main`.
2. Put `fix/damage-review-3` on it, then `feature/check-every-message`, then between-files,
   certain-again and the two ports, in this order. Each needs all suites on the new base, a review of
   the last fixes by a reader who did not write them, the gate at the exact commit, and a pull request.
3. Then build part one of ADR 0009 step by step, beginning with fewer saved states.
4. Plain messages and lists (E5, E6, E9, C2, C5, E10), then B13, D7, D11, D12, D1, E7, and B6, B10,
   B11, B12, D8, E8.
5. What is left of the plan: limits for worker processes (C3, A10), investigation (F1 to F5, E3, E4,
   D2), acceptance (A3 to A7, A9: comparison with other programs, a real browser, fuzzing, a long run),
   and the Linux package (F6).

**What the reviews taught:** in nearly every round the fixes themselves had new faults, and most of
the serious ones came from a rule that was added to be certain in one more case. When in doubt,
leave a pair uncertain, and prefer to remove a rule.

## For the owner

- After a missing file a recorder now waits until a person says how to go on. Proposal: go on alone,
  with a marked gap, once 20 later files are there and an hour has passed (C11). Not switched on.
- The branches of the pull requests that were merged before are still on GitHub.
- The questions in [READINESS](../../../product/READINESS.md#what-the-owner-has-to-supply) are open.
