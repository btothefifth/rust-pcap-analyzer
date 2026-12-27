# Receipts of the recorder check, December 2026

The receipts name the build, the programs and the computer. They are in the order in which they were made.

## 27 December

[`recorder-2.json`](recorder-2.json) has the eleven receipts behind the table in
[Is it ready for production?](../../../product/READINESS.md#measured-with-synthetic-traffic). All come from commit `db073c53` and
from the check that compares every packet and every poll.

- The third one had twelve helpers. The tenth ran on 4 of the 16 cores, with 8 threads. The last one took 30 minutes.
- Other programs of the same computer used 1.5 to 1.9 of its 32 threads on average, and never more than 3.5. The receipts do not have that.
- The same runs had been made just before with commit `81e508b7`, which read all sessions again after each file. After 30 minutes the list of sessions
  then took 1.4 seconds and not 0.7, opening evidence 2.5 and not 2.1, and repeating a search 2.2 and not 0.5.

## 25 December

[`recorder.json`](recorder.json) has thirteen receipts of an earlier version of the check. **It could say `passed` for a run that had
failed**, because it counted packets and transactions and did not compare each one.

- The first nine come from commit `db82106c`. In `long-polls` and the first `dense-ot` the check
  asked for fewer rows than the desktop does, so many searches said that they were cut short
  (`budget_exhausted`), and `long-polls` should not have passed.
- The last four come from commit `08bb3897`, which asks like the desktop and fails such a run. Only the
  script, its test and one sentence in the documentation differ. The last one had twelve helpers.
- `db82106c` was replaced by `08bb3897` and is not in the history.
