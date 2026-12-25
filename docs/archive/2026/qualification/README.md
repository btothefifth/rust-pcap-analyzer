# Receipts of the recorder check, 25 December 2026

[`recorder.json`](recorder.json) has the receipts behind the table in
[Is it ready for production?](../../../product/READINESS.md#measured-with-synthetic-traffic), in the
order in which they were made. They name the build, the programs and the computer.

- The first nine come from commit `db82106c`. In `long-polls` and the first `dense-ot` the check
  asked for fewer rows than the desktop does, so many searches said that they were cut short
  (`budget_exhausted`), and `long-polls` should not have passed.
- The last four come from commit `08bb3897`, which asks like the desktop and fails such a run. Only the
  script, its test and one sentence in the documentation differ. The table uses these for
  `long-polls` and `dense-ot`. The last one had twelve helpers.
- `db82106c` was replaced by `08bb3897` and is not in the history.
