# ADR 0003: Budgets

Status: accepted (AD-9 of the architecture plan; policy decision 10 of
[ADR 0001](0001-evidence-policy.md)).

## Decision

- Every limit has one default, defined next to its struct.
- No byte budget defaults above 1 GiB; a larger budget is an explicit flag
  (`--source-bytes`/`--max-source-bytes`, `--max-output-bytes`,
  `--max-journal-bytes`, `--max-bgp-journal-bytes`, ...).
- Exhausting a budget fails explicitly. It never truncates output silently,
  and an analyzer's budget failure aborts a streaming capture instead of
  becoming a protocol issue, so no correlator judges partial input.
- A decoder's fixed bound on one message (a field, item or frame count or
  size that message declares) is not a budget. Exceeding it is a finding about
  that message (`ProtocolFraming`), reported like any malformed message, so
  one hostile packet cannot end a run.
- Counts that are not byte budgets (packets, records, work units) are not
  bound by the 1 GiB rule but follow the same explicit-failure rule.

## Consequences

Runs on large inputs need explicit flags; a budget failure is visible as an
aborted run or an error, never as a smaller result.
