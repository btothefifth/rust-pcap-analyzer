# Compare observed Modbus behavior

The offline [workspace](INVESTIGATOR.md) compares two windows of a pinned
investigation. A result describes observed differences under a rule. It
establishes no cause, intent, device state or physical effect. This optional
batch analysis does not run in the deployment demo.

## Try the local example

With the debug binaries built, run the synthetic checks from the checkout root.

```sh
python3 -B -m unittest tools.tests.test_baseline
```

The [example rules](../../tools/tests/fixtures/schema_samples/baseline-rules.v1.json)
use four one-second baseline bins followed by one comparison bin. Inspect the
[frozen example](../../tools/tests/fixtures/schema_samples/anomaly-run.v1.json)
to see the results, original transaction links and thresholds. Each of the
first four bins has one write. The last has three, above the rule's threshold
of twice the earlier maximum. The new peer sends the only function 23 request.

To use the CLI, supply `baseline-run` with `snapshot`, `rules` and optional
`limits`. The rules argument is the [JSON object](../schemas/baseline-rules.v1.schema.json)
itself. Set the capture point to a declared name in the snapshot and change
the windows to match your data. Give each rule a distinct ID and a positive
integer version. Unix nanosecond boundaries are signed decimal strings.
Windows include the start and exclude the end, contain whole bins aligned
to Unix time zero, and cannot overlap. Each rule specifies its own width.

The run completes [session replays](replay-jobs.md) through the
[process timeline](PROCESS_TIMELINE.md). It reads verified
[register rows](../search/TRANSACTIONS.md), the [topology](TOPOLOGY.md)
and [quality](QUALITY.md) under that same snapshot. Each input revision
and packet scope is compared separately. This version handles Modbus/TCP
register observations. A request without a projected register item cannot
contribute to the comparison. Asset joins, other protocols and multiple
epochs combined into one baseline are outside this version.

| Rule | Observation and threshold |
| --- | --- |
| `new_peer` | A requesting observed endpoint and responding service, including unit, absent in the baseline. |
| `new_function_code` | A request function absent at the same service and unit. A request contributes once even if several register words are present. |
| `write_rate` | Count requested register words from functions 6, 16 and the write half of 23. An alert requires strictly more than the maximum per covered baseline bin times the specified exact fraction. |
| `process_range` | Compare paired reported values at the same address, space, service and unit under one map identity and version. Values outside the closed baseline range differ. Exact fractions preserve scaled values. |

For each rule, list exclusions in order. Each is an object with one of
`peer` (the observed endpoint ID), `function` (a number) or `interval`
(a pair of Unix nanosecond strings). The first matching exclusion receives
the count. Exclusions remove observations in either window and leave
coverage unchanged.

## Read a result

Each result in the [run](../schemas/anomaly-run.v1.schema.json) states the
feature key, rule, denominator, counts, uncovered intervals, exclusions,
baseline statistic and comparison bin. The denominator counts covered
baseline bins. A covered bin needs at least one timed packet in the same
packet scope. A gap of unknown extent or a bin with no timed frame leaves
coverage unknown. Measured gaps, inferred loss and reconstruction limits
reduce coverage. Pairing limits affect only process values. Informational
boundaries leave coverage unchanged. Provider loss remains unknown even
for a covered bin.

- A comparison bin without coverage or a zero denominator gives
  `insufficient_data`. A range also needs comparable values.
- Missing baseline bins give `partial_scope`. Rate and range rules can
  accept a lower fraction using `minimum_coverage`, for example
  `{"numerator":3,"denominator":4}`. At least three covered bins out
  of four then suffice. Unknown-time observations are counted separately
  and conservatively limit the affected comparison.
- An unavailable map value gives `uninterpreted`. A new map version starts
  a separate feature key.
- Otherwise the threshold determines `alert` or `no_alert`. An alert's
  evidence lists contributing comparison items with transaction row
  identities, replay keys, wire references, pairing status, session links
  and edge drill-down. The baseline statistics are frozen in the run.

## Repeat, compare and review

Use `baseline-open` with `run` to read the stored digest-checked report.
Pass two run digests as `old` and `new` to `baseline-diff`. The diff names
changed inputs and matches alerts by rule ID, feature key and bin. Changes
to the rule document, snapshot, producer or limits create separate runs.

For a [case](../cases/PACKAGES.md), use the contributing evidence's
`link` with `open`. Match `flow` and `transaction` to select the displayed
bundle. In a self-contained `case-export` selection, pass that bundle's
`bundle_sha256`, the link and `baseline` containing the `run` and `alert`
digests. Job and case bundle hashes can differ because the export pins
differ. The case includes the frozen report, separate rule document and
citation. Verification checks their integrity, snapshot binding and wire
references for the selected transaction. Recomputing every baseline bin
requires the original snapshot.

`baseline-review` takes `manifest_sha256`, `alert` and a `label` chosen
from `useful`, `benign`, `unknown` or `dismissed`. It creates a new case
revision with a review note. The prior revision and the run stay unchanged.
`baseline-evict` takes a run digest as `run`. It records
`retained_pinned_by_case` while a case holds the result.

## Bounds and evidence

The local runner allows up to eight snapshot inputs, 64 TCP replay
candidates, 200 projected register items and 16 rules. It refuses incomplete
pages. The defaults and maxima for `limits` are 256 `feature_keys`,
4,096 `bins` summed across rule keys, 4 MiB `state_bytes` for canonical
comparison bases, 256 `alerts`, 128 `evidence_links` per alert, 16 MiB
`output_bytes` and 60,000 `time_ms`. The deadline is cooperative across
native operations. A failure or cancellation before publication leaves
no complete run. Already committed replay jobs may remain reusable.

On the labelled synthetic example and its normal control, each of the
four rules produced one true positive, zero false positives and zero
false negatives. Synthetic precision and recall were each 1/1 per rule.
These tiny checks establish agreement with those fixture labels only.
Representative review burden, deployed endpoints and cloud scheduling
remain unmeasured.
