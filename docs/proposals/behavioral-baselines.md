# Proposal: evidence-backed behavioral baselines and anomalies

Design note for the draft pull request of the same name, which holds the
objectives and acceptance criteria. When the feature lands, its contract moves
into a new baseline contract under `docs/`, its rule file format into
[schemas](../schemas/README.md), and this file is deleted.

## What exists today

No baseline, rule engine or anomaly output exists. The constraints it must keep
do.

- **No intent, no scores.** An attack label is a different identity from a
  connection, message or transaction; no probabilistic confidence number is
  invented; unsupported work fails explicitly
  ([ADR 0001](../adr/0001-evidence-policy.md) decisions 7, 8 and 10).
  [LIMITATIONS](../LIMITATIONS.md#evidence-and-labeling) says labels do not
  prove attacks, intent or success, and that no confidence estimate is emitted
  because no calibration study exists.
- **Typed inputs that exist.** The Modbus subset decodes functions 1–6, 15, 16
  and 20–24, and 43/14, with wire addresses and values
  ([semantics contract](../semantics/CONTRACT.md)). Transactions carry a status
  and reason from one verdict table
  ([streaming contract](../streaming/CONTRACT.md#transactions)).
- **Inputs that are proposals.** #21's `transaction-row.v1` and
  `search-coverage.v1`; #22's `quality-view.v1` (unknown extents, unknown-time
  frames never binned); #23's observed and service endpoints (an address in a
  scope, not an IP alone) and `asset-annotations.v1`; #24's
  `process-timeline.v1`; #14's map reasons (`map_time_unknown`,
  `map_scope_ambiguous`). #20 supplies `replay-job.v1` and `analysis-diff.v1`;
  #19 holds case notes as new case revisions.
- **FC23 has two address paths.** Today the correlator records only its read
  half (#14). #21's rows count FC6, FC16 and the FC23 write half as `write`;
  coil and mask writes (5, 15, 22) are not projected yet.
- **Detections have no offline home.** #15 gives each Zeek detection in use a
  disposition, and #16 (live, deferred) covers notices. Nothing runs rules over
  committed history.
- **The workbench timeline** is a bounded first-10,000-packet page with an
  unknown-time count ([GUI](../product/GUI.md)); it is not a baseline.

## Rules before models

A rule set (`baseline-rules.v1`, working id) is a checked-in, versioned file
with a digest. Each rule names its feature; its scope (capture point, a #23
service endpoint or asset candidate, protocol); baseline and held-out windows;
bin width; denominator; threshold (an exact integer or rational);
exclusions (peers, functions or intervals by name); and, for `write_rate` and
`process_range`, an optional minimum baseline coverage (below).

| Feature | Key | Alert when |
|---|---|---|
| `new_peer` | capture point, initiator observed endpoint, responder service endpoint (#23) | the key is absent from a fully covered baseline |
| `new_function_code` | service endpoint with unit ID, function code, role | absent from a fully covered baseline |
| `write_rate` | service endpoint with unit ID | `write` rows in a covered bin exceed threshold × the baseline maximum per covered bin |
| `process_range` | device (server endpoint, unit ID), map field, map version | a #24 `value_reported` value lies outside the baseline's range under the same map version |

Writes are #21's `write` rows; coil and mask writes join when #21 projects
them. Each counted request keeps its pairing status in its evidence link; the
count does not depend on whether a response was seen.

## Coverage decides the denominator

- **Bins are classified from #22's rows** for the rule's scope: unknown under
  a chain gap or unknown extent, partial under inferred loss or a measured gap,
  covered otherwise. Only covered bins enter numerators and denominators. A
  held-out bin that is not covered gives `insufficient_data`, never zero.
- **#8's coverage boundary kinds** in a bin apply per feature. `informational`
  leaves the bin covered. `reconstruction-limiting` makes it partial for every
  feature. `pairing-limiting` makes it partial for `process_range`, which needs
  a paired response, and leaves request counts (`new_peer`,
  `new_function_code`, `write_rate`) covered, since a counted request does not
  depend on its response.
- **No covered baseline bin, no result.** When the baseline window has no
  covered bin, the denominator is zero and the result is `insufficient_data`
  for every feature, never 0 and never an alert.
- **Novelty needs baseline coverage.** If part of the baseline window was not
  covered, absence there is not evidence of novelty: the result is
  `partial_scope`, listing the uncovered intervals.
- **Rates and ranges state their minimum coverage.** `write_rate` compares
  with the maximum over covered baseline bins and `process_range` with the
  range over them, so an uncovered bin can hide a higher rate or a wider
  range. A rule for either may state a minimum baseline coverage: an exact
  fraction of the baseline window's bins that must be covered. At or above it,
  the result uses the covered bins and states the fraction it rests on. Below
  it, or when the rule states none and any baseline bin is not covered, the
  result is `partial_scope`, listing the uncovered intervals.
- **Unknown time stays out of bins.** Observations without exact time are
  counted separately. When they could change a result, it is `partial_scope`.
- **One map version per comparison.** A version change splits the comparison;
  `map_time_unknown` or `map_scope_ambiguous` gives `uninterpreted`.

Results are `alert`, `no_alert`, `insufficient_data`, `partial_scope` and
`uninterpreted`. Reasons describe the observation (`peer_not_in_baseline`,
`write_rate_above_threshold`), never intent. There is no score. An alert says
an observation differs from a baseline under a stated rule; it does not
establish malicious intent, an attack or a fault.

**Every result states its basis:** the rule's windows, bin width, threshold
and exclusions; the denominator's value (the covered bins it counted); the
covered, partial and unknown bin counts in the baseline and held-out windows;
the uncovered intervals; and what each exclusion removed. A reader can tell
from the result alone how much of the window it rests on.

## Runs, freezing and comparison

- **A run** (`anomaly-run.v1`, working id) pins the rule set digest, one
  investigation snapshot (#18: the explicit input revision set across capture
  points, the profile, and the projection identities of #21–#24, each listed
  by #18 with its schema version and builder digest), the windows, the budgets
  and the implementation. The
  baseline's aggregates are frozen in the run with their digest.
- **Alert IDs** are a digest of the run key, rule ID and version, feature key,
  and bin. A rerun over the same pinned inputs gives the same IDs and values.
- **A new baseline or rule version is a new run.** Earlier runs remain and
  reproduce. A run diff lists added, removed and changed alerts by (rule,
  feature key, bin) and names the changed input, as #20's `analysis-diff.v1`
  does for typed outputs.
- **Each alert links its evidence:** #21 transaction IDs and #13 references
  for contributing observations (a bounded set in canonical order, plus the
  total), and #23's edge drill-down for peers.

## Review is case metadata

Reviewers label an alert `useful`, `benign`, `unknown` or `dismissed`. The
label is a case note (#19), which makes a new case revision. The alert and its
run never change. Labels feed measurement only, never a later run.

A finding in a #19 case that cites an alert lists the `baseline` category in
its case dependency closure: the `baseline-rules.v1` file and the frozen
`anomaly-run.v1`, each included or referenced. The case revision's retention
pin covers both. A run is a #20 job, so #20's cache eviction checks the pin
first: it keeps a pinned run and records `retained_pinned_by_case`. A closure
that claims `reproducible_offline` or `reproducible_with_sources` while either
is absent is refused with `closure_claim_unsupported`, naming `baseline`.

## Measurement

- **Synthetic:** precision and recall per rule against checked-in expected
  alerts, reported as synthetic.
- **Representative data:** review burden (alerts per covered hour, label mix)
  only on approved data, recorded outside the repository and separately from
  local checks.
- **Machine learning comes later, if at all.** A learned score is a
  probabilistic number, which ADR 0001 decision 8 forbids inventing. A
  model-based rule would need a superseding ADR, or would have to emit the same
  statuses with its features and evidence.

## Budgets and profiles

- **Budgets:** feature keys, bins, baseline state bytes, alerts, evidence links
  per alert and wall time, each with a default next to its struct
  ([ADR 0003](../adr/0003-budgets.md)). A run is a #20 job; a failed or
  cancelled run publishes no report.
- **Profile A:** a local batch over checked-in synthetic observations and a
  generated baseline. No live stream, no hosted ML.
- **Profile C, later:** the same bounded batch job, scheduled; isolation,
  false-positive rates and operational outcomes are qualified there.
- **Release scope.** Baselines and anomalies are an extension. The first local
  release ships without them; its acceptance runs no rule, and this feature's
  measurement on representative data is not a prerequisite for that release.

## Open decisions

1. **Where rules run:** as a #20 job at the same layer as #21–#24's projections
   (recommended).
2. **Rate statistic:** baseline maximum per covered bin times a rational factor
   (recommended: exact and explainable), or a percentile.
3. **Bin width:** set per rule, with no global default (recommended).
4. **Evidence links per alert:** a bounded set plus the total (recommended), or
   all links.

## What the external sources say

Zeek's base logs include `modbus_register_change.log` for holding-register
changes ([4](https://docs.zeek.org/en/current/reference/zeekscript/log-files.html)),
and the strategy cites Nozomi Guardian for tracking process variables over time
([8](https://technicaldocs.nozominetworks.com/guardian/latest/products/n2os/topics/process/c_n2os_process.html)).
Change logs and process trends exist elsewhere. The difference proposed here is
coverage-aware denominators and an evidence link behind every alert.
