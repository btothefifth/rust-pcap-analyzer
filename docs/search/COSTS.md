# Storage cost and retention experiments

Use [the two graph benchmarks](../product/TOPOLOGY.md#local-comparison)
to produce a local workspace receipt, then run the sensitivity model.

```sh
python3 -B -m scripts.storage_cost sweep scripts/example_rates.json out/portable-graph/workspace.json > out/portable-graph/costs.json
```

The [example card](../../scripts/example_rates.json) uses synthetic TEST units.
The output is an estimate for one evidence cohort over the indicated period.
It never changes a workspace or authorizes removing evidence. Replace the
rates, usage and obligations with validated deployment inputs before making
a cost decision. The `scenario` object defines the assumed workload. Its
`pinned_sessions` array names zero-based trace sessions whose decoded detail
must survive for receipts, cases, readers or reproduction. Set
`replay_dependencies_retained` to false to rule out plans that would
need to regenerate detail without their dependencies. The workspace's
retention checks still apply independently to every eviction.

## Verified replay and selective retention

The Linux fixture run opened two Modbus sessions in the trace
`0,0,1,0,0,0,1,0`. Each request includes `run-job` and `open-job` under
the same snapshot. A cache miss regenerates detail. A hit reopens the
result and verifies it. Every rebuilt manifest matched its original digest.
The final check also verified a register value against original records and
a reproduced derivation. Initial builds are timed separately. Eviction
and the subsequent workspace inventory are outside the query timer.

| Policy | Hits | Mean elapsed ms | Mean CPU ms | Allocated workspace bytes | Extra vs replay |
| --- | ---: | ---: | ---: | ---: | ---: |
| Replay on each access | 0 | 83.65 | 25.53 | 163,840 | 0 |
| Keep session 0 | 6 | 39.03 | 14.06 | 237,568 | 73,728 |
| Keep both | 8 | 23.96 | 10.14 | 311,296 | 147,456 |

All three include the 2,680-byte source occupying 4,096 bytes. Excluding
that common copy leaves 159,744, 233,472 and 307,200 workspace bytes. The
model additionally charges all three for 16,580,608 allocated bytes of
producer binaries. It counts hard-linked files only once per inventory.
The snapshot and request metadata include the settings needed for replay.
File counts and logical and allocated sizes exclude transient peaks,
directory metadata and external backup copies. Local reads are Linux
logical `rchar` bytes, including pipes and executable verification.
The workspace run exercises one fixture, local binaries, one reader and a
warm OS cache. It gives no managed-service performance or pricing evidence.

The sweep holds the trace mix fixed across 7, 30 and 180 days, at 8 and
8,000 accesses. Longer traces repeat measured requests. It prices build CPU
and allocated storage separately from per-access CPU. The shared cases
add illustrative hourly idle capacity, requests and transferred bytes per
hit or miss. Retrieval latency and remote CPU differences are unmeasured.
In this workstation example over 30 days, keeping one session recovered
its extra cost at 32 accesses and keeping both at 48 versus replay.
These thresholds use constant mean savings. The trace order affects
individual requests, so use the trace totals for specific frequencies.

A separate illustrative monthly comparison models a Parquet scan,
a maintained summary and a provisioned server. The summary's 12 fixed
units and 0.003 saving per eligible query tie at 4,000 queries. The example
server is the cheapest of the three at 50,000 queries. These arithmetic
examples do not establish measured layout costs or justify a server.

## Price a measured ledger

```sh
python3 -B -m scripts.storage_cost price rates.json ledger.json
python3 -B -m scripts.storage_cost select workload.json candidates.json
```

Use one currency, region and effective price period per ledger. Each rate
has a unit, price, included allowance, minimum storage days, rounding
increment, inclusive `from`, exclusive `until` and provenance. Use decimal
strings for money. A zero rounding increment preserves fractional units.
The tool rounds each occurrence up before applying the included allowance
once per rate in ledger order. For a rate billed per aggregate, supply one
aggregate item. Split usage at rate changes. The example uses 30 days per
billing month. Give the actual period length for other conventions.

The input schema is `pcap-evidence.usage.v1`. Supply the following fields
and use [the arithmetic fixture](../../tools/tests/test_storage_cost.py)
as a complete example.

- `as_of` selects the rate period. `capture_bytes`, `input_byte_days`,
  `observations`, `successful_queries`, `fetched_bytes` and `useful_bytes`
  provide normalization denominators and amplification inputs. Use
  `retained_bytes` to reconcile the end-of-period physical inventory.
  A zero denominator gives a null ratio and preserves the byte totals.
- `items` contains one row per charge with unique `id`, `rate`, `unit`,
  `quantity`, `kind` (`fixed` or `marginal`) and `basis` (`measured`,
  `estimate` or `unknown`). Optional `count` repeats identical occurrences.
  Disclose unmeasured charges as unknown. A missing rate, null quantity
  or unknown basis leaves the total undefined. Known subtotals remain visible.
- For `GB-month` or `GiB-month`, supply physical bytes, `days`,
  `generation`, `class` (`source` or `derived`) and `retained` at period end.
  Use separate rate keys for storage classes and a distinct item per
  physical version, replica, backup, cache or scratch allocation. Historical
  lifecycle segments are charged for their actual duration or the minimum
  term, with `retained` false for ended segments. Never bill a reference
  twice. Retain peak coexistence in the workload measurements separately.
- For `GB` and `GiB`, quantities are bytes. Use separate rates for retrieval,
  billed scans, network transfer and cross-zone traffic. Other units are
  `cpu-second`, `hour`, `request` and `operation`. Include idle and maintenance
  charges. Use `amortize_months` on a one-time migration or rebuild to
  distribute its expense over multiple months. Include recovery and
  retrieval delay in workload latency and recovery measurements.

## Compare eligible candidates

Freeze one workload JSON object per profile before measuring. Give the
`control` name, cost `uncertainty` in absolute currency units, and a
`targets` object. The latter holds minimum `ingest_mib_s`, `retention_days`
and `readers`, maximum `lag_ms`, `peak_bytes`, `recovery_ms` and
`regression_fraction`, plus `latency_ms` keyed by critical query. Mark an
unknown target with null. Preserve the reported manifest digest with the
results. Compare candidates only under the same obligations and load.

The candidates file contains an array. Each entry supplies its `name`,
`cost`, `retained_bytes`, `services`, observed values for the targets and
the booleans `correct`, `evidence_verified`, `recovered`, `within_limits`
and `same_engine_tested`. Regression is computed against control latency.
Any failed check excludes a candidate. Missing costs disqualify selection.
Where targets remain open, the output keeps the eligible control and
reports the cost/latency frontier and relative latency changes. With known
targets, it prefers fewer services then fewer retained bytes among costs
within the declared uncertainty of the lowest eligible cost. Inspect the
cheapest rejected candidate and failed dimensions before changing a profile.
This comparison is advisory. An absent eligible choice requires further
qualification. No replacement is selected automatically in the application.
