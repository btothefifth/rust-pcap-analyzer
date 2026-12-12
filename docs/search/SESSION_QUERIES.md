# Search sessions in a pinned workspace

Use `search-sessions` for a question about a whole observed session. Use
[transaction search](TRANSACTIONS.md) for a register value or operation.
See [ADR 0005](../adr/0005-query-storage.md) for the storage decision and
[the native catalog](CONTRACT.md) for querying one chain without a workspace.

## Try a rotation

Build the release binaries and use an empty private workspace. The desktop
also accepts the same request at the authenticated loopback endpoint
`POST /api/workspace/search-sessions`.

```bash
cargo build --workspace --bins --release --locked --offline
root=$(mktemp -d)
ws=(python3 -B -m tools.desktop.workspace --workspace "$root/ws"
    --capture-root fixtures/rotated --bin-dir target/release --disk-bytes 536870912)
"${ws[@]}" init
"${ws[@]}" import '{"path":"modbus/chain.json"}'
pin=$("${ws[@]}" refresh | python3 -c 'import json,sys; print(json.load(sys.stdin)["snapshot"])')
"${ws[@]}" search-sessions "{\"snapshot\":\"$pin\",\"group_by\":\"transport\"}"
"${ws[@]}" search-sessions "{\"snapshot\":\"$pin\",\"where\":{\"transport\":\"tcp\",\"responder_port\":502},\"sort\":{\"field\":\"frame_count\",\"direction\":\"desc\"},\"limit\":2}" > "$root/page.json"
ref=$(python3 - "$root/page.json" <<'PY'
import json, sys
with open(sys.argv[1]) as f:
    page = json.load(f)
print(json.dumps(dict(snapshot=page["snapshot"], link=page["rows"][0]["link"])))
PY
)
"${ws[@]}" open "$ref" > "$root/evidence.json"
```

The rotation has four TCP sessions and one UDP session. The session crossing
the file boundary counts once. Pass the full link to `open` to check the
original evidence. Preserve the input ID even when two capture points saw
the same bytes.

## Request and result

Only `snapshot` is required. Each row comes from the last available ledger
record for one input and session. The record carries cumulative counters
across rotation. Initiator and responder are recorder roles.

| Field | Representation |
|---|---|
| `input`, `session`, `scope_id` | Lowercase SHA-256 hex. The scope ID hashes the canonical scope object. |
| `transport` | `tcp`, `udp`, `sctp`, `icmp` or `icmpv6` |
| `initiator_ip`, `responder_ip` | IP address text, normalized for comparison |
| `initiator_port`, `responder_port` | Integer from 0 through 65535 |
| `frame_count`, `payload_bytes` | Unsigned 64-bit decimal strings, summed over both directions |
| `first_ns`, `last_ns` | Signed 128-bit decimal strings in nanoseconds, or null |
| `tcp_closed` | Observed TCP close flag, null for other transports |

- `where` combines adjacent comparisons with AND. Use `and` or `or` with
  a nonempty list of objects and `not` with one object. An empty object
  matches everything. Use bare field names for equality, or add `_eq`,
  `_ne`, and for numeric fields `_gt`, `_ge`, `_lt`, `_le`. Use canonical
  decimals without padding. For overlap with a half-open interval use
  `first_ns_lt` with its end and `last_ns_ge` with its start.
- Ordinary comparisons on a missing value are unknown, including under
  negation. Only true results match. Equality with null tests for absence
  and inequality with null tests for presence on nullable fields.
- `sort` takes one field and `direction` of `asc` or `desc`. Numeric order is
  exact. Addresses sort by canonical text. Nulls come last. Input and
  session in ascending order provide the default order and break ties.
- `group_by` takes one field in place of `sort`. Each result gives the
  distinct `value` and its `sessions` count in ascending value order.
  Null also gets a group. Use the same predicate with a group value to
  retrieve individual links.
- `limit` ranges from 1 through 100 and defaults to 100. Send `next_cursor`
  back as `cursor` with the same request until it is null. Page size may
  change. The digest binds the offset to the snapshot and query and
  provides no authorization.
- `coverage` reports the entire selection before filtering, including
  total sessions, sessions missing a first timestamp and declared gaps
  by input and member. Zero matches cannot establish absence during gaps.

The predicate budget is 16 KiB, depth eight from the root and 64 keys
(empty objects cost one). The local index admits at most 16,384 sessions
and 8,192 SQLite pages of 4 KiB. This page cap applies to database storage
only. A workspace process keeps one in-memory read-only index. Switching
snapshots replaces it, and a new CLI invocation rebuilds it. A warm lookup
still verifies the snapshot dependencies and executable versions. Opening
original packets has additional checks. The server experiments below do
not receive workspace data.

## Local comparison

Run the [opt-in experiment](../../scripts/bench_queries.py) on Linux with
Python, GNU timeout, the release binaries, DuckDB 1.5.6 for Python and the
exact OpenSearch and ClickHouse images in
[local_services.py](../../scripts/local_services.py) already in rootless
Podman. The two single-node services use temporary volumes and unauthenticated
loopback ports. Use only a trusted isolated host. The harness supplies its own
synthetic captures. It reserves 4 GiB for the run. Set `EXTERNAL_BYTES` to the
measured project storage outside the checkout and binary tree, including
container storage. SQLite alone needs neither DuckDB nor Podman.

```bash
scratch=$(mktemp -d)
for engine in sqlite duckdb column search; do
  timeout 250 python3 -B -m scripts.bench_queries --bin target/release \
    --external-bytes "$EXTERNAL_BYTES" --scratch "$scratch" "$engine" > "$scratch/$engine.json" || exit 1
done
```

One local run used 2,453 sessions, including the rotated Modbus and DNP3
examples. All four processes reported the same `snapshot`, `rows_sha256`,
`result_sha256` and `full_sha256`. Each checked ten queries against SQLite
and every ordered row and evidence link against the native projection before
and after reopening. Both split sessions opened successfully. Tests include
negation, nulls, ranges, ordering, grouping and pagination.

| Engine | Stored bytes | Load ms | First exact ms | Warm exact ms | Warm group ms | 40 queries ms | Reopen ms |
|---|---:|---:|---:|---:|---:|---:|---:|
| SQLite 3.46.1 | 4,472,832 | 26.4 | 0.045 | 0.009 | 0.083 | 34.5 | 0.12 |
| DuckDB / Parquet | 202,876 | 29.5 | 1.426 | 0.840 | 0.671 | 18.5 | 5.24 |
| ClickHouse 26.3 | 205,410 | 85.0 | 4.568 | 1.904 | 1.336 | 25.5 | 830 |
| OpenSearch 2.19.3 | 701,417 | 558.5 | 25.099 | 1.618 | 2.062 | 45.2 | 5,848 |

Load begins with 943,286 bytes of canonical session rows ready. It includes
building indexes or converting to Parquet and excludes service startup.
The first exact lookup follows loading with host caches intact. Warm
values are medians of eight repeats. Grouping counts sessions by transport.
The 40-query total uses four concurrent readers and includes result checks.
These timings omit the workspace's verification and replay costs. Reopen
measures opening the file or starting a replacement container against the
same volume until ready. Query and full-row audits follow the timed reopen.

Storage covers the SQLite file with secondary indexes, the Parquet file,
active MergeTree parts or the primary shard store. It excludes capture
files, service images, logs and replicas. Peak client RSS in table order
was 56,888, 169,692, 56,132 and 56,944 KiB, including fixture setup and
the reference SQLite database. Separate container memory peaks were
139 MiB for ClickHouse and 698 MiB for OpenSearch. These figures measure
the harness and this configuration. They cannot predict a production
working set.

Keep SQLite as the workstation default. Parquet warrants a larger historical
scan trial. Select a shared engine only after sustained ingest and concurrent
reading, realistic retention, cold starts, repair and outage tests with
representative observation rates and session cardinalities.

### Near the desktop session limit

Add `--scale 6` to each command above to ingest the same synthetic workload
from six distinct observation points, plus the two rotated fixtures.
The largest supported scale has 14,668 sessions and 5,640,551 bytes of
canonical rows. Repeating the traffic exercises identity separation and
cardinality. It does not model six independently sampled networks.

The local runs agreed on every ordered row, link, group, page and query
result before and after restarting each engine. The OpenSearch adapter
splits bulk writes into at most 4,096 rows so each response remains within
the bounded JSON reader. Timings use the same definitions as above.

| Engine | Stored bytes | Load ms | First exact ms | Warm exact ms | Warm group ms | 40 queries ms | Reopen ms |
|---|---:|---:|---:|---:|---:|---:|---:|
| SQLite | 26,341,376 | 108.6 | 0.154 | 0.024 | 0.682 | 119.7 | 0.22 |
| DuckDB / Parquet | 1,071,509 | 86.2 | 274.8 | 1.328 | 0.695 | 20.4 | 6.60 |
| ClickHouse | 1,191,479 | 154.1 | 6.414 | 2.439 | 1.600 | 34.5 | 1,294 |
| OpenSearch | 3,812,262 | 1,283.1 | 15.782 | 1.406 | 2.194 | 57.5 | 6,434 |

The first Parquet lookup includes lazy setup and is a single observation.
Client peaks were 131,452, 284,364, 129,420 and 134,148 KiB respectively.
The two containers peaked at 674 and 888 MiB. SQLite still fits its 32 MiB
page budget on this fixture. Long addresses and other distributions can
reach the page cap sooner. Parquet deserves consideration for parallel
historical scans. No shared service is required by the desktop.

The separate `workspace` measurements include all import and refresh work,
the first TCP search in a new index, and five warm calls. On the same
inputs, the earlier first search took 740 ms. Profiling identified repeated
generic JSON validation and key conversion. The reader now checks the exact
native session buffer against the snapshot dependency digest before using
the native schema path. Unbound data still uses the general document
validator. Each index build reuses up to 4,096 typed key conversions.
The four new workspace runs measured 330–392 ms for the first search,
24–26 ms for warm calls and 1.07–1.35 s for imports plus refresh.
These include snapshot checks and use the local SQLite workspace regardless
of the engine subsequently tested. Host filesystem caches were left intact.
