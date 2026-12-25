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
- `time_ns` takes a pair of times, the start and the end, which is not included. Only sessions
  that were active in between are read at all, and those without a time. Use it for a long
  recording: a snapshot can have more sessions than one index holds. It works with
  the default `sqlite` index only.
- `within` takes conditions on [what the index recorded](#where-and-how-a-session-was-seen) about a
  session besides these fields.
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
- `coverage` reports the entire selection of `time_ns` and `within` before filtering with `where`,
  including total sessions, sessions missing a first timestamp and declared gaps
  by input and member. Zero matches cannot establish absence during gaps.

The predicate budget is 16 KiB, depth eight from the root and 64 keys
(empty objects cost one). The local index admits at most 65,536 sessions
and 160 MiB of SQLite pages. This cap applies to database storage
only. With more sessions the search fails with `view_limit` and asks for a period
(`choose_period`). `within` makes it smaller too. A workspace process keeps one in-memory read-only index. Switching
snapshots replaces it, and a new CLI invocation rebuilds it. A warm lookup
still verifies the snapshot dependencies and executable versions. Opening
original packets has additional checks. Only an explicit publication can send session summaries
to an optional service.

## Where and how a session was seen

Each row of a session also has these. They cannot be used in `where`, `sort` or `group_by`:

| Field | Meaning |
|---|---|
| `capture_point` | The name of the capture point. An input that was imported without one has its stored object here. |
| `scope` | The PCAPNG `section` and `interface`, the `vlans` from the outside in, the `tunnel_path` and the `link_interface` of a Linux capture of several interfaces. |
| `application_candidates` | Protocols that the first bytes look like: `modbus`, `dnp3`, `iec104`. This is a [hint](../index/CONTRACT.md#application-hints), nothing was decoded. |
| `tcp_signs` | What was seen of a TCP connection: `syn_observed`, `fin_observed`, `reset_observed`, `closed`, and `midstream` if its start was not captured. |

`within` selects by them, and by network. A session must meet all conditions that are given:

| Condition | Selects sessions |
|---|---|
| `"capture_point": "line 4"` | of this capture point, as a row gives it. One that the snapshot does not have is refused. |
| `"networks": ["10.0.0.0/8", "2001:db8::/32"]` | with at least one address in one of up to 16 networks. |
| `"interface": 0` | of this interface. |
| `"vlan": 7` | with this VLAN tag, also inside another one. `null` selects those without a tag. |
| `"tunnel": true` | inside a tunnel, or outside of any with `false`. |
| `"application": "modbus"` | that look like this protocol. One that began before the capture can lack the hint. |
| `"tcp": {"reset_observed": true, "closed": false}` | of TCP with and without these signs. |

```bash
"${ws[@]}" search-sessions "{\"snapshot\":\"$pin\",\"within\":{\"networks\":[\"192.0.2.0/24\"],\"tcp\":{\"closed\":true}}}"
```

A sign that is missing says only that this capture does not show it. Like `time_ns`, `within`
makes a new index for each selection, and works with the default `sqlite` index only.

In the desktop the same filters are in **Search sessions**. **Endpoint IP or network** takes an
address or a network such as `10.0.0.0/8`. With a network, **Port** can belong to either side. For an
interface or a tunnel use a request.

## Select a session provider

The default `sqlite` workspace stays offline and builds one in-memory view
per owner. For a durable, explicitly published view, bind `sqlite-file`
or `duckdb` in a trusted startup file. DuckDB uses a single typed Parquet
file. Use the [pinned optional packages](../../scripts/requirements-shared.txt)
and [local installation instructions](../product/SHARED.md#install-and-rehearse-locally)
for DuckDB 1.5.6. SQLite needs no optional package.

After the rotation example, run these commands with the same `ws` and `pin`.

```bash
printf '[providers]\nsessions = "duckdb"\n' > "$root/duckdb.toml"
"${ws[@]}" --profile "$root/duckdb.toml" publish-sessions "{\"snapshot\":\"$pin\"}"
"${ws[@]}" --profile "$root/duckdb.toml" search-sessions \
  "{\"snapshot\":\"$pin\",\"group_by\":\"transport\"}"
"${ws[@]}" search-sessions "{\"snapshot\":\"$pin\",\"group_by\":\"transport\"}"
```

Pass the same `--profile` to the [desktop server](../product/GUI.md). Close
one workspace owner before starting another. In **Investigator**, an
unpublished snapshot offers **Publish session view**. This is an explicit
write. It retries the current search on success. **Exact capture scope**
uses the native ledger independently. Roll back by reopening without
`--profile` or with the previous profile. The pin, cursor and evidence link
stay the same. A missing view returns `projection_unavailable` until an
operator publishes that pin. No search silently builds a file or selects
another provider.

The [publisher](../../tools/desktop/investigation/session_index.py) reserves
192 MiB of workspace headroom. A view has at most 65,536 rows and each
database or Parquet file has a 160 MiB cap. A private directory holds the
new view and manifest. Before the directory becomes visible the publisher
reopens the view and compares **every** ordered row with the pinned native
ledgers. A repeat validates an existing view. The application checks the
file digest and ordered rows on opening and checks the inventory, manifest,
native receipts and executables on every request. On Linux the workspace
keeps one private SQLite or Parquet image, bounded by the 160 MiB file
limit plus engine overhead. It rehashes the file on changes to device,
inode, size, modification or change time. Other platforms rehash on
each read. This assumes exclusive ownership on a local filesystem.
A changed view fails closed. With the owner stopped, quarantine only the affected
`investigation/session-views/<provider>/<snapshot>` directory and publish it
again from the original ledgers. Keep stranded `.building-*` directories
until their ownership and recovery status are known. Never remove a source
or a retained shared generation to repair a derived view.

The [typed writer](../../tools/desktop/investigation/session_files.py)
binds up to 512 rows per batch. It stores binary digests, unsigned ports
and counters, nullable booleans and ordered ASCII nanosecond keys. Time
keys retain the full signed 128-bit range. The physical order is transport,
first timestamp, input and session. The file is unpartitioned with Zstandard
compression. Queries restore canonical keys before comparisons. DuckDB uses
two threads, a 256 MB engine memory setting, no disk spill and no automatic
extension installation. Total process memory also includes Python and
verification.

### Optional service bindings

Use [the shared worker](../product/SHARED.md) for workspace-scoped PostgreSQL
state and session generations. A trusted local test profile can also select
`sessions = "postgres"` with `[shared]` entries `workspace` and `actor`
set to the provisioned 64-character digests and `PCAP_POSTGRES_DSN` supplied
by the host. Publication requires editor access. Membership is checked on
each request. The [PostgreSQL adapter](../../tools/desktop/investigation/session_postgres.py)
uses a workspace and generation prefix, deterministic C collation, COPY,
a unique input/session pair per generation, and a repeatable read for the
audit and query. Its first publication creates the v1 table and indexes.
If the local manifest survives a database restore or moves to another
workspace, repeat `publish-sessions`. The publisher first checks the identity
and native input, then repopulates an empty scope and reopens it. It refuses
a partial or conflicting scope. Reads never perform this repair.
Keep connection details outside the workspace and case packages.

The [ClickHouse and OpenSearch adapters](../../tools/desktop/investigation/session_services.py)
are **isolated loopback experiments for synthetic captures only**. Select
`clickhouse` with `PCAP_CLICKHOUSE` or `opensearch` with `PCAP_OPENSEARCH`
set to the corresponding private `127.0.0.1:PORT`. Their unauthenticated
test bindings require a trusted, single-user host. Publishing sends session
summaries including addresses, ports and identifiers to the selected service.
Never bind them to a public listener. Each publication uses a private table
or index named for its generation. An abandoned upload can leave an
unreferenced service object. Reconcile these against retained manifests
before any manual cleanup. The trial launcher owns disposable volumes.

ClickHouse uses MergeTree with a transport and time prefix, numeric ports
and counts, and a low-cardinality transport. OpenSearch uses strict keywords,
stable document IDs, a write block after the final refresh, an internal
`search_after` boundary and composite group continuation. Missing values
remain unknown under ordinary negation. Reads reject partial shards and
timeout responses. The OpenSearch reader opens a point in time and verifies
all ordered rows against the native projection before using that view.
It pins searches, group pages and seek boundaries to the same segments.
After 60 seconds the next request acquires and audits a new view. The
reader releases its own lease on error, snapshot switch and desktop close.
The service expires abandoned leases after two idle minutes. A failed
request returns an error and requires a fresh audit on retry. Both services
assume a sole writer. ClickHouse checks every row on each request because
other database writers can still change the table. Neither experiment qualifies a managed,
multi-tenant or replicated service.

### Add a reader

1. Implement `SessionReader.run` and `ordered` in a separate adapter. Return
   canonical keys, full stable order and one lookahead row. Bind values
   using the [SQL compiler](../../tools/desktop/investigation/session_sql.py)
   or an equivalent translation of the validated plan. Reject unsupported
   operations before serving a page.
2. Give the layout a version in `session_index.LAYOUTS`, declare the pinned
   dependencies and binding checks, and implement staging and reopening
   in the adapter factory. Use a new layout and a separate retained
   generation for schema changes. Preserve old readers through rollback.
3. Add an independent fixture in [the conformance runner](../../scripts/qualify_sessions.py),
   including an omission, a corrupt input and a verified cross-file link.
   Add a benchmark layout and its storage and plan collectors to
   [query_backends](../../scripts/query_backends.py). Check the complete
   workload before comparing [costs](COSTS.md). Keep provider details out
   of the query language, page JSON and browser controls.

## Portable workload

Run the CLI, authenticated HTTP and optional Playwright path separately
from the adapter timings. Use the same release binaries, pinned packages
and local images as above. The browser check requires Node with Playwright
and Chrome available as `CHROME_BIN` or a preinstalled Playwright Chromium.
It runs headless with an isolated temporary profile. Omit `--browser`
for the CLI and HTTP checks alone. Set `EXTERNAL_BYTES` from the
[project disk census](../../AGENTS.md) and use a fresh scratch directory.
Allow 4 GiB of free headroom per benchmark. Run one service at a time.

```bash
set -euo pipefail
: "${EXTERNAL_BYTES:?}"
bin="${CARGO_TARGET_DIR:-target}/release"
mkdir -p out
run="$(mktemp -d "$PWD/out/session-trials.XXXXXXXX")"
export TMPDIR="$run"
for engine in sqlite sqlite-file duckdb postgres clickhouse opensearch; do
  timeout 180 python3 -B -m scripts.qualify_sessions --browser --bin "$bin" \
    --external-bytes "$EXTERNAL_BYTES" --scratch "$run" "$engine" \
    > "$run/application-$engine.json" 2> "$run/application-$engine.log"
  timeout 180 python3 -B -m scripts.bench_session_http --bin "$bin" --scale 6 \
    --external-bytes "$EXTERNAL_BYTES" --scratch "$run" "$engine" \
    > "$run/http-$engine.json" 2> "$run/http-$engine.log"
done
for scale in 1 6; do
  for engine in sqlite sqlite-scan sqlite-composite duckdb duckdb-native \
      parquet parquet-time parquet-plain parquet-snappy parquet-lookup \
      postgres column column-typed search search-seek; do
    timeout 250 python3 -B -m scripts.bench_queries --bin "$bin" --scale "$scale" \
      --external-bytes "$EXTERNAL_BYTES" --scratch "$run" "$engine" \
      > "$run/adapter-$engine-$scale.json" 2> "$run/adapter-$engine-$scale.log"
  done
done
```

Each invocation is independent. Run only the named commands for available
providers and keep failures and logs separately. A missing dependency
leaves that provider unqualified. The application check repairs a missing
rotation member, reopens the old pin, changes page size, rejects changed
predicates under a cursor and verifies cross-file packet offsets and span
digests against the fixture bytes. A byte mutation then requires a source mismatch
and persistent quarantine even after restoring the original data. A separate 36-page trial includes IPv6,
unsigned 64-bit and signed 128-bit extrema, adjacent values above 2⁵³,
null groups, ties and midnight overlap. All six providers agreed on these
pages and on 25 Modbus and 22 DNP3 spans in local CLI, HTTP and headless
Chrome 159.0.8154.58 trials. The browser check groups by transport, opens
both TCP results and verifies the selected source records.

The [v2 benchmark](../../scripts/bench_queries.py) retains the ten original
plans, adds high-cardinality grouping, a rare paged predicate and an IPv6
miss, and checks every page before and after restart. The
[independent evaluator](../../scripts/session_reference.py) reads the native
ledgers directly, computes cumulative counters and evaluates the public
requests without the application compiler or index builder. Coverage applies
to the entire snapshot. Each candidate supplies the links for both verified
exports. The two scales had 2,453 and 14,668 observations, yielding 89 and
457 pages per pass. The four-reader batch uses the ten original plans.
The `workspace` section remains the in-memory SQLite control. Separate
application receipts record CLI publication, HTTP first and subsequent
pages, and snapshot switches.

### Warm application searches at 14,668 sessions

The [HTTP benchmark](../../scripts/bench_session_http.py) publishes the
selected view, warms the desktop owner and alternates two requests. One
looks up the rotated Modbus session. The other uses the first page's
cursor to fetch rows 101 through 200 in default order. All six providers
matched the independent reference, including links, coverage and cursors,
on every request.

Each cell gives the **exact / continuation** medians in milliseconds for
eight calls each on one Linux host, with filesystem caches left intact.
The HTTP time includes a new authenticated loopback connection, native
dependency checks and response decoding. It contains the adapter time
(`Index.search`), which in turn includes inventory checks, any ordered
comparison and the query. The columns overlap. A dash means the warm
path skipped that step.

The baseline predates private file images and point-in-time searches.

| Provider | HTTP | Adapter | Manifest and file checks | Ordered comparison |
| --- | ---: | ---: | ---: | ---: |
| In-memory SQLite | 25.40 / 28.85 | 0.10 / 1.94 | — | — |
| SQLite file | 41.61 / 43.87 | 14.46 / 16.17 | 14.31 / 14.17 | — |
| DuckDB over Parquet | 31.65 / 36.20 | 4.34 / 9.24 | 0.40 / 0.40 | — |
| PostgreSQL | 68.70 / 71.82 | 38.61 / 41.02 | 0.11 / 0.13 | 34.52 / 36.59 |
| ClickHouse | 99.93 / 102.70 | 72.38 / 74.20 | 0.12 / 0.11 | 63.70 / 64.39 |
| OpenSearch | 556.95 / 542.47 | 529.49 / 514.37 | 0.11 / 0.11 | 521.18 / 502.01 |

Each persistent local read hashed 26,284,032 SQLite bytes or 512,188
Parquet bytes. Each service rechecked all 14,668 rows, comprising 5,009,854
bytes of non-null ASCII field values. PostgreSQL used one SQL statement
for that comparison and seven other explicit statements including setup
and authorization. ClickHouse sent 641 bytes and received 5,816,566 in
one verification request. OpenSearch sent 3,314 bytes and received
12,918,323–12,918,324 across 15 verification requests. Both HTTP services
also made a version request and a query. OpenSearch made one more request
for the continuation boundary. HTTP byte counts cover service bodies only.
PostgreSQL wire bytes and implicit transaction messages were unmeasured.

With private snapshots, repeating the same eight alternating pairs on the
three changed providers produced the following medians in milliseconds.
Each provider returned the same result digest. The first open and lease
renewal still pay the full audit cost.

| Provider | HTTP exact / continuation | Adapter | Manifest and file checks |
| --- | ---: | ---: | ---: |
| SQLite file | 25.12 / 27.25 | 0.20 / 1.64 | 0.10 / 0.09 |
| DuckDB over Parquet | 30.10 / 35.92 | 3.76 / 8.84 | 0.14 / 0.11 |
| OpenSearch | 30.99 / 37.73 | 6.11 / 12.67 | 0.08 / 0.08 |

Warm file requests hashed zero view bytes. Within one lease OpenSearch
made only the version check, query and optional continuation boundary
request. PostgreSQL and ClickHouse still audit all rows per request.
These serial, same-process samples include instrumentation overhead.
They cannot establish tail latency or performance during concurrent ingest.

### Measured layouts

All 30 local processes returned success with matching normalized rows,
full pages and opened bundle digests within each scale. These runs used a
Linux x86-64 host with Python 3.14.4, SQLite 3.46.1, DuckDB 1.5.6,
PostgreSQL 16, ClickHouse 26.3 and OpenSearch 2.19.3. Raw JSON includes
the actual binary digests. Rebuilds can change the pin and therefore the
page digest. Compare like builds.

Both byte columns cover just the file, PostgreSQL relations, active
MergeTree parts or primary shard store, excluding shared evidence. At
scale 6 the reference results alone have a 22,284,092-byte JSON encoding.
The remaining columns are milliseconds at scale 6. Query columns give
medians of eight same-process calls. Selective means TCP and responder
port 502. Group means grouping by transport. Load starts with 5,640,551
bytes of normalized keys ready. Reopen includes service restart where
applicable and excludes the subsequent full page check.

| Layout | Bytes at scale 1 | Bytes at scale 6 | Load | Exact | Selective | Group | Reopen |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `sqlite` | 4,472,832 | 26,341,376 | 101.586 | 0.030 | 3.879 | 0.747 | 1.821 |
| `sqlite-composite` | 3,076,096 | 18,194,432 | 145.176 | 0.017 | 0.049 | 0.726 | 1.624 |
| `sqlite-scan` | 1,327,104 | 7,856,128 | 52.529 | 0.935 | 1.099 | 2.674 | 1.638 |
| `duckdb` | 202,876 | 1,071,509 | 87.865 | 1.602 | 1.967 | 0.833 | 7.437 |
| `duckdb-native` | 536,576 | 1,323,008 | 427.627 | 2.077 | 1.311 | 0.776 | 6.628 |
| `parquet` | 87,959 | 512,188 | 262.997 | 2.557 | 1.754 | 0.985 | 6.422 |
| `parquet-time` | 87,972 | 512,202 | 267.611 | 2.297 | 1.559 | 0.894 | 7.709 |
| `parquet-snappy` | 124,699 | 585,389 | 273.318 | 2.643 | 1.875 | 1.023 | 7.428 |
| `parquet-plain` | 336,230 | 818,442 | 250.910 | 2.514 | 2.208 | 1.096 | 7.648 |
| `parquet-lookup` | 202,647 | 1,179,836 | 372.844 | 2.140 | 1.721 | 0.943 | 20.110 |
| `postgres` | 5,038,080 | 30,031,872 | 210.139 | 0.162 | 0.352 | 8.619 | 541.382 |
| `column` | 205,410 | 1,191,479 | 152.916 | 2.938 | 3.555 | 2.053 | 958.822 |
| `column-typed` | 197,910 | 1,033,577 | 145.787 | 3.661 | 3.844 | 2.207 | 924.637 |
| `search` | 894,824 | 5,138,956 | 1459.167 | 1.419 | 1.918 | 1.489 | 7772.295 |
| `search-seek` | 796,303 | 4,557,655 | 1455.447 | 2.307 | 3.800 | 2.592 | 7966.341 |

The in-memory SQLite workspace in the scale 6 SQLite process needed
456 ms for its first search and 24.9–25.4 ms for five warm ones including
native checks. The benchmark file is an additional copy of what normally
lives in memory. The composite variant replaced eight secondary indexes
with four. Its selective plan used both transport and port, while the
single-field control used responder port and a residual filter. Both
endpoint plans used two index branches and a temporary sort. The
composite interval plan scanned the primary index. Keep the offline default
until the interval and endpoint tradeoffs are justified for actual captures.

The `duckdb` control includes CSV conversion into all-text Parquet. The
`parquet` writer reduced the resulting file by 52.2% at scale 6. Adding
a SQLite key-to-row lookup cost 667,648 bytes and increased reopen time.
The scale 6 `parquet-lookup` rerun recorded both exact-query plans under
`plans.exact`. SQLite used the `positions` primary key and DuckDB applied
the resulting `file_row_number` list alongside the session predicate.
The warm median was 2.164 ms across eight calls. Earlier receipts showed
only the generic DuckDB plan for that lookup.
Keep the single file for optional history trials. These inputs fit in one
row group, so they cannot distinguish group sizes, day partition pruning
or compaction policies. The PostgreSQL control generated 34,555,560 WAL
bytes and used 8,724,480 bytes for its endpoint index. The measured time
correlation was only 0.17. Evaluate a BRIN time index on a physically
time-ordered workload.

The typed ClickHouse candidate reduced active storage but did not improve
warm exact lookup in this run. The compressed OpenSearch seek variant
reduced primary storage while its boundary lookups increased total HTTP
requests from 1,617 to 1,915 before restart. Retain PostgreSQL for an
optional single shared database trial. A second query service needs
representative concurrent ingest and a measured latency or cost advantage.

These timings include shared-host interference. Embedded and service
processes sometimes overlapped, host caches were left intact, and memory
limits differ by engine. They establish neither tail latency nor a
production service objective. HTTP counters measure bodies and omit wire
overhead. The receipts include available plans, page or column allocation,
worker peak RSS and separate container peaks when reported by the host.
Replicas, network charges, managed recovery, large histories and remote
Parquet range reads remain unmeasured. Use the [cost model](COSTS.md)
with operator rates before changing defaults.

## Local comparison

The following historical controls predate the independent evaluator and
stable OpenSearch IDs. The current command runs the v2 workload.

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
