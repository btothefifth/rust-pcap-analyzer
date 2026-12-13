# Implement portable storage and queries for packet investigations

See the [implementation report](../product/PORTABLE_STORAGE.md) for
commands, measured outcomes, qualification limits and rollback. The
checklist below describes the original acceptance scope.

**Assignment for the implementing agent.** Work on the branch containing this
file. Deliver working code, tests, migration tooling, measured comparisons and
operator documentation. Continue through the work packages below in reviewable
commits. Keep a working offline path throughout. This file is the assignment.
Adding it alone completes none of the implementation milestones.

An investigator must be able to open a capture, browse the packet and session
indexes, inspect basic statistics, select evidence for deeper analysis, and
reopen a finding against the same bytes. A team must be able to run that
workflow on shared infrastructure and choose its own storage engines. A
maintainer should be able to replace one engine without changing the parsers,
the UI, a saved investigation or the meaning of a query.

Optimize **retained storage cost and end-to-end query performance together**.
Protect evidence fidelity, bounded execution and reproducibility as hard
constraints. Prefer the smallest set of services that passes the measured
workload. Produce a decision for each deployment profile.

**Opening a capture must remain practical while detailed decoding is pending
or unavailable.** Local packet and session inspection must also work without
historical analytics or shared services. Show exactly what has been examined.

## Implementation sequence

Deliver the seven work packages in the following nine reviewable slices.
Test correctness, limits, recovery and compatibility in each slice. Start the
portable session work alongside the desktop work once both have a baseline.
Keep optional service qualification independent of local delivery.

| Slice | Observable result | Work packages |
| --- | --- | --- |
| 1 | Reproduce the [mixed capture](#mixed-capture-regression), expose terminal failures and establish independent reference results. | 1, 6 |
| 2 | Write compact event batches within the workspace reservation, including during ingestion. | 2, 3 |
| 3 | Browse packets and sessions during analysis and request detail on demand. | 2, 3, 6 |
| 4 | Switch between SQLite and DuckDB for the same session request from CLI and browser through verified packet export. | 1, 4 |
| 5 | Compare sealed blocks, Parquet and hybrid layouts and publish verified generations. | 2, 3, 4 |
| 6 | Exercise PostgreSQL workspace state and versioned object storage together locally. | 2, 4 |
| 7 | Qualify ClickHouse and OpenSearch separately for workloads that could justify them. | 4, 6 |
| 8 | Reuse scoped graph relationships and verify each contributing observation. | 5 |
| 9 | Rehearse migration, restart and rollback with the selected providers and report costs and limits. | 6, 7 |

### Work package reference

1. [Establish a common contract and independent oracle](#work-package-1--establish-a-common-contract-and-independent-oracle)
2. [Publish verified generations and control storage growth](#work-package-2--publish-verified-generations-and-control-storage-growth)
3. [Reduce event duplication and speed up field queries](#work-package-3--reduce-event-duplication-and-speed-up-field-queries)
4. [Optimize each physical layout against the same plans](#work-package-4--optimize-each-physical-layout-against-the-same-plans)
5. [Make relationships reusable without losing evidence](#work-package-5--make-relationships-reusable-without-losing-evidence)
6. [Measure cost, speed and operational parity](#work-package-6--measure-cost-speed-and-operational-parity)
7. [Migrate, prove portability and report the result](#work-package-7--migrate-prove-portability-and-report-the-result)

## Start here

1. Read [the operating constraints](../../AGENTS.md), [architecture](../../ARCHITECTURE.md),
   [implementation status](../STATUS.md), [contribution rules](../../CONTRIBUTING.md)
   and decisions on [evidence](../adr/0001-evidence-policy.md),
   [compatibility](../adr/0002-compatibility-at-versioned-boundaries.md),
   [budgets](../adr/0003-budgets.md), [service isolation](../adr/0004-local-projection.md)
   and [query storage](../adr/0005-query-storage.md). Inspect the current tree
   and outstanding changes. Record the working revision in run receipts.
   Reconcile moved files or already implemented features before editing.
2. Trace one single-file import, one rotation with a gap and repair, one live
   recording imported after completion, and one desktop packet analysis.
   Trace a session query, an event field filter, a topology edge and a portable
   case back to original packet spans. Record where bytes are read, copied,
   verified, materialized and retained. Use existing synthetic fixtures and
   the local demo. Use recorded or test-provider inputs for live-path tests.
3. Establish correctness fixtures and baseline receipts before changing defaults.
   Use session search as the first cross-engine contract. Build the remaining
   roles on the same conformance harness. Exercise the complete user workflow
   in addition to isolated benchmarks.
4. Keep the Rust workspace dependency-free under the existing gate. Keep
   optional clients, database drivers, codecs and service I/O outside the
   analyzer crates. Package optional Python dependencies, extensions or worker
   executables separately with pinned versions, integrity checks and a way to
   run from a preseeded local environment. Preserve the standard offline toolchain.
   If a default or format change requires a new architecture decision, supply
   that decision and migration evidence before enabling it.

## What to decide first

Use **Parquet as the first candidate for sealed analytical history**. It is a
file format. DuckDB, a server engine or a cloud query service can read the same
files. Compare the following complete layouts against the current workflow.

| Layout | What it retains in addition to common evidence and required metadata | Question to answer |
| --- | --- | --- |
| Current control | Existing event log, SQLite bodies, native and desktop projections | What do users pay now for each workflow? |
| Compact local | One detailed event representation, a block or offset directory and a narrow SQLite view | Can we remove duplicated bodies while preserving interactive latency? |
| Columnar | Parquet session and event tables with a minimal locator for exact detail | Can Parquet serve history and detail economically on its own? |
| Hybrid | Compressed event detail, narrow indexed summaries and selected Parquet columns | Do the additional columns save enough repeated scans to pay for a second representation? |
| Shared | The cheapest qualifying durable layout plus PostgreSQL workspace state and one selected query service, if needed | How much incremental value does each service add under concurrency? |

The [existing comparison](../search/SESSION_QUERIES.md#near-the-desktop-session-limit)
has 14,668 synthetic sessions. Its indexed SQLite file occupies 26,341,376
bytes and its Parquet file 1,071,509 bytes, about 95.9% fewer bytes. Warm
exact lookups took 0.024 ms and 1.328 ms respectively. The four-reader
40-query workload took 119.7 ms and 20.4 ms. The first Parquet lookup
included lazy setup. These figures describe one repeated session dataset,
with different physical indexes. They exclude captures, event bodies,
replicas, service overhead and most verification costs. The real desktop
session view is in memory. Do not extrapolate the percentage to total disk,
cloud bills, a protocol mix or a live feed. Rerun the control.

## Deployment profiles and local equivalence

Separate qualification from installation. Keep the offline baseline on the
native tools, Python and SQLite. Evaluate DuckDB and Parquet for historical reads.
Start shared operation with versioned objects and PostgreSQL. Add a dedicated
analytics, search or graph service only when the [selection rule](#cost-model-and-selection-rule)
justifies its cost. An unavailable candidate leaves that comparison open
without blocking a separately verified offline improvement.

Ship configuration for these profiles. Give each one an executable local
launcher, a teardown that removes only its disposable resources, a readiness
check, a reproducible fixture run and a description of its limitations.

- **Offline** keeps the current no-daemon CLI and desktop usable on a machine
  without network access. Keep SQLite as the compatibility control. Supply a
  selectable embedded DuckDB path, and measure DuckDB alone and alongside a
  small SQLite index. A reader can use an existing sealed snapshot without
  starting a service. Preserve the current default until a replacement passes.
- **Shared, run locally** is the ordinary integration environment for shared
  features. Run the real production engines on loopback using the existing
  rootless Podman approach. Bring up PostgreSQL for shared state. Exercise
  DuckDB over local files and S3-compatible objects. Test each enabled
  distributed engine with its actual server. Also run a bounded integrated
  stack with the chosen providers together and the real application entry
  points. Sequential isolated tests alone cannot establish this property.
- **Shared, deployed** consumes the same build, profile schema, adapters,
  migrations, typed plans, test corpus and result checks. Change deployment
  bindings, capacity and service identities. Keep AWS as a reference
  deployment. A self-hosted deployment must work through the same contracts.
  No cloud provisioning, paid runs or production data changes are part of this
  assignment. Supply a separately selectable qualification runner and runbook
  for an authorized disposable environment. Record any unrun checks explicitly.

| Role | Local integration target | Shared deployment target | What must still be checked remotely |
| --- | --- | --- | --- |
| Native capture processing | Same Rust binaries and Python worker image with bounded scratch | Same image on batch or container workers, for example ECS or Kubernetes | Worker limits, cancellation, locality, upload lag and retries |
| Evidence objects | Versioned SeaweedFS S3 API, plus a filesystem adapter for standalone use | Same SeaweedFS deployment or versioned S3 general purpose bucket | Version-specific range reads, conditional publication, request costs, lifecycle, access isolation and recovery |
| Embedded SQL and history | Pinned DuckDB build and extensions reading the exact Parquet artifacts | Identical build in a cloud worker reading the same object layout | Remote read amplification, parallelism, spill and cache behavior |
| Shared application records | Real PostgreSQL, matching supported major and closest available minor, extensions, collation and settings | Same PostgreSQL image or RDS for PostgreSQL | Managed privileges, parameter differences, pooling, failover, backups and restore |
| Shared session queries | Start with that same PostgreSQL and DuckDB workers. Also run the ClickHouse and OpenSearch candidates individually | Select a qualifying engine per workload. Keep provider selection explicit | Representative reads during import, partitioning, visibility delay and maintenance cost |
| Columnar server | Pinned ClickHouse server and production DDL | Same self-hosted build or ClickHouse Cloud | Replication, merges, SharedMergeTree differences, network and autoscaling |
| Indexed discovery | Pinned OpenSearch build with production mappings and analyzers | Same build or matching Amazon OpenSearch Service engine family | Managed feature subset, shard recovery, refresh, replicas and limits |
| Graph exploration | Indexed occurrence and edge tables in the selected engine, with the same graph builder and traversal code | Same code and engine. If a separate graph backend earns a place, run its actual distribution locally where available | Provider-specific query semantics and refresh consistency |
| Optional lake SQL | DuckDB validates the files and answers the reference cases | Athena and a catalog can be evaluated for infrequent scans | Athena SQL, catalog publication, scan billing and workgroup behavior require a separate run |

Define one manifest of version pins, image digests, optional packages, DDL
and index template digests, schema revisions and compatibility ranges. Use it
in development, CI and deployment packaging. Record actual server versions,
enabled capabilities, locale, timezone, collations, compression and relevant
settings in every result. Explicitly list permitted differences between the two
environments. A substitute, a different dialect or a managed variant only
qualifies the behavior actually exercised. SQLite cannot qualify a PostgreSQL
migration. A local S3-compatible service cannot certify AWS S3. Never present
a DuckDB result as an Athena run or a local graph engine as proof for Neptune.

### Reference cloud workflow

Start the first shared deployment candidate with versioned objects for
evidence and Parquet, PostgreSQL for application records and generation
pointers, and bounded workers running the same Rust and DuckDB builds as
local tests. Measure PostgreSQL session lookups and DuckDB historical queries
together before adding a continuously provisioned search or analytics cluster.

1. Register a sealed input by immutable version. Persist an idempotent work
   item keyed by workspace, capture chain, member and producer version.
   Start with a PostgreSQL job table or transactional outbox for the shared
   profile so the local stack can exercise the same dispatch logic. If an
   external queue is introduced, treat deliveries as repeatable notifications.
   The durable cursor decides ordering and completion.
2. Give one worker ownership of each chain advancement. Parallelize independent
   chains and bounded replay jobs. Fetch only verified data into a job-specific
   scratch area. Publish native artifacts, then let independent projection jobs
   build the selected tables, objects and indexes. Limit pending work by bytes
   and job count. Measure duplicate deliveries and catch-up after a restart.
3. Route interactive requests through the same typed application handlers.
   Keep short exact lookups separate from queued scans and replay. Account
   for rate limits, cancellation and timeouts. Run scans close to the objects.
   Return bounded pages or a versioned result reference. Avoid transferring
   whole captures to a client for a field lookup.
4. Keep the local loopback service local. Put shared access behind a separate
   service boundary with explicit workspace membership checks, bounded
   concurrency and per-workspace accounting. Keep service identities and
   infrastructure bindings outside the core and saved evidence. Exercise
   the same application checks in local shared tests.
5. Document per-job scale-out, database pool and object-read limits, regional
   placement and recovery. Measure whether on-demand scan workers or a warm
   pool cost less for the actual concurrency and first-result target. Do not
   count stopped compute as zero-cost storage.

## Boundaries for adding and replacing engines

Keep the CLI and loopback server on one application path. Start at
[Workspace](../../tools/desktop/workspace.py), its operation dispatch and
[ingest](../../tools/desktop/investigation/ingest.py). Preserve the separate
[desktop run worker](../../tools/desktop/worker.py) and
[event reader](../../tools/desktop/store.py) contracts. The native catalog,
workspace session index, register projection, packet inspection database and
topology builder have different lifetimes. Give each an explicit owner.

Use small typed interfaces, for example Python protocols in an application
package under `tools/desktop/`. The following names describe responsibilities.
Adapt them to the existing modules. Prefer one tested interface per role over
a universal database API.

| Interface | Operations and ownership |
| --- | --- |
| `EvidenceStore` | Create an immutable version, resolve its descriptor, read a bounded verified range, restore a verified local input. Return version, digest, size and source coordinates. |
| `GenerationStore` | Stage a private manifest, validate the complete inventory, publish with compare-and-swap, resolve and pin an exact generation, list retention references. |
| `ProjectionWriter` | Write bounded canonical batches by stable identity, verify ordered content, seal, report coverage and high-water mark, abandon a failed stage. |
| `SessionReader`, `TransactionReader` | Execute separate validated plans on pinned views. Return typed rows, order keys, group counts and coverage inputs. Keep each observation grain explicit. |
| `EventReader` | Find ordered candidates, retrieve canonical detail and resolve spans with scan, byte and time accounting. |
| `GraphReader` | Query scoped relationships and page through their ordered contributing sessions. Support bounded traversal separately from the existing display. |
| `WorkspaceState` | Persist users, memberships, permissions, cases, annotations and revision checks. Keep the local manifest implementation for standalone installations. |

Construct implementations at the application entry point. Resolve a validated
profile once per workspace or operation lifetime. Inject handles into the
owning services. Avoid global driver state, per-row provider decisions and
provider-specific branches in UI, protocol or domain code. Keep transport,
query compilation, migrations and physical layout with each adapter. One
engine may implement several roles. One role may have several readers.
Choose one authoritative writer per logical dataset.

For example, implement a configuration equivalent to this **proposed** shared
test profile. Treat these keys as illustrative. Supply validated files in the
implementation, including equivalent offline and deployed examples.

```toml
[providers]
evidence = "s3"
generations = "postgres"
state = "postgres"
sessions = "postgres"
events = "indexed_blocks"
history = "duckdb_parquet"
graph = "scoped_edges"

[bindings]
object_store = "evidence_service"
relational = "workspace_service"
```

Resolve named bindings externally. Use the same profile in local and shared
tests. Keep connection details outside saved cases and result identities.
Validate selections against an allowlisted registry and required capabilities
before accepting work. Fail explicitly on incompatible versions, missing
capabilities, unavailable providers or incomplete views. A deliberate alternate
read path must be declared, bounded and pinned to equivalent data. Report
which path served the request. Never silently change engines, scope or freshness.

**Provider swap test.** Build two independent session projections of the same
pinned snapshot. Switch only the session provider binding in configuration,
then compare complete responses and reopen the same evidence. Repeat for a
different evidence store with the same session engine. Include a negative test
where an adapter lacks a required operation. Document how an outside contributor
can add a driver, schema migration, capability declaration, fixture, cost
collector and conformance invocation without editing the query language or UI.

## Work package 1 — Establish a common contract and independent oracle

Start from [Plan.parse, sql and page](../../tools/desktop/investigation/session_query.py)
and [the SQLite session index](../../tools/desktop/investigation/session_index.py).
Keep the validated expression tree, field definitions, comparisons, bounds,
stable ordering and response builder common. Move dialect-specific compilation
behind the adapter. Keep a portable representation of field, operator, literal
type, null policy, sort keys, group, continuation and resource limits. Use a
different plan type for each observation grain. Preserve public request and
response shapes. No UI feature should emit a query language specific to one
database.

Use one path for every provider.

1. Resolve authorized workspace scope, exact snapshot, query kind and budgets.
   Validate fields and operators even when the underlying collection is empty.
2. Select the published generation for the requested inputs. Bind the reader
   to it for the operation. Attach authoritative coverage and projection
   identity. Never silently mix generations or serve the latest for an older pin.
3. Compile only supported predicates. Bind values and allowlist all identifiers.
   If an operation is only partly supported, a pushed predicate may yield a
   superset. Apply exact residual checks before counting, grouping, sorting or
   limiting. Keep candidate paging distinct from result paging. Reject a plan
   when an exact bounded execution is impossible.
4. Emit deterministic domain results. Keep provider cursors internal. Maintain
   the existing session cursor interface while using an internal seek key,
   pinned point-in-time read or offset as appropriate. A seek key must include
   every tie-breaker and null placement. Require a versioned migration for any
   public change. Validate authorization on each request regardless of cursor.
5. Resolve a selected hit through [native drill-down](../../tools/desktop/investigation/drilldown.py)
   and [session export](../export/CONTRACT.md). A result links to the pinned
   input and session. It can never replace record verification.

Build an independent, deliberately simple reference evaluator over small
fixture rows. Derive expected rows and spans from fixture specifications and
known bytes. Avoid importing a candidate compiler, expression renderer or
index builder into the oracle. Reuse the legacy path for differential tests.
Extend [bench_queries](../../scripts/bench_queries.py) beyond the current
SQLite oracle, empty coverage arguments and full pagination of only
`all_rows`. Compare every page of every plan, errors, links and nonempty
coverage before and after reopening. Opening fixtures on the reference
workspace alone does not qualify the candidate. Use links from each candidate.

### Required invariants and regression cases

| Area | What must be preserved | Small falsifying test |
| --- | --- | --- |
| Evidence | Immutable input digest, one-based packet ordinal, raw record offset, original clocks and exact source spans. Keep capture point, section, interface, VLAN and tunnel scope. | Identical bytes at two capture points stay distinct. Flip a referenced byte or change a source version and require a typed failure. |
| Sessions | Latest cumulative record per input and session across rotations. Count both directions once. Preserve unassigned frames and gaps. | Import a missing member later. Reopen both pins and compare counters, ordered rows, replay and the old gap. |
| Numbers and nulls | Preserve raw clock ticks, resolution and offset. Exact projected signed 128-bit nanoseconds and unsigned 64-bit counters must round-trip. Keep ordered ASCII keys where a dialect lacks the required domain. Ordinary comparisons with missing values remain unknown under negation. | Include minimum and maximum values, adjacent values beyond floating point precision, negative times, unknown timestamps and nullable close flags. Never coerce unknown to zero. |
| Ordering and pages | Canonical IP text ordering, nulls last in both directions, ascending input and session tie-breaks where applicable and a null group. Bind session cursors to query and snapshot. | Change page size mid-read, use ties across pages, reverse a nullable sort, reopen after restart and reject changed predicates under an old cursor. Check grouped continuation too. |
| Time and scope | Session overlap uses `first_ns < end AND last_ns >= start`. Desktop event bounds are inclusive and must apply to one contributing packet. Address and port must describe the same endpoint. | Two packets straddling a window with neither inside cannot satisfy an event filter. Cross-match an IP from one end and the port from the other and require no hit. |
| Decoded fields | Preserve case, literal scalar comparisons, array position, presence including null, exact integer ordering, candidate and byte budgets. | A page can scan only misses and still return `has_more`. Check `scanned`, `next`, lookahead and the first later match. Include a value above the single-event allowance. |
| Transactions | Predicates must hold on one register item. Keep both halves of a combined read/write distinct. Keep interpretations separate from wire values. | Split conditions across items, test a stacked VLAN, an untimed candidate, available versus complete replay, eviction and a stale cursor. Pending coverage cannot be reported as zero observations. |
| Graph | Keep scoped identities, direction evidence, annotations, ordered contributors, unknown time, gaps, partial coverage, overflow counts and replay revisions. | Replay after the graph was opened without changing the snapshot. The stale edge must return `projection_changed` when its contributions changed. |
| Cases | Portable packages retain the original references and their dependency closure. | Remove a disposable view, then export from the retained source and independently reproduce the two split-field demo findings offline. |

Follow the detailed contracts for [session queries](../search/SESSION_QUERIES.md),
[desktop filters](../product/DISPLAY_FILTERS.md), [transaction coverage](../search/TRANSACTIONS.md),
[predicates](../search/TRANSACTION_PREDICATES.md), [replay keys](../product/replay-jobs.md)
and [case packages](../cases/PACKAGES.md). Test both the invalid case and
its nearest valid neighbor. Include a mutation that drops one matching row
from an otherwise plausible index. A check that only validates returned hits
cannot detect that omission.

## Work package 2 — Publish verified generations and control storage growth

Trace [the index chain](../index/CHAIN.md), [catalog publication](../search/CONTRACT.md),
[repository state](../../tools/desktop/investigation/repository.py),
[snapshots](../../tools/desktop/investigation/snapshots.py) and the
[service rehearsal](../product/SERVICES.md). Use an explicit publication
protocol for filesystem, SQL, object and search implementations.

1. Commit native evidence independently. Preserve source version, digest,
   immutable ledger, record ranges, receipts, producer identities, chain
   cursor and repair history. Keep session listing and basic packet statistics
   available without waiting for full protocol replay or a remote index.
2. Derive a deterministic build identity from inputs, snapshot, producer,
   schema, layout and settings. Stage bounded batches under private generation
   IDs. Make retries idempotent and verify prior results on an ambiguous
   response. Resume from a committed checkpoint. Do not hold a database
   transaction open across service I/O.
3. Verify the entire ordered ID and content inventory, counts, coverage,
   generation parents, ranges and digests against native expectations.
   Include nonmatches and gaps. Preserve the existing projection manifest
   hashing contract. Seal files or indices and validate them after reopening.
4. Publish one complete manifest pointer using the previous revision as the
   compare-and-swap condition. Reject stale writers. A failed swap grants no
   visibility. Keep evidence commit position distinct from searchable
   position. Return publication lag, pending work and the selected revision.
   When a query needs multiple views, resolve a consistent set or explicitly
   fail. Readers already holding a pin must remain consistent during repair.
5. Test process interruption before and after each boundary, duplicate delivery,
   lost acknowledgements, a late member, short reads, corruption, cancellation,
   exhausted space, conflicting writers, interrupted compaction and rollback.
   Preserve working readers throughout. Use an explicit previous-generation
   pointer for rollback. Reconcile stranded stages with the durable journal.

S3-compatible storage must preserve exact version IDs, lengths and SHA-256
alongside provider validators. ETags alone cannot establish byte identity.
Use version-specific reads and conditional writes. Verify a full restored
object before trusting a local copy. A range-only path needs a verified
manifest covering the requested ranges and their boundaries. Otherwise fall
back to a bounded verified restore or reject. Do not assume an engine reading
a mutable object key honors the manifest version. Use immutable generation
keys with verified reads or a verified local staging copy. Resolve files from
the manifest instead of a prefix listing. Batch adjacent range reads when
bounded and measure bytes overfetched.

Profile the [selective catalog reader](../search/CONTRACT.md#selective-query-cost).
A fresh selective lookup still verifies the whole visible projection. Test
reuse of a verified, immutable generation across calls. Key it by all
dependencies and exclude mutable sources without equivalent integrity checks.
A pathname, modification time or TTL alone is insufficient. Keep a full audit
and compare its results with every shortcut. Preserve warm-query receipt and
executable checks. A changed dependency must invalidate or refuse the cache.

Treat retention as a reachability problem. Protect original evidence, case
dependencies, receipts, rollback generations, active readers, pending repairs
and unpublished committed work. Keep offline cleanup semantics unless a
separately tested reader coordination protocol exists. Demonstrate compaction
and dry-run cleanup on disposable fixtures only. Show exactly what becomes
reclaimable, when and why. An expired search generation may return
`projection_unavailable` while original exports remain reproducible. Never let
automatic expiration of a derived view expire referenced evidence.

### Progressive inspection

Offer three explicit modes in the desktop. Evaluate progressive analysis as
the default after compatibility, recovery and performance checks pass.

| Mode | Available work |
| --- | --- |
| Quick inspection | Browse native packet and session indexes, basic counts and unassigned frames. Decode a selected session on demand. |
| Progressive analysis | Open the same views, prioritize selected evidence and publish background decoding progress in committed batches. |
| Full evidence analysis | Process the entire requested scope and verify the final bindings. Report gaps, unsupported inputs and limits separately. |

Keep the native session identity and replay scope explicit. A port hint or
an undecoded session cannot satisfy a decoded-field query. Show coverage,
pending work, cancellation and the last committed position. Keep unresolved
matches distinct from an empty result. Reuse [verified replay jobs](../product/replay-jobs.md)
where their input, producer and scope match.

Pause the decoder with unrelated sessions pending. In the browser, select
an indexed packet, scroll, follow its session and open its original bytes.
Resume, cancel and reopen in separate trials. Confirm that published evidence
stays readable and that a provisional result never acquires a complete label
on cancellation, restart or a snapshot switch.

## Work package 3 — Reduce event duplication and speed up field queries

The [event projection](../../tools/evidence/index.py) stores canonical event
bodies in SQLite. The desktop worker also appends canonical wrappers to
`events.ndjson`. Preserve existing schemas, live recording, watcher semantics,
receipts, export and verification. Build a **separate, versioned desktop
representation** with an incremental writer and a verified seal. Keep the
legacy reader and writer during evaluation.

### Bound the write path before sealing

The worker can exhaust its SQLite allowance before it reaches the seal.
Start with a narrow provisional index over verified offsets in the append
log. Compare writing independently readable compressed blocks as batches
arrive. Keep one authoritative source of canonical lines for each committed
range. Reserve space for any required original log, WAL, checkpoint, block
directory, pending batch and overlapping representations before admitting
work. Track each component's peak and the simultaneous workspace peak.
Test a tight reservation with concurrent readers. A final file that fits
after compaction does not establish that ingestion fits.

Extend the [worker lifecycle tests](../../tools/tests/test_next_lifecycle.py)
around the log flush, index commit, checkpoint and seal. On interruption,
read only the last consistent committed prefix. Inject a short write, an
exhausted page allowance and a busy checkpoint. Preserve the source, prior
published generation and exact committed counts. Expose the failed stage,
limiting resource and actionable error through job status and the browser.
Test cancellation independently of failure. Keep the existing workspace
ceiling and account for concurrent reservations.

Profile [projection](../../tools/evidence/index.py) and [worker](../../tools/desktop/worker.py)
time separately. Compare one change at a time against the current
[64-event or 256 KiB batches](../product/GUI.md#desktop-indexing-and-failures).

- Remove duplicate JSON bodies from the compact desktop index and skip
  eager `facts` and `facts_lookup` construction there. The [desktop field
  filter](../../tools/desktop/store.py) evaluates the original event. The
  [analytics CLI](../../tools/evidence/index.py) checks the exact schema and
  uses these tables for metadata queries. Preserve its writer, reader and
  verification tests. Measure the savings from each change independently.
- Reuse validated wrapper bytes, batch inserts and measure SQL calls, JSON
  encoding, field extraction, sync and checkpoint costs. Vary batch size and
  checkpoint cadence under fixed memory, durability and visibility limits.
  Consider moving projection work into Rust only for a measured residual cost.
- Maintain packet and protocol summaries incrementally with committed data.
  Compare distinct frame counts and byte totals with a full scan. Keep the
  bounded legacy overview and its partial indicators available. Test reads,
  scrolling and cancellation during writes, including cross-batch references.

### Compare detail and query layouts

- Keep the provisional append log and current batch visibility rules. Verify
  the event chain, terminal count, source length and digest before completion.
  An uncommitted tail cannot become visible after a crash. Leave the
  [live import contract](../product/LIVE_IMPORT.md) intact.
- Start with direct offsets into canonical NDJSON and independent Zstandard
  frames targeting 256 KiB of whole, uncompressed lines. Compare zlib, LZ4
  and Zstandard at 64 KiB, 256 KiB and 1 MiB with fast and moderate settings.
  Record actual levels. Bound offsets, decompressed bytes, memory, cache size
  and outstanding I/O. Isolate a larger allowed record in its own block and
  refuse records beyond the existing line limit.
- Separate serialization from compression. Hold the codec and block target
  fixed when comparing canonical JSON with a structured binary candidate
  such as MessagePack or Protocol Buffers. Charge any schema, dictionary or
  side data needed to reconstruct the exact original lines. Compare columnar
  detail separately. Test [SQLite JSONB](https://www.sqlite.org/json1.html#jsonb)
  as an optional SQLite-local alternative to text bodies on supported builds.
  Keep portable exports independent of that internal encoding. Reject any
  replacement that changes ordered events, exported bytes or source spans.
- Record generation, codec and format version, sequence bounds, object or file
  locator, compressed offset and length, uncompressed length, record offsets,
  checksums and cryptographic binding to the verified log. Keep record order,
  exact wrapper bytes and line endings reproducible. Exercise first, middle,
  last, cross-block selections, truncation, reordered blocks and an incorrect
  directory entry. Verify the exported log against the original digest.
- Retain narrow typed columns, links to packets and sessions, spans, relations
  and detail locators. Bind a local row ID to its generation and original
  sequence. Store the block ID, offset, record length and original body byte
  charge separately. Rebuild with different local IDs and verify that saved
  links, reverse byte lookups and page boundaries still agree. Update event
  pages, detail, packet views, exports and [protocol statistics](../../tools/desktop/observed_protocols.py).
  Project the selected protocol list and transport where required. Preserve
  distinct frame counting, work limits and partial indicators. Keep the
  independent evidence CLI compatible. Count detail reads and decompressed
  bytes. A packet list or summary served entirely by projected fields should
  read zero detail blocks.
- Add typed indexes for measured hot paths. Try `(protocol,seq_sort)`,
  `(session,seq_sort)` and a small set of `(path,type,value,sequence)`
  lookups. Check existing indexes before adding any. Preserve array indices
  and distinguish absent, null and container. The bounded flattened
  `primitive_facts` projection omits information and cannot prove arbitrary
  field absence. Track index completeness per path and segment.
- For the existing API, use a narrow ordered candidate stream including
  original body sizes to account for scanned misses, byte charges, cursor
  advancement and lookahead. Avoid loading a body when an exact indexed test
  rules it out. Recheck uncovered or ambiguous candidates with the reference
  predicate. A faster page contract needs a new version and parity tests.
- Let the UI continue a sparse search across empty candidate pages under
  explicit cumulative work and time limits. Stream matches as they arrive,
  allow cancellation and preserve the continuation on a budget stop. Test
  that switching filters discards late replies from the previous search.
- Publish the compact form only after round-trip verification. Ensure exactly
  one retained copy of detailed decoded content where the contracts allow it.
  If an external receipt or case requires the original log, retain it and
  charge both copies. Keep the old generation available for rollback. Measure
  staging overlap, including log, database, block files and migration scratch.

## Work package 4 — Optimize each physical layout against the same plans

Implement the SQLite control, DuckDB/Parquet and PostgreSQL paths behind the
application contracts. Extend the existing ClickHouse and OpenSearch experiments
into opt-in adapters for the capabilities they actually pass. Keep them
individually selectable. Test the baseline plus one change at a time. For
each layout, supply DDL or writer settings, migration, plan evidence and the
incremental cost of each index. Record failures as results.

### SQLite event layout

Compare ordinary [rowid and WITHOUT ROWID tables](https://www.sqlite.org/withoutrowid.html#when_to_use_without_rowid)
one table at a time, starting with `events`. Test wide bodies and compact
locators independently. Preserve key uniqueness and explicit `NOT NULL`
constraints when changing layouts. Check null and duplicate key refusal.
Hold page size, insertion order, transaction boundaries and secondary indexes
fixed. Include the cost of implicit indexes and compare ordered logical rows,
build time and random reads after reopening.

Record the SQLite version, page size, page count and freelist. Where
[`dbstat`](https://www.sqlite.org/dbstat.html) is available, run this query on
each control and candidate after the same checkpoint. Otherwise record the
missing breakdown and retain whole-file measurements.

```sql
SELECT name, pagetype, count(*) AS pages, sum(pgsize) AS allocated_bytes,
       sum(payload) AS payload_bytes, sum(unused) AS unused_bytes
FROM dbstat
GROUP BY name, pagetype
ORDER BY allocated_bytes DESC, name, pagetype;
```

Report overflow pages and unused bytes by table and index. Unused space is
already included in allocated bytes. Reconcile totals with the database file
and account for WAL and temporary space separately.

Benchmark each encoding independently before combining winners.

| Candidate | Required invariant |
| --- | --- |
| 32-byte digests where needed, dictionary IDs for repeated names, statuses and paths | Recover exact public values across rebuilds. Count dictionary storage and lookup cost. |
| Native integers or order-preserving binary keys for sequences, counters, clocks and measurements | Preserve unsigned 64-bit and signed 128-bit domains, ticks, resolution, offset, nulls and ordering. Check both sides of the signed 64-bit boundary. |
| Packed IPv4 and IPv6 addresses | Retain family and scope. Compare results against canonical text ordering, including ties and deep pages. |

### SQLite and native views

Measure the current in-memory session build, the file-backed benchmark and
a reusable read-only view built explicitly at publication. Include time to
first result, snapshot switches and rebuilds. Respect the current 16,384
session and 32 MiB session-view limits. They are distinct from per-command
ingest, transaction projection and graph limits. Reads must not silently
create sidecars. Any scale change needs its own budget and compatibility tests.

Inventory the existing single-field indexes with input and session suffixes.
Use [EXPLAIN QUERY PLAN](https://www.sqlite.org/eqp.html) with representative
selectivity. Try a covering path for transport plus responder port and separate
initiator and responder access paths for address, port and time. Account for
both ends matching, nulls and stable ordering. Compare a composite index,
two indexable branches with exact deduplication, and a scan for low-selectivity
filters. Check temporary sorting, B-tree pages and build cost. Avoid maintaining
a redundant prefix index without measured benefit. Preserve the portable
encoded-key control when testing narrower numeric or binary representations.

### DuckDB and Parquet

- Replace the benchmark's temporary CSV path with a measured, bounded typed
  batch writer candidate. Retain the original CSV path as a control. Compare
  DuckDB native tables, direct Parquet reads and Parquet with a tiny lookup
  sidecar. Use the same files, writer version and schema in both environments.
  Keep an explicit object inventory and a single publisher for immutable files.
- Separate session summaries, recurring event fields and detailed observations
  by access pattern. Keep original frame references. Avoid exploding nested
  arrays into every row. Compare integer widths, binary identifiers and
  dictionary encoding for repeated categories. Retain canonical sort keys
  and prove lossless round trips, including unrepresentable timestamps.
- Start unpartitioned for small snapshots. For history, compare coarse
  workspace and time partitions, then add a capture-point partition only
  when it prunes enough reads. Never partition by session ID. Keep untimed
  data addressable. A session can span days. Use verified interval statistics
  including maximum end time or an overlap index so start-day pruning cannot
  remove a matching older session. Test midnight, late data and corrections.
- Compare time-first and transport-then-time clustering, plus an endpoint
  layout only for a proven lookup workload. Sweep representative row groups
  such as 16,384, 65,536 and 122,880 rows on datasets large enough to use
  multiple groups. Target roughly 32 and 128 MiB files in a bounded scale
  tier only. Tiny fixtures cannot establish a useful group size. Start with
  uncompressed, Snappy and Zstandard variants when supported. Record actual
  encoded sizes, min/max pruning, dictionary use, bytes fetched, row groups
  scanned, requests, decompression CPU, spill and concurrent memory.
- Compare many small files against compaction into a new sealed generation.
  Preserve active pins and avoid rewriting untouched data. Use column and
  filter pushdown. Verify actual plans and bytes, including footer and range
  requests. For a remote scan compare direct reads with a bounded local cache.
  Keep only a file layout that improves total cost at the required latency.

See [Parquet tuning](https://duckdb.org/docs/stable/data/parquet/tips),
[DuckDB concurrency](https://duckdb.org/docs/stable/connect/concurrency)
and [Athena layout guidance](https://docs.aws.amazon.com/athena/latest/ug/performance-tuning-data-optimization-techniques.html).
Check features against the pinned build. Treat each reader as independently
qualified, especially when extensions, data types and file statistics differ.

### PostgreSQL

Implement the shared state provider for user records, memberships, role and
workspace permissions, case metadata and versioned annotations. Preserve local
manifest and package compatibility. Keep raw capture data outside these tables.
Use stable workspace-scoped keys, foreign keys, revision constraints and short
transactions. Test two writers updating one revision, retry after an unknown
commit result, member removal, and access isolation between two workspaces.
Apply scope to evidence resolution, exports, graph contributions and caches as
well as search. A local database must exercise the same constraints and
migrations as the deployed one.

Also trial **PostgreSQL as the only shared database** for session summaries
before paying for a second server. Test unique keys over generation, input and
session within a workspace. Benchmark B-tree equality prefixes on workspace,
generation and common endpoint predicates, followed by the range column and
stable keys. Compare a BRIN time index only where physical order is correlated.
Test partial indexes on frequent selective subsets and limited covering
columns. A two-sided interval predicate may still need a residual check.
Measure [actual plans](https://www.postgresql.org/docs/current/using-explain.html),
buffer hits, fetched rows, sort spill, vacuum cost, WAL bytes, relation and
index sizes, connection wait, write throughput and replay lag. Use deterministic
text collation for canonical keys. Avoid unbounded indexes on arbitrary JSON.

### ClickHouse

Keep the current string-based MergeTree control. Compare native numeric
columns and low-cardinality dimensions where lossless. Benchmark plausible
[sort keys](https://clickhouse.com/docs/best-practices/choosing-a-primary-key)
such as workspace, capture point, transport, time and stable identity against
a workspace and time prefix. Choose from the actual equality and range filters.
Use coarse partitions for lifecycle operations. Avoid a separate partition per
snapshot or endpoint. Measure rows, marks, parts and bytes read, compressed
bytes per column, merge backlog, insert batch size, memory and active plus
inactive storage. Add a projection or skipping index only after measuring
its incremental pruning and write cost.

Use immutable generation membership and deterministic ingestion. A sorting
key alone does not enforce uniqueness. Prove retries, late corrections,
old pinned reads and exact group counts before background merges complete.
Explicitly test the differences between local MergeTree and any managed
[SharedMergeTree](https://clickhouse.com/docs/cloud/reference/shared-merge-tree)
deployment.

### OpenSearch

Use a strict versioned mapping, stable document IDs, typed exact-match fields
and a small allowlist of text fields with demonstrated user value. Disable
unneeded [indexing and doc values](https://docs.opensearch.org/latest/mappings/mapping-parameters/index-parameter/).
Account for stored source and replicas. Keep arbitrary protocol trees and
packet payloads out of the index. Preserve normalized text ordering and
full-range numeric semantics even when adding optimized fields.

Benchmark bulk size, refresh policy, shard count, segment merges, replicas,
per-field bytes, time to visibility and restart. Check individual bulk outcomes,
timeouts and partial shards. Test immutable-generation reads or point-in-time
plus [search_after](https://docs.opensearch.org/latest/search-plugins/searching-data/paginate/)
for deep pagination and composite continuation for groups. Expired reads
must restart explicitly. Keep the original offset contract for existing
clients. Test negation on missing fields, duplicate sort values, empty pages
and null buckets. Do not require both distributed engines to run a search.

## Work package 5 — Make relationships reusable without losing evidence

The [topology coordinator](../../tools/desktop/investigation/topology.py)
builds quality and replay context. The [graph builder](../../tools/desktop/investigation/topology_graph.py)
then groups sessions. Swapping the session-query database alone leaves that
work intact. Instrument these phases separately. Preserve the established
[graph semantics](../product/TOPOLOGY.md) and [sensor uncertainty](../product/SENSORS.md).

1. Model each observation with input, session, replay key, observation point,
   packet scope, endpoint pair, transport, protocol, direction basis, timing,
   counts and evidence link. Endpoint identity includes observed address,
   capture point and scope. Service identity adds transport, port and decoded
   unit where present. Keep device associations as independently versioned
   operator assertions with validity intervals. A repeated address is
   insufficient to merge devices.
2. Build a replaceable edge projection per compatible view. Preserve the
   existing unordered endpoint grouping per input, transport and protocol,
   directional counts and conflict states. Keep a separate ordered membership
   relation to contributing sessions. Index both endpoint directions and
   membership lookup. Avoid storing duplicate full observations on each edge.
3. Apply scope, interval and coverage rules before aggregation. Preserve
   whole-session totals for overlapping sessions and the untimed list. A
   partially untimed session cannot silently acquire a dated asset identity.
   A bucket summary needs exact boundary rechecks. The interval between first
   and last observation proves no continuous activity. Ordered paths require
   dated witnesses for every hop. Report ambiguous order and coverage gaps.
4. Include snapshot, builder and schema identities, filters, annotation
   revision, quality, replay set and contribution digests in validation.
   Preserve the graph builder identity check when moving code. Handle old
   pins through a compatible reader or a clear refresh error. Stale edge links
   must fail even if a replay changed without an input snapshot change.
5. Add a bounded common-neighbor and two-hop operation in a separate versioned
   query contract. Preserve the existing topology API, default 100 nodes and
   edges, maximum 500 each, maximum detail page of 200 and 65,536-session
   scan cap. Bound visited edges, expansion, duration, memory and results.
   Expose overflow and verification status. No hidden truncation.
6. Compare the existing renderer, scoped indexed observations, an optional
   reusable edge table and a compact in-process adjacency representation.
   Compare a temporary graph for one filter with reusing a verified materialized
   graph. Test high-degree entities, low and high repetition, late edits,
   eviction, new replays and many distinct windows. Measure build and invalidation
   cost and time to verified evidence as well as traversal time.

For a portable **synthetic query experiment**, generate 20,000 unique unordered
pairs among 4,000 integer entities, including a few busy entities. Keep the
pairs fixed across 20,000, 60,000 and one million occurrences by sampling
repeats. The largest is an isolated bounded benchmark outside desktop limits.
Use the same 100 seeded starts for distinct neighbors within one or two hops.
Interleave ordinary joins, neighbor-first indexed joins and cached pair queries.
Compare every answer to independent sets. Capture plans and separate cache
builds. Inspect second-hop scans before forcing any join order. Recover the
build cost after approximately
`ceil((build + refresh cost) / mean saving per equivalent query)` queries in
one cache lifetime, using consistent units. If the saving is nonpositive,
there is no break-even. Do not use the synthetic undirected case to infer
chronology, a graph-server speedup or application latency.

Evaluate an optional graph engine only where recurring variable-depth,
multi-entity queries still miss the workload targets. Compare the same scoped
queries and evidence witnesses. Include refresh, operational cost and removal.
An embedded experiment such as [DuckPGQ](https://duckdb.org/community_extensions/extensions/duckpgq)
requires a compatible pinned extension. A local Neo4j trial qualifies that
engine only. Keep topology usable without either. Record the measured reason
to adopt or defer a graph provider.

## Work package 6 — Measure cost, speed and operational parity

Build a repeatable local command that emits versioned machine-readable results
plus a short comparison table. Keep existing invocations working. Run the
same workload and validation code in the selected shared environment with
only bindings, resources and rates changed. Record the exact commands and
all configuration that affects the measurement, excluding private values.

### Controls and workload

- Extend [query benchmarks](../../scripts/bench_queries.py) and the
  [experiment adapters](../../scripts/query_backends.py). Preserve the original
  SQLite file, all-string CSV to Parquet conversion, ClickHouse ordering on
  transport/input/session and single-shard keyword OpenSearch layouts as
  controls. Give tuned variants separate layout IDs. Run candidates in
  separate processes against identical normalized input and check digests.
  Compare adapters and the real application path separately.
- Rerun the two documented session scales and the existing ten plans. Preserve
  the first result, eight warm repetitions, four-reader batch and reopen
  control. Add rare and common predicates, no matches, multiple pages of
  groups, deep continuations, high-cardinality addresses, long strings, IPv6,
  skewed peers, multiple protocols, sparse optional fields, untimed data,
  overlapping intervals and late corrections. Exercise the same rows at
  different cardinalities and file counts. Measure the common and worst
  observed shapes separately.
- Measure cold launch, warm same-pin lookup, snapshot switch, time to first
  browsable packet, session list, statistics, first decoded field, random
  event detail, original range read, replay cache hit and miss, transaction
  and topology queries, case export and independent restore. Break each
  into validation, I/O, engine, decoding, verification and response time.
  Keep application request timing independent of engine timings.
- Extend [catalog scaling](../../scripts/bench_search.py),
  [rotations](../../scripts/bench_rotation.py) and [follow recovery](../../scripts/bench_follow.py).
  Measure steady delivery, burst, slow publication, backlog drain, restart
  and reads during writes. Record seal-to-search lag, oldest queued member,
  queue high-water mark, unprocessed bytes, backpressure and final digest.
  Measure both sustained throughput and the largest stable input rate that
  meets the declared lag target. Keep the [larger scale tier](../../scripts/bench_scale.py)
  opt-in and bounded.
- Use the [local service rehearsal](../../scripts/qualify_services.py) and
  [container lifecycle](../../scripts/local_services.py) as starting points.
  Preserve their synthetic loopback-only boundary. The current rehearsal
  runs services sequentially with tiny bounded pages. Extend coverage to more
  than one page and create a separate integrated profile with bounded aggregate
  resources. Verify complete results across a process restart, server
  replacement, compaction, restore and rollback. Never redirect the existing
  fixture launcher at a remote endpoint.
- Prove the system still opens [offline observations](../product/INTEROP.md)
  from saved Arkime and Zeek data and exports links to the same observations.
  Keep the [process timeline](../product/PROCESS_TIMELINE.md) distinctions
  among a request, acknowledgement and later readback.

### Mixed capture regression

After [disk preflight](#local-checks-and-reproducible-starting-commands),
set `run` to a fresh scratch directory. Generate the
[observer study input](../product/OBSERVERS.md) with
`python3 -B -m scripts.bench generate "${run:?}/mixed.pcap" --mib 1 --shape mixed`.
Check for 1,093,848 bytes, 13,152 packets and SHA-256
`cd8f6858fe040e621938f2f316dae7634643bb3a056f544d7c567a62509f3b29`.
Pin the release binary, `ics-full` profile, run ID and limits. Keep the
standalone index build, in-memory allocation study and actual desktop job
as separate controls. Record any change in event count or encoding.

The standalone run produced 44,406 events, 89.73 MB of NDJSON and a 240.46 MB
SQLite index. A separate in-memory comparison used SQLite 3.46.1, 4 KiB
pages, a run ID of 32 lowercase `b` characters and commits every 64 events.
For each producer, feed the same validated lines through [`ChainReader` and
`_project`](../../tools/evidence/index.py) into two databases. Change only
the `events` table to ordinary rowid storage in the second. Compare all
projected rows in `TABLE_KEYS` order. The valid input rows matched in both
trials. The experiment did not exercise the legacy schema check, which
requires the original table definitions.

| Producer | Events | Fact rows | NDJSON MB | SQLite MB, current → rowid | Event overflow pages, current → rowid | Combined log and database saving |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [Container inspection](../../tools/desktop/worker.py) | 13,155 | 0 | 13.04 | 35.62 → 21.21 | 3,724 → 0 | 29.6% |
| Rust `ics-full` | 44,406 | 691,728 | 90.80 | 240.89 → 217.41 | 21,457 → 10,272 | 7.1% |

The full control used 128.41 MB for `events` and 96.67 MB for the two field
structures. Log plus database totaled 331.69 MB, about 303× the input.
The rowid variant alone still exceeded the worker's SQLite allowance.
Independent 256 KiB groups compressed with zlib level 1 reproduced both
log digests after decompression. Their payloads totaled 1.83 MB and 9.16 MB
respectively, excluding directories and integrity metadata. These in-memory
figures exclude WAL, staging and recovery. Repeat with the actual writer,
complete layout and [page accounting](#sqlite-event-layout).

The browser trial timed out waiting for success. With a 768 MiB workspace,
the worker's quarter-share formula allows at most 201,293,824 bytes for
SQLite before page rounding. Applying that cap in memory reproduced
`SQLITE_FULL` at event 40,475. The browser trial did not record the worker's
terminal reason. Confirm it through the actual worker and
[browser test](../../scripts/test_browser.cjs) before attributing the timeout.
Wait for **any** terminal state, capture the reason and committed counts,
and fail the success case immediately on refusal or cancellation. Run the
compact candidate with full Rust `ics-full` decoding under the same 768 MiB
allowance, then force a smaller budget to prove the failure path. Raising
the allowance or the timeout alone does not pass this regression.

Use these initial engineering targets for this fixture only. Record decimal
MB, measure end-to-end completion separately from index construction and
report peak allocation alongside retained bytes. Use the same hardware,
query, output obligations and cache conditions for paired comparisons.

| Measure | Reference observation | Candidate target |
| --- | --- | --- |
| Quick inspection before decoding | 1.16 MB for the principal native index files alone | ≤5 MB total derived storage (about 4.6× input) |
| Selective decoding of the session containing frame 1 | Unmeasured | ≤10 MB including quick inspection and retained replay (about 9.1× input) |
| Full analysis after sealing | 331.69 MB of log and database in the allocation study | ≤50 MB including detail, directories and indexes (about 45.7× input) |
| Full event index build from an existing log | 9.85 s standalone | ≤3 s with the same verification scope |
| Open to first selectable packet in the browser | Unmeasured | ≤500 ms |
| First API page for a missing field | 7 ms for `no_such_name` with `exists` | ≤50 ms and no unexplained regression against the paired control |
| Completed statistics | Legacy scan stopped at 20,000 events | Exact committed totals after completion, visible coverage while pending |
| Browser and evidence | Browser timed out | Successful completion, identical ordered events, spans and exported bytes |

Use the same source denominator for all three storage targets. Measure
selective decoding with background work paused, first on a cache miss and
then on a hit. Verify the 66 frames of the selected session and original
bytes. The provisional 10 MB allowance budgets up to 5 MB for quick
inspection and another 5 MB for this single replay. Report both
total derived storage and the increment over quick inspection. Count the
original capture separately and include mandatory extra copies. Repeat on
larger, less repetitive, fragmented and high-session-count inputs before
choosing defaults. Even 50 MB is a first milestone for this fixture.

### Measurement discipline

Record source, binary, schema and input digests, engine builds, host and
container limits, seed, trial order, reader count, workload mix, compression,
indexes, consistency settings, cache state and plan artifacts. Keep immutable
reference results outside measured storage and report their overhead
separately. Alternate trial order. Compare repeated runs with equal CPU,
memory, storage and concurrency limits. Report process starts with warm
filesystem caches as such. Use an isolated environment for true cold-cache
claims. Never flush a shared host's caches.

Report count, distribution, failures, timeouts and uncertainty. Keep raw trial
times. Use p50, p95, p99 and maximum where sample counts support them. Target
at least 100 independent measured operations for p95 and 1,000 for p99 per
workload and cache state, and disclose correlation and trial variability.
Use raw observations or ranges when samples are insufficient. Eight repeats
or a maximum of three trials cannot establish a tail-latency target. Keep slow
and failed requests in the report.

| Dimension | Required measurements |
| --- | --- |
| Query | Latency by class, successful requests per second, rows examined and returned, bytes read, pages or groups skipped, decompression work, spill, lookahead and time to verified bytes |
| Ingestion | Input MiB/s, packets, events and sessions per second, load and index-build time, commit and visibility lag, retry volume and compaction time |
| Resources | CPU seconds, client and service peak RSS separately, memory limits, temporary space, file and object counts, request counts by type and actual network bytes |
| Retained storage | Source and derived logical bytes, allocated bytes, bytes per session, event and input GiB, compression ratio, incremental index bytes and duplicated content |
| Operations | Peak coexistence during backfill and repair, recovery time, durable position before and after interruption, index rebuild time, data loss or mismatch count and cost to reconstruct |

Produce a ledger per generation and physical storage class. Count captures,
receipts, native indexes, manifests, annotation and case data, event logs,
detail blocks, Parquet, sidecars, row and secondary indexes, WAL, replicas,
backups, old object versions, staged uploads, caches, logs, temporary CSV and
sort runs, inactive parts, compacted generations and retained rollback copies.
Distinguish peak scratch from steady state. Do not count a logical reference
as a physical copy or assume vendor replication is billed twice. Record
marginal costs even when another team owns an existing service.

### Cost model and selection rule

Implement a configurable rate card with currency, region, effective period,
billing unit, included usage, minimum duration, rounding and provenance for
each rate. Keep provider pricing out of business logic. Use measured usage
and operator-supplied rates. Identify estimates and missing inputs. Unknown
cost is never zero. Supply a small synthetic rate-card test with independently
calculated expected totals. Do not present example rates as live prices.

```text
retained amplification = physical retained bytes / original captured bytes
derived amplification  = physical derived bytes / original captured bytes
read amplification     = fetched bytes / useful bytes returned
monthly cost           = time-weighted storage by class and version
                       + provisioned and usage-based compute, including idle
                       + requests, retrievals, billable scans and transfer
                       + separately billed replicas, backups and operations
                       + amortized rebuild and migration costs
```

For zero denominators report absolute bytes and an undefined ratio. Account
for each billable item once. Distinguish GB from GiB and billed from observed
bytes. Include lifecycle transitions, minimum storage charges, retrieval
delay, cross-zone traffic and request rounding. Reconcile the totals against
the inventory. Report per retained input GiB-month, per million observations
and per thousand successful queries, with fixed and marginal costs separated.

Model at least a single workstation, an intermittent shared team and a
continuously active service. Sweep short, medium and long retention, for
example 7, 30 and 180 days, and low versus high read volume. These are
sensitivity scenarios, never instructions to delete evidence. Use the same
retention obligations, availability, ingest rate and reader mix for each
comparison. Show where a compacted Parquet scan, maintained summary or
provisioned server becomes cheaper. For example, an optional index costing
12 illustrative units per month and saving 0.003 per eligible query needs
4,000 such queries per month to break even, before any one-time build cost.
Check this arithmetic in a unit test. Also report latency and write overhead.

#### Retain decoded detail or regenerate it

Compare keeping verified detail, caching selected sessions and replaying on
demand over the same retention period. First exclude any option that cannot
honor a receipt, case, pinned reader or reproduction requirement. Demonstrate
replay from retained source bytes, settings and the required producer version
after cache eviction. Charge for preserving those dependencies.

For each access pattern, measure the fixed cost of retaining detail and the
per-access cost of reading it versus regenerating it. Include verification,
compute, object requests, bytes transferred, cache misses and time to the
first verified result. For constant marginal costs, divide the extra fixed
cost of retention by the per-access saving and round up to whole accesses.
Report no cost crossover for positive extra cost and nonpositive savings.
For varying cache hit rates, replay the request trace and compare total cost
and latency at each frequency. A cost estimate alone never authorizes deletion.

#### Choose a layout for each profile

Before running comparisons, freeze a workload manifest containing maximum
acceptable latency per critical query, minimum ingest throughput, maximum
visibility lag, retention, concurrency, peak storage, recovery objectives and
allowable regression against the measured control. Use operator targets when
available. Where targets are unknown, report relative deltas and a frontier
of cost versus latency, retaining the current default until justified. Never
invent production SLOs from fixture timings.

Eliminate any candidate with incorrect results, unverifiable evidence,
incomplete recovery or a violated resource constraint. Among remaining
candidates meeting the declared service targets, choose the lowest measured
total cost. Within uncertainty prefer fewer services and less retained data.
Reject extra projections whose maintenance outweighs their savings unless a
documented latency requirement demands one. Report the best rejected option,
the reason, and what change in workload would reverse the choice. Make
independent decisions for offline and shared use. Local tests for each
selected shared role must run that same engine.

Consult [S3 cost dimensions](https://aws.amazon.com/s3/pricing/),
[version-specific reads](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html),
[conditional writes](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html),
[PostgreSQL multicolumn indexes](https://www.postgresql.org/docs/current/indexes-multicolumn.html)
and [seekable Zstandard frames](https://github.com/meta/zstd/blob/dev/contrib/seekable_format/README.md).
Use official documentation for the engine versions actually tested.

## Work package 7 — Migrate, prove portability and report the result

Build new representations beside retained generations. Add versioned
readers, an idempotent bounded backfill, pause and resume, validation-only
mode, shadow reads, explicit activation and rollback. Start new work at the
pinned source cursor and reconcile any tail before switching. Keep current
readers on the old generation. A partial backfill cannot serve a complete
query. Verify that switching back also handles data committed after cutover.
Document the retention and replay strategy that makes this possible. Never
overwrite existing evidence or publish a one-way migration as the default.

### Local checks and reproducible starting commands

Before building or expanding a fixture, measure the checkout, Git metadata,
all ignored outputs, external build trees, service images, volumes, temporary
space and other project storage under [the project budget](../../AGENTS.md).
Keep their combined peak strictly below 200,000,000,000 bytes and within
available capacity. Count simultaneous old and new generations. Use one
bounded scratch owner, explicit tool limits, monitored headroom and exact
cleanup. Preserve the application's separate limits and the per-run
reservations in [preflight](../../scripts/demo.py) and
[workspace storage](../../tools/desktop/storage.py). Stop growth before
exhaustion. Keep real captures and generated benchmark data out of Git.

Run from the checkout root with the pinned toolchain and dependencies.
Follow [deployment setup](../product/DEPLOYMENT.md) and
[the loopback prerequisites](../product/SERVICES.md). Use a fresh run
directory for each attempt. These examples exercise existing controls.
Extend the launchers and supply equivalent commands for all new paths.

```bash
set -euo pipefail
python3 -B scripts/check.py --list
python3 -B scripts/check.py quick
python3 -B -m unittest tools.tests.test_session_query tools.tests.test_display_filter \
  tools.tests.test_topology tools.tests.test_local_services \
  tools.tests.test_desktop_http tools.tests.test_investigator_http
cargo build --release --locked --offline --workspace --bins
```

Set `EXTERNAL_BYTES` from the measured project storage outside the counted
roots, without double-counting the external binary tree. Recheck it before
a run if external usage changes. Preseed the optional dependencies and pinned
images. Use a trusted isolated single-user host for the service trials.

```bash
set -euo pipefail
: "${EXTERNAL_BYTES:?Set the measured external project bytes}"
bin="${CARGO_TARGET_DIR:-target}/release"
mkdir -p out
run="$(mktemp -d "$PWD/out/storage-study.XXXXXXXX")"
export TMPDIR="$run"
failures=0
run_control() {
  local output="$1"
  shift
  if "$@" > "$run/$output.json" 2> "$run/$output.log"
  then
    printf '%s passed\n' "$output"
  else
    local rc=$?
    printf '%s failed (exit %s)\n' "$output" "$rc" >&2
    failures=$((failures + 1))
  fi
}
for scale in 1 6
do
  for engine in sqlite duckdb column search
  do
    run_control "$engine-$scale" timeout 250 python3 -B -m scripts.bench_queries --bin "$bin" \
      --scratch "$run" --external-bytes "$EXTERNAL_BYTES" --scale "$scale" \
      "$engine"
  done
done
run_control recovery timeout 360 python3 -B -m scripts.qualify_services --bin "$bin" \
  --external-bytes "$EXTERNAL_BYTES" --restart
for task in bench_search bench_rotation bench_follow
do
  run_control "$task" timeout 360 python3 -B -m "scripts.$task" --bin "$bin" \
    --scratch "$run" --external-bytes "$EXTERNAL_BYTES"
done
printf 'Receipts in %s\n' "$run"
test "$failures" -eq 0
```

Run available controls independently if an optional service is unavailable.
Record unavailable, failed, cancelled and unrun profiles distinctly, with
the missing dependency and exact command. A missing provider cannot qualify
another one. Capture exit status and logs on failures. Inspect receipts,
including completion, identity and recovery fields. Never mark a skipped
test green. Keep routine gates offline. Exercise the optional profiles with
their own explicit command. Run `python3 -B scripts/check.py docs` with new
Markdown staged and `python3 -B scripts/check.py full` before landing. Hosted
CI is supplementary. Keep immutable output changes versioned and review
schema and golden updates together.

### Completion checklist for the implementing agent

- [ ] The mixed capture completes under the original workspace allowance.
  A forced refusal reaches the browser with its reason and committed prefix.
  Report each fixture target, ingestion peak and retained size separately.
- [ ] Quick, progressive and full modes exercise packet access during decoding,
  partial coverage, cancellation and restart. Incremental summaries agree
  with the independent scan. The compact writer preserves exact log export.
- [ ] Quick, selective and full runs report amplification, temporary overlap,
  mandatory copies, latency and recovery. Show when retaining detail pays
  for itself relative to verified replay.
- [ ] Compare SQLite layouts per table, report page utilization where available
  and isolate encoding costs. Demonstrate that the compact desktop omits
  duplicate bodies and eager facts while legacy CLI queries still verify.
- [ ] The offline demo, CLI, desktop, live-import fixtures, old workspace
  reader and cross-file evidence reproduction still pass without a server.
- [ ] A real profile swap changes the session engine and a second independent
  swap changes the evidence store. The same fixture produces equivalent
  scoped answers, pages, original spans and failures across supported paths.
- [ ] Shared application state runs against real PostgreSQL locally. Its
  schema, migrations, consistency, revision checks and isolation tests match
  the deployment bundle. Document each provider-specific difference.
- [ ] Compact event and Parquet candidates have round-trip, size, random-read
  and recovery results. Graph caching has a measured break-even and a direct
  path to constituent evidence. Rejected candidates have recorded reasons.
- [ ] Benchmark controls, tuned layouts, raw samples, plans, cost inputs,
  retention scenarios, environment and selection decisions are reproducible.
  Show the net storage change both with and without common capture bytes.
- [ ] Rollback, restart, late delivery, failed publication, recovery, stale
  pins, cleanup safety and independent case verification have explicit tests.
- [ ] Update architecture, status, setup, operator and contributor documentation
  to reflect shipped capabilities. Include a short recipe for a new adapter
  and a deployment diagram identifying optional roles. Keep experimental,
  locally verified, remotely verified and deployed states separate.
- [ ] In the handoff, list changed paths, commands, results, receipt locations,
  chosen defaults, limits, remaining risks and rollback steps. Give a clear
  recommendation for each profile. Leave any unverified deployment claim
  open with the exact check needed to resolve it.
