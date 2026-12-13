# ADR 0005 — Keep packet evidence independent of the query engine

Accepted for the local-first product. This extends [ADR 0004](0004-local-projection.md).
The [status page](../STATUS.md) records what has shipped.

## Decision

Keep each sealed PCAP or PCAPNG and its receipt as the source for packet
claims. Retain the native session ledger, record ranges, chain history and
producer versions needed for replay. An investigation pins a snapshot.
A search result identifies its input and session within that snapshot.
Opening it verifies the referenced records against the pinned history.
Dropping every search table must leave those records recoverable.

Use one typed query model per observation kind. Define field names, units,
nulls, comparisons, boolean expressions, grouping, ordering, page boundaries
and cost limits before compiling for a backend. Keep a whole session distinct
from a packet, a rotation segment and a decoded transaction. A register
predicate must match one observation, never fields taken from two rows.
Return coverage separately from matches. Missing evidence cannot turn into
a negative observation. A continuation must identify the same snapshot,
query and ordering. Reject unsupported requests explicitly.

A display filter, a saved query, a CLI command and an optional future
question adapter can all produce typed requests. The application owns
validation and scope. Keep the existing local HTTP and CLI interfaces.
GraphQL could expose the same operations to other clients later. It would
neither select the storage engine nor supply packet evidence.

## Deployment choices

| Concern | Single workstation | Optional shared service |
| --- | --- | --- |
| Packet retention | Immutable local files and native ranges | Version-pinned object storage with independent retention |
| Sessions and investigation | Native ledger and catalog, SQLite for indexed local views | Rebuildable session documents in OpenSearch or typed rows in ClickHouse |
| Historical analysis | Evaluate DuckDB reading Parquet alongside SQLite | Evaluate ClickHouse for grouped, time-oriented workloads |
| Workspace state | Local manifests, case files and SQLite where appropriate | Consider PostgreSQL for collaboration, permissions and shared annotations |

A desktop install must work offline without a database daemon. Keep optional
drivers outside the dependency-free Rust workspace. Choose a service using
measurements of the intended workload. Avoid requiring two distributed
databases. Keep external identifiers alongside the producing tool and
observation point. Neither a Community ID nor an endpoint pair uniquely
identifies an observation.

The [implementation and trial results](../product/PORTABLE_STORAGE.md)
retain the offline default. A compact job uses a versioned block directory
and a narrow local index. Exact event export stays available. Shared trials
use PostgreSQL for state and session rows, plus an independently selected
evidence store. Additional query services require workload evidence.

## Ingest and publication

Consume completed files from an existing rotating recorder first. Preserve
capture point, order, interface, clocks, source version and digest. Record
missing files, reported drops and inferred gaps separately. Limit the queue,
make delivery repeatable and report the oldest pending seal. Resume from a
committed cursor after interruption. A search publication can trail that
cursor. Expose the lag. Reconcile the verified snapshot before publishing a
new search generation. Readers keep their pins through rollover and repair.

Only skip verification work when correctness follows from an already checked
immutable view or an independently verifiable index. A secondary index that
loses a matching row silently is as incorrect as one returning the wrong row.
Keep a full verification path and compare results against it. Reopening a
source for replay retains its own checks.

## Delivery and acceptance

1. Implement typed session requests and indexed local reads. Compare exact
   rows, ordering, aggregate counts, evidence links and error cases on a
   single file and across rotation. Leave existing packet and transaction
   filters compatible.
2. Exercise the same requests with DuckDB/Parquet, OpenSearch and ClickHouse
   before choosing a server. Measure load time, storage, peak memory,
   first and repeated searches, concurrency and recovery separately.
   Include result identity checks. Keep experiments opt-in.
3. Qualify restart, late delivery and backpressure against a representative
   recorder. Verify protocol boundaries as producers expand, including
   undecoded regions, ambiguous pairings and cross-file evidence.
4. Prioritize these backend paths over additional UI work. Keep native
   acquisition, live workers, a hosted API and a bundled language model
   separate decisions.
