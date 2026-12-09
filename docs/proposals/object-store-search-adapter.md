# Proposal: versioned object-store reads and search-index publication

Design note for the draft pull request of the same name, which holds the
objectives and acceptance criteria. When the feature lands, its contract moves
into the product docs, the boundary decision becomes an ADR, and this file is
deleted.

## The constraint that shapes this feature

- The `deps` gate in `scripts/check.py` fails on any Rust dependency that is not
  a workspace path crate: the workspace has no third-party crates today.
- The Python applications need no installed packages; `scripts/requirements-dev.txt`
  holds only the development linter.
- The history engine "does not fetch dependencies, contact services or acquire
  traffic" ([history contract](../history/CONTRACT.md)), and the core is
  standard-library only ([ARCHITECTURE](../../ARCHITECTURE.md)).

An S3 or OpenSearch client library cannot be added to the analyzer without
changing that rule. Request signing for an object store is security-sensitive
code that the project should not write by hand.

## Options

1. **Out-of-process adapter (recommended).** The analyzer stays network-free. It
   reads capture bytes from a stream or a byte-range reader and writes documents,
   plans and receipts to files or a pipe. A separate adapter process does the
   network I/O with the operator's existing, maintained client tooling. The
   analyzer side defines the interface and the native filesystem backend; the
   adapter is thin and replaceable.
2. **An opt-in adapter crate with third-party dependencies.** This needs an ADR
   that narrows the dependency rule to the analyzer crates, a `deps` gate
   exception, and a supply-chain policy (pinning, audit, update cadence) the
   project does not have today.

## Interface (either option)

- `ObjectSource`: identity (store, key, version ID, size), streamed read and
  byte-range read. A read without a version ID is refused: "latest" is not an
  identity. A range read returns the version ID and the range actually served,
  and the caller checks both.
- `ObjectSink`: create-only write and compare-and-swap write, for the version
  binding, receipts and the chain cursor.
- `DocumentSink`: create a staging index, bulk create-only put with a result per
  item, refresh, count, and an atomic alias update. An existing document with
  identical bytes is success; different bytes are a conflict, and the existing
  document is left as it is. This is ADR 0001 decision 9 applied to a search
  index.
- A **native filesystem backend** for all three, used by every gate test. No
  gate test touches a network.

## The native filesystem backend

The filesystem implementation is not only a test fake. It is the production
backend of the local workspace (#18's profile A), so it states a production
contract:

- **Create-only** is an exclusive create of a file written in full and synced
  first; an existing file with identical bytes is success, different bytes a
  conflict.
- **Compare-and-swap** is an exclusive create of the next generation of the
  record. The generation is the backend's version token: opaque to callers and
  compared only for equality.
- **Durability.** Every file and every directory change is synced before the
  operation reports success. A crash leaves the state before or after each
  operation, never a mixture.
- **Search documents and aliases** follow `DocumentSink`: staging indices,
  per-item results, an explicit refresh, and an alias record whose atomic
  update fails as a whole when a remove targets a non-member, the same rule as
  `must_exist: true` below.
- **Scope.** One host, a local filesystem. Network filesystems are not
  qualified.
- **Fault hooks.** Version IDs, delete markers, per-item bulk failures, a
  refresh delay and crash points are hooks in this backend, off unless a test
  enables them. There is no second local backend.

## Version binding

#6 defines both keys (its contract's run identity and version binding). A
run's key is a SHA-256 over the format revision, the object identity (store,
key, version ID) and the profile, every setting that can change an output
byte. It is known before the source is read and holds no source digest. The
source is bound separately: the first run of an object version writes the
**version binding** `versions/<sha(object)>`, keyed by the object identity
alone, holding the source length and SHA-256. A later run of that version,
under any profile, whose bytes differ fails with `source_mismatch` (field
`object_version`) and publishes nothing. The binding is durable before any run
of the version is published, so a published run whose binding is missing, or
a binding that is not a length and SHA-256, is refused with
`object_version_binding`. The receipt names the object identity and the source
length and SHA-256, and a reuse checks them against the binding. The adapter's
`ObjectSink` writes the binding create-only. The store's checksum is not part
of it: the adapter records the checksum type and value in its own create-only
record beside the binding, as a second check.

## Prepared, committed, searchable

The cross-capture proposal defines the single commit decision: a member is
committed when a compare-and-swap on the chain cursor references its receipt.
This adapter keeps the three states apart:

1. **Prepared.** The sealed artifacts and the receipt are written create-only.
   Session documents are bulk-written into a **staging index** that no reader
   alias includes. Every bulk response is checked item by item, since a bulk
   call can succeed overall while individual items fail. After an explicit
   refresh, the document count and the content digest (below) are checked
   against the documents built from the session table, and the receipt records
   the staging index.
2. **Committed.** The cursor swap. The adapter's `ObjectSink` supplies it.
3. **Searchable.** Alias membership, derived from the committed cursor by the
   visibility protocol below. No worker adds its own index to the alias.

## Visibility protocol

Every query, aggregation, dashboard and export lookup goes through the **read
alias**; dashboards are configured on the alias, never on an index pattern that
matches staging indices. The alias holds, per chain, one empty **marker index**
whose name encodes the chain, a visibility sequence number and the digest of
the projection manifest (below) it made current. Every change to the chain's
visible indices is one atomic alias request that also removes the current
marker and adds the next one:

1. read the chain's marker (sequence s, projection manifest M0), and M0, which
   names the `cursor_sequence` q0 it represents;
2. then read the cursor (`cursor_sequence` q, at least q0 because it only
   grows and the cursor is read second);
3. if q equals q0 and nothing else is pending, stop;
4. otherwise write the projection manifest M1 for q, create-only, and send one
   atomic request: remove marker (s, M0) with `must_exist: true`, add marker
   (s + 1, M1), and the add and remove actions that turn M0's visible indices
   into M1's.

Order comes from `cursor_sequence`, a field inside the cursor, never from the
store's ETag or generation, which are opaque compare-and-swap tokens.

If another applier changed the chain's visibility after step 1, marker
(s, M0) is gone, the remove fails, and the whole request fails. So the marker
is a compare-and-swap, and an applier holding a stale cursor can never apply
its view. **This depends on the search engine failing the whole atomic request
when a remove action with `must_exist: true` finds no such alias.** OpenSearch
documents `must_exist` for remove actions and documents the request as atomic
([Manage Aliases API](https://docs.opensearch.org/latest/api-reference/alias/aliases-api/)).
Its default (`null`) fails only when none of the named aliases exist, so the
request sets `true` explicitly. Documentation does not qualify the race: a
local-service test against the pinned OpenSearch version sends the stale
combined request and must see it fail, with the alias unchanged. The native
backend implements the same rule. If the pinned service does not hold it,
readers go through the adapter with a committed-receipt filter instead, and
dashboards lose direct access.

## Projection manifest

Receipts name the staging indices they were built into. Compaction replaces
several of those indices with one, and nothing a receipt says names it. So the
physical projection has its own durable record, the **projection manifest**
(`projection-manifest.v1`), which is the authority for what the search index
holds after a restart, a compaction or a migration. It is sealed,
content-addressed and written create-only to the object store, beside the
receipts, so it never depends on the search engine's own state. It binds:

- **the inputs:** the chain (capture point, epoch), the revision, the
  `cursor_sequence` it represents, and the committed receipt set at that
  point. #7's sealed history pages are immutable, but up to P − 1 committed
  entries, gaps included, live only in the cursor's tail, which the next
  advance, repair or revision swap changes. So the manifest names the last
  sealed page's number and digest and lists the head and every tail entry
  explicitly: member sequence, `committed` or `gap` with its reason, receipt
  or gap digest, and checkpoint digest. The sealed pages and that list give
  the whole ordered input set, without the cursor;
- **the projection identity:** the index template's version and digest, and
  the document builder's version and #6's format revision;
- **the physical indices:** each index's name, the receipts it represents, its
  document count and its content digest, a SHA-256 over its canonical document
  bytes (ID and content) in ID order; for a compacted index, the indices and
  the manifest it was built from;
- **`supersedes`:** the previous manifest's digest.

The current projection is the manifest the live marker names. Every applier,
the reconciler and compaction derive their actions from it:

- A receipt that the current manifest does not yet represent is added from the
  staging index it names, which retention keeps until a manifest represents
  the receipt. If that index is missing anyway, the applier rebuilds the
  receipt's documents from its sealed artifacts with the current projection
  identity, checks the rebuilt index's count and content digest as at
  prepare, and adds it. A receipt that the manifest represents is found through the
  manifest, never through the receipt's original staging index.
- An index the current manifest does not name is never added, so a compacted
  source cannot return.
- A manifest no marker names (a crash before its swap) is not current; the
  index it alone names is deleted as unreferenced after the grace period,
  unless it is a staging index that retention keeps.

A projection migration (a new template, builder or engine version) rebuilds
indices from the committed receipts and sealed artifacts, writes a manifest
with the new projection identity, and swaps it in through the same marker.

**Crashes.** An atomic alias request applies fully or not at all. A crash
between the cursor swap and the alias request leaves the member committed but
not searchable until the next pass. A crash after the alias request is
complete.

**Revision swaps.** When the cursor makes revision R+1 current, the next pass
writes R+1's projection manifest and, in the same marker swap, removes R's
superseded indices and adds R+1's. An applier that read an older cursor cannot
re-add them, because its marker swap fails. Superseded indices are then
removed under the projection retention policy below.

**Compaction.** Compaction merges committed indices of one chain into one
index, and only for members older than the chain's repair horizon, which no
revision repair can supersede. It builds the merged index, reads it back, and
checks that its document count and content digest equal those of its sources'
documents together, each source first checked against its own digest in the
current manifest. A digest over document IDs alone would pass a document that
kept its ID while a searchable value changed. Only then does it write a new
manifest naming the merged index for those receipts instead of its sources. Its swap is the same marker compare-and-swap,
with remove actions for every source index, so it fails if any source has left
the alias in the meantime. Compaction and repair therefore touch disjoint
indices, and neither can undo the other.

**Reconciler.** The reconciler is just an applier run on a schedule. It makes
the alias equal to the current projection manifest, extended by any committed
receipts the manifest does not yet represent. It removes from the alias any
index that neither names, and never adds an index the manifest has replaced.

## Retention

Search projections and evidence have separate retention policies, and neither
policy deletes what the other keeps:

- **Evidence:** captures (object versions), version bindings, sealed
  artifacts, receipts, checkpoints, history pages, export manifests and
  projection manifests. These are immutable. Each is kept while any pinned
  #18 **investigation snapshot**, export manifest or retained case references
  it, and for at least the deployment's evidence retention period. Projection
  cleanup never deletes them.
- **Search projections:** staging indices, superseded indices and compacted
  sources. They are disposable. An index the current projection manifest does
  not name is deleted after a grace period (one default next to its struct),
  whatever pins exist, with one exception: the staging index of a committed
  receipt that the current manifest does not yet represent is kept until a
  manifest represents that receipt, since adding the receipt needs it. A pinned snapshot whose projection is gone rebuilds it
  from the manifest's receipt set and projection identity, or reports
  `projection_unavailable` for search; its exports and evidence links still
  resolve, because they go through receipts and sealed artifacts.

## Identity through migration

Copying evidence to another store, key or version must not regenerate an
identity. A migration copies each object, verifies its length and SHA-256
against the version binding, and writes a **locator mapping** entry
(`locator-mapping.v1`, defined in #29) from the original object identity to
the new location. Version bindings, receipts, capture points and session
identities keep naming the original object identity, and reads go through the
mapping. A migration never re-indexes; search projections are rebuilt, as
above.

This matters because of #6's capture-point rule. #6 encodes the capture point
as a tagged value: the declared `--capture-point` text, or, when none was
declared, the original object identity (`IndexConfig::capture_point_bytes`).
Session identities hash it. A later re-index of a migrated capture (under a
new profile, for example) reads through the mapping, passes the original
object identity, and passes `--capture-point` only if the original receipt
declared one (its `capture_point` is not null). Indexing the copy under its
new object identity, or passing a capture point for a capture indexed without
one, mints a new capture point and new session identities.

## Completion status

Three statuses, each reported as passed, failed or not run, none inferred from
another:

- **Native acceptance:** every gate test, on the native filesystem backend, in
  `python3 scripts/check.py full`. This is what completes this feature, and the
  local milestone (#17) depends only on it.
- **Local-service qualification:** the adapter against a pinned local
  OpenSearch version (and a pinned local S3-compatible service, if used), on
  one workstation, with the versions recorded. The read-alias path is used on a
  service only after its alias test passes there.
- **Deployed-endpoint qualification:** a deployed object store and search
  cluster, recorded as endpoint evidence (#29). It is never a prerequisite for
  the other two.

## Sessions that span members

Each member's ingest writes one segment document per session it touched:
session identity, member sequence, counts and times for that member, and whether
the session was still open at the member's end. Documents are never updated in
place. The search view groups segments by session identity and shows the
members covered so far and whether the session is still open at the latest
committed member.

A chain revision (cross-capture proposal) becomes visible in one marker swap,
and its superseded indices leave the search index. Historical exports do not
depend on them: an export records the session identity and, per chain, the
epoch, revision, `cursor_sequence`, members covered and their receipt digests,
and resolves through receipts and sealed artifacts in the object store. A
search result records the projection manifest it was read through as well,
so a pinned investigation snapshot names both its inputs and its projection. Re-running it later gives the same bytes
even after more members commit or a newer revision becomes current.

## The chain cursor's store

The cross-capture cursor needs a compare-and-swap write. On S3 that is a
conditional write on the cursor object's ETag; a key-value store with
conditional updates also works. The native backend's generation plays the same
role. The token is opaque and compared only for equality; order is the
cursor's `cursor_sequence` field. The history pages the cursor names are
create-only objects. The duplicate-worker tests run against the native
backend.

## Upload contract (only if in-house capture proceeds)

If the deferred capture feature is built, its uploader writes through this
adapter: a multipart upload with a full-object checksum; on completion, the
returned version ID and the store's checksum are read back and the version
binding is written; only then may the uploader delete its local copy. A
mismatch leaves the local copy and reports the failure.

## Search document shape

The project's integer rule (64-bit values as decimal strings) exists for JSON
consumers that cannot hold 64-bit integers. A search index needs numeric and
date types for range queries, so the index template maps those strings
explicitly (for example nanosecond times to a nanosecond date type). The
template is a versioned, checked-in file.

## What S3 documents

- **Versions.** S3 generates version IDs; they are opaque and at most 1,024
  bytes. Without versioning the version ID is `null`, which is not an identity
  and is refused. Reading a version that is a delete marker returns 405, and the
  key after a delete returns 404; both become named errors
  ([versioning](https://docs.aws.amazon.com/AmazonS3/latest/userguide/versioning-workflows.html),
  [GetObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html)).
- **Conditional reads.** `If-Match` on the ETag returns 412 on mismatch.
- **Checksums.** `x-amz-checksum-mode: ENABLED` returns stored checksums.
  Multipart objects have `COMPOSITE` or `FULL_OBJECT` checksums (full-object
  CRC64NVME, CRC32, CRC32C; composite SHA-256 and others)
  ([multipart upload](https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpuoverview.html)).
  None is the object's SHA-256, so the indexer computes SHA-256 on the stream
  and the adapter records the S3 checksum beside the version binding as a
  second check.
- **Notifications.** `s3:ObjectCreated:*` (including `CompleteMultipartUpload`)
  goes to SNS, SQS, Lambda or EventBridge, at least once, unordered, and
  occasionally duplicated. SQS FIFO is reachable only through EventBridge
  ([event notifications](https://docs.aws.amazon.com/AmazonS3/latest/userguide/notification-how-to-event-types-and-destinations.html)).
- **Uploads.** Multipart is recommended from 100 MB. Incomplete uploads are billed
  until stopped, so the bucket needs an `AbortIncompleteMultipartUpload`
  lifecycle rule.

## Where the work runs

- Lambda's timeout is at most 1,800 seconds
  ([Lambda timeout](https://docs.aws.amazon.com/lambda/latest/dg/configuration-timeout.html)).
  At the reassembly-only rate of 5 to 6 MiB/s that is about 8.8 to 10.5 GiB per
  invocation, less than one 12 GB Arkime-default file. Lambda fits only once the
  compact rate is measured.
- AWS Batch on Fargate allows 21 to 200 GiB of ephemeral storage, 1 to 10
  attempts and an execution timeout of at least 60 seconds
  ([Batch on Fargate](https://docs.aws.amazon.com/batch/latest/userguide/create-job-definition-Fargate.html)).
  Step Functions waits for a Batch job with `submitJob.sync`
  ([Step Functions and Batch](https://docs.aws.amazon.com/step-functions/latest/dg/connect-batch.html)).
  One job per chain member, serial within a chain, fits the carried-state design.
- OpenSearch Ingestion can read documents from Kafka (MSK) into OpenSearch, up to
  96 OCUs per pipeline
  ([OpenSearch Ingestion from MSK](https://docs.aws.amazon.com/opensearch-service/latest/developerguide/configure-client-msk.html)).
  Using it must keep create-only writes with deterministic IDs; confirm the sink
  supports that before choosing it.
- If the deployment serves several tenants, AWS's tenant-isolation guidance
  (marked historical) is that authentication and authorization are not
  isolation: tenant context must limit access to resources
  ([tenant isolation](https://docs.aws.amazon.com/whitepapers/latest/saas-architecture-fundamentals/tenant-isolation.html)).
  An index per tenant, or a pooled index with enforced tenant filters, is then
  a decision for this adapter.
