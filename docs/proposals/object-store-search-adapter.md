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
   analyzer side defines the interface and a filesystem fake; the adapter is
   thin and replaceable.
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
- A filesystem fake for all three, with version IDs, conditional writes, per-item
  bulk failures and a refresh delay, used by every gate test. No gate test
  touches a network.

## Version binding

A receipt key includes the source SHA-256, so two runs that compute different
digests for the same declared version would otherwise produce two valid
receipts. A separate **version binding** record, keyed by (store, key, version
ID) alone, holds the source SHA-256, the length and the store's checksum. It is
written once with a create-only write. Every receipt names the binding, and a
run whose computed digest differs from an existing binding is refused before it
publishes anything.

## Prepared, committed, searchable

The cross-capture proposal defines the single commit decision: a member is
committed when a compare-and-swap on the chain cursor references its receipt.
This adapter keeps the three states apart:

1. **Prepared.** The sealed artifacts and the receipt are written create-only.
   Session documents are bulk-written into a **staging index** that no reader
   alias includes. Every bulk response is checked item by item, since a bulk
   call can succeed overall while individual items fail. After an explicit
   refresh, the document count and a digest over the document IDs are checked
   against the session table, and the receipt records the staging index.
2. **Committed.** The cursor swap. The adapter's `ObjectSink` supplies it.
3. **Searchable.** Alias membership, derived from the committed cursor by the
   visibility protocol below. No worker adds its own index to the alias.

## Visibility protocol

Every query, aggregation, dashboard and export lookup goes through the **read
alias**; dashboards are configured on the alias, never on an index pattern that
matches staging indices. The alias holds, per chain, one empty **marker index**
whose name encodes a visibility sequence number and the cursor version it
reflects. Every change to the chain's visible indices is one atomic alias
request that also removes the current marker and adds the next one:

1. read the chain's marker (sequence s, applied cursor version v0);
2. then read the cursor (version v, which is at least v0 because cursor
   versions only grow and the cursor is read second);
3. if v equals v0 and nothing else is pending, stop;
4. otherwise send one atomic request: remove marker (s, v0), add marker
   (s + 1, v), and the add and remove actions that turn the visible set into
   the one cursor version v defines.

If another applier changed the chain's visibility after step 1, its marker
(s, v0) is gone, the remove fails, and the whole request fails. So the marker
is a compare-and-swap, and an applier holding a stale cursor can never apply
its view. **This depends on the deployed search engine failing an atomic alias
request whose remove action targets an alias the index does not have** (or
supporting an equivalent "must exist" flag). The filesystem fake implements
exactly that rule, and the real-endpoint qualification must prove it on the
deployed version. If it does not hold, readers go through the adapter with a
committed-receipt filter instead, and dashboards lose direct access.

**Crashes.** An atomic alias request applies fully or not at all. A crash
between the cursor swap and the alias request leaves the member committed but
not searchable until the next pass. A crash after the alias request is
complete.

**Revision swaps.** When the cursor makes revision R+1 current, the next pass
removes R's superseded indices and adds R+1's in the same marker swap.
Superseded indices are then deleted; an applier that read an older cursor
cannot re-add them, because its marker swap fails.

**Compaction.** Compaction merges committed indices of one chain into one
index, and only for members older than the chain's repair horizon, which no
revision repair can supersede. Its swap is the same marker compare-and-swap,
with remove actions for every source index, so it fails if any source has left
the alias in the meantime. Compaction and repair therefore touch disjoint
indices, and neither can undo the other.

**Reconciler.** The reconciler is just an applier run on a schedule. It also
removes from the alias any index that no committed receipt references.

## Sessions that span members

Each member's ingest writes one segment document per session it touched:
session identity, member sequence, counts and times for that member, and whether
the session was still open at the member's end. Documents are never updated in
place. The search view groups segments by session identity and shows the
members covered so far and whether the session is still open at the latest
committed member.

A chain revision (cross-capture proposal) becomes visible in one marker swap,
and its superseded indices leave the search index. Historical exports do not
depend on them: an export records the session identity, the chain revision, the
members it covered and their receipt digests, and resolves through receipts and
sealed artifacts in the object store. Re-running it later gives the same bytes
even after more members commit or a newer revision becomes current.

## The chain cursor's store

The cross-capture cursor needs a compare-and-swap write. On S3 that is a
conditional write on the cursor object's ETag; a key-value store with
conditional updates also works. The filesystem fake implements the same
semantics, and the duplicate-worker tests run against it.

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
  and records the S3 checksum in the receipt as a second check.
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
