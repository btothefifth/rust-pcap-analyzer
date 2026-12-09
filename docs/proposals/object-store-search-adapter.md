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

## Commit and reader contract

The receipt is the commit point. Visibility follows the receipt and never
precedes it:

1. The sealed artifacts (range index, packet rows, session table, checkpoint)
   are written as versioned objects.
2. Session documents go into a **staging index** that no reader alias includes.
   Every bulk response is checked item by item: a bulk call can succeed overall
   while individual items fail, so the response's error flag and each item's
   status are read. After an explicit refresh, the document count and a
   digest over the document IDs are checked against the session table.
3. The receipt is written with a create-only write. It names the version
   binding, the artifacts' versions and digests, the staging index, the
   document count and the chain revision.
4. One atomic alias update adds the staging index to the **read alias**.

Every query, aggregation, dashboard and export lookup goes through the read
alias. Dashboards are configured on the alias, never on an index pattern that
matches staging indices. A reconciler makes alias membership equal the set of
receipts for the current chain revisions: it adds a committed index whose alias
step was lost, and removes any index without a receipt. Readers may briefly
miss a committed capture; they never see an uncommitted one.

Staging indices are small and numerous. A compaction job merges committed
indices for a period into one index and swaps them in a single alias update.
The number of indices and shards is a budget with a default, not an accident.

## Sessions that span members

Each member's ingest writes one segment document per session it touched:
session identity, member sequence, counts and times for that member, and whether
the session was still open at the member's end. Documents are never updated in
place. The search view groups segments by session identity and shows the
members covered so far and whether the session is still open at the latest
committed member.

A chain revision (cross-capture proposal) swaps its members' indices into the
alias in one update. Superseded indices leave the alias but are retained by
explicit revision. An export records the session identity, the chain revision,
the members it covered and their receipt digests, so re-running it later gives
the same bytes even after more members commit or a newer revision becomes
current.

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
