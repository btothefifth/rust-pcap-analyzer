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
  identity.
- `DocumentSink`: create-only put by document ID, and get. An existing document
  with identical bytes is success; different bytes are a conflict, and the
  existing document is left as it is. This is ADR 0001 decision 9 applied to a
  search index.
- A filesystem fake for both, with version IDs, used by every gate test. No gate
  test touches a network.

## Publication order

1. The sealed per-capture artifact (session table and packet index) is written
   to the object store as its own versioned object.
2. Session documents are written with deterministic IDs derived from the receipt
   key and the session ID.
3. The receipt document is written last and names the artifact's version and
   digest. Consumers treat sessions without a receipt as not yet indexed.

A failure at any step leaves a state that a re-run completes. A re-run of a
completed capture is a verified no-op.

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
