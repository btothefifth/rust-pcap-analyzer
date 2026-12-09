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
