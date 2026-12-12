# ADR 0004 — Keep service I/O outside the analyzer

## Decision

The analyzer and the native search adapter operate on a local filesystem
on one host. The workspace dependency rule stays in force. The `deps` gate
allows the new adapter to use the workspace's index, core and export crates.
No crate acquires a network client or a third-party runtime dependency.

A future service process can use maintained clients and obtain credentials
outside the workspace. It must meet the same contracts for version-pinned reads,
conditional writes and atomic visibility before serving queries. A service
without proven all-or-nothing alias removal must mediate reads through a
committed-receipt filter. A successful native test cannot qualify that service.

## Why

An index receipt and a capture have a different lifetime from a search index.
A query may select session IDs, but the sealed index and original records must
still answer an evidence request after a search index is compacted or removed.
An upload or credential failure must also be isolated from parsing.

## Consequences

- Object reads specify an immutable version. A locator names a verified copy.
  Migrating it leaves bindings and packet coordinates unchanged.
- Capture-chain commit remains the cursor's conditional write. Staging a
  complete new set of documents grants no reader access.
- One marker update publishes a verified projection manifest and its complete
  set of indices. Readers pin the marker before opening any documents.
- Projection cleanup cannot delete evidence. Native qualification covers
  local durability and concurrent writers on one filesystem. Remote storage,
  OpenSearch and deployed retention are separate qualification decisions.
