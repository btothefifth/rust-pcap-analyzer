# Local search over a capture chain

Use one catalog per [capture chain](../index/CHAIN.md). The catalog serves
bounded session searches on one host. Keep the chain root, catalog and evidence
on trusted local storage. Use immutable, versioned originals and keep their
paths stable until a verified migration. No command reads service credentials,
downloads files or uploads data. [ADR 0004](../adr/0004-local-projection.md)
describes the service boundary.

## From a rotation to the original packets

Use the same index profile options for every command. Here `members/` contains
`1.pcap`, `2.pcap`, and so on in the order specified by `chain.json`.
The directories `ledger` and `catalog` are separate. The session identifier,
visibility sequence and manifest digest below come from one query result.

```sh
pcap-search ingest chain.json ledger catalog members
pcap-search query chain.json ledger catalog --member 2 --open
pcap-search manifest chain.json ledger catalog --pin "$sequence" "$digest"
mkdir selected
pcap-search export-session chain.json ledger catalog "$session" selected --pin "$sequence" "$digest"
pcap-session replay-session selected --snapshot "$digest"
```

Use `--session ID` for an exact match. Filters intersect and select whole
sessions. The [result](../schemas/session-search.v1.schema.json) lists the
member positions containing assigned frames. An empty catalog returns `null`.
An indexed session remains open until it leaves the ledger. A TCP close and
the last observation in a ledger can occur at different times.

### Filter whole sessions

The chain fixes the capture point and epoch. For example, the following
query selects the untagged TCP connection on logical interface 7 in the
[rotated Modbus fixture](../../fixtures/rotated/modbus/chain.json).

```sh
scope='{"section":0,"interface":7,"link_interface":null,"vlans":[],"tunnel_path":[]}'
pcap-search query fixtures/rotated/modbus/chain.json ledger catalog \
  --scope "$scope" --time-ns 1700000000000000000 1700000001000000000 \
  --tuple 192.0.2.1:41000 192.0.2.2:502 --transport tcp
```

- `--scope JSON` matches all five fields of the session scope. Use the logical
  interface after applying the chain declaration. A null link interface
  matches only an absent link-header index. The ordered VLAN and tunnel
  paths must match exactly. Empty arrays mean no tags or tunnels. The JSON
  argument accepts up to 65,536 bytes and 1,024 values.
- `--time-ns START END` takes signed integer Unix nanoseconds with
  `START < END`. A session matches if its earliest exact timestamp is before
  `END` and its latest is at or after `START`. This tests overlap with the
  session's time range. There can be gaps between packets inside that range.
  A session with no exact timestamp is excluded.
- `--tuple A B` matches both IP addresses and ports in either direction.
  Write IPv4 endpoints as `192.0.2.1:41000` and IPv6 as `[2001:db8::1]:41000`.
- `--transport NAME` accepts `tcp`, `udp`, `sctp`, `icmp` and `icmpv6`.
  The tuple alone leaves transport unrestricted.

These filters intersect with `--member`, `--session` and `--open` on the same
visible or pinned view. They preserve every assigned member of each match.

The [template](session-template.v1.json) retains the original row in each
segment document. Frame counts and member times describe the local observations.
The embedded ledger counters and extrema cover the session so far. For a
carried session the builder verifies its assigned packet ranges and seals
local time extrema against the receipt for later rebuilds. Exact nanoseconds
are signed decimal strings. UTC dates are omitted as null outside the
supported date range. Missing timestamps stay unknown.

## Ingest, repair and recovery

- `ingest` registers present files and follows the next declared member until
  the first missing position. Repeated and out-of-order notifications can run
  it again. Register a new rotation by extending the declaration.
- To record an expired gap or repair a late file, use the
  [chain commands](../index/CHAIN.md) and then
  `pcap-search sync chain.json ledger catalog members`. Sync also projects
  existing committed chains. It registers available sources and checks the
  version binding at first projection. It never advances the evidence cursor.
- A worker writes each document by ID into a private staging index. It checks
  every bulk result, refreshes and verifies count and content before writing
  a search receipt. Only the conditional chain cursor write commits the member.
  A batch may commit several members before publishing search results. After
  an interruption run sync. A missing staging index can be built again from
  sealed inputs. A digest disagreement stops publication.
- A reader resolves a single alias generation. An applier reads that marker
  before the cursor, then computes the complete set of visible indices. One
  conditional generation write publishes the new marker and membership.
  A stale comparison restarts planning, up to four attempts by default.
  Store tokens support equality. The cursor sequence orders evidence.
  During repair, readers retain the previous view until the new revision is
  published in one swap.

The [projection manifest](../schemas/projection-manifest.v1.schema.json)
lists the complete ordered receipt set, including gap entries and the cursor
tail. It binds the last sealed page, template and builder versions, physical
indices, counts, content digests and the previous manifest. For each index
hash the ordered ID and document pairs using SHA-256. Prefix each UTF-8 string
with its byte count as a big-endian u64. The digest of the canonical manifest
itself excludes the CLI newline. A visibility sequence and digest must match
the same successful alias update. A manifest created before a failed swap
grants no access to staging.

## Storage and limits

`compact HORIZON` combines eligible visible indices in the unchanged prefix.
Pass the same number of recent positions protected by the chain repair policy.
A larger value protects more history. The merge verifies source and destination
content, including field values. Compaction can free slots in the same swap
that adds a waiting commit. When capacity cannot cover even the protected
suffix, increase the index and shard allowance or stop ingestion.

`cleanup` is offline. Stop other readers and writers first. It collects only
disposable physical indices after the grace period (86,400 seconds by default).
It preserves current indices and staged data for commits ahead of visibility.
A pin whose index was removed returns `projection_unavailable` for search.
Its [export](../export/CONTRACT.md) still resolves through the marker,
manifest, chain receipts and original records. Keep all evidence, registrations,
locator mappings, cursor generations and manifests while a case depends on them.

For migration, copy the immutable file first, then run

```sh
pcap-search migrate chain.json ledger catalog 2 archive capture-vault v7 /archive/2.pcap
```

The [mapping](../schemas/locator-mapping.v1.schema.json) switches only after
matching length and SHA-256. A changed version, a literal `null` version or
a delete marker cannot stand in for the original. The native adapter stores
a separate CRC32. Library callers can also supply ordered part lengths and a
composite SHA-256. Its input is the concatenation of binary per-part SHA-256
digests. A migrated standalone capture uses its original object and original
capture-point declaration, including an absent one, when re-indexed.

Defaults live in [Limits](../../crates/search/src/lib.rs). The local backend
uses one shard per index. It bounds visible indices and shards at 2,048 each,
members at 4,096, documents at 65,536, each document at 1 MiB, the combined
projection at 64 MiB and each source at 1 GiB. Carried member time extraction
also uses the [export limits](../../crates/export/src/lib.rs) on selected
records, ranges and metadata. Querying reads the bounded projection in memory.
The byte budgets constrain encoded data. Allocations, file metadata, transient
copies and earlier immutable generations require additional space.

## Qualification

The local gate covers native filesystem behavior on the test host. It includes
process interruption, competing commits, repair, compaction and a pinned
export after cleanup. No network filesystem, OpenSearch alias, remote object
store, deployed service, power-loss durability or representative throughput
is qualified by these tests. External service qualification remains separate.

## Register search

The [register search guide](TRANSACTIONS.md) covers the offline command,
the desktop API, evidence links and incomplete results.
