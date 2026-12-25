# Local search over a capture chain

Use one catalog per [capture chain](../index/CHAIN.md). The catalog serves
bounded session searches on one host. Keep the chain root, catalog and evidence
on trusted local storage. Use immutable, versioned originals and keep their
paths stable until a verified migration. No command reads service credentials,
downloads files or uploads data. [ADR 0004](../adr/0004-local-projection.md)
describes the service boundary. For typed filters, counts and paging across
inputs, use the [workspace session guide](SESSION_QUERIES.md).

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

For repeated reads, separate up to 64 filters with `--next-query`. Supply
profile flags, limits and the optional pin once. Empty filters select all
sessions. This command emits two ordered lines of JSON.

```sh
pcap-search query chain.json ledger catalog --pin "$sequence" "$digest" \
  --transport tcp --member 2 --next-query --session "$session"
```

`Catalog::prepare` verifies the full projection once, including sessions that
no filter selects. Its detached immutable view indexes session ID, endpoint
pair, transport and member. Each lookup checks all filters on the candidates.
Open a new view to recheck the files or observe a new publication. The CLI
checks the combined output against `--projection-bytes`, including newlines,
before writing. Single queries retain the selective reader.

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
- For a growing declaration use [follow and its recorder credit protocol](../product/ROTATION_REHEARSAL.md#follow-a-growing-directory).
- Use `ingest chain.json ledger catalog members --batch-members 4` for a
  bounded spool drain. Start at the committed cursor, import at most four
  consecutive files, then reconcile. The producer must rename complete
  immutable files into place. A missing position ends the batch without
  registering later files or declaring a gap. Retain older files for replay.
  The batch limit covers new members. Reconciliation and query verification
  still cover the published history.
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

### Name the committed history instead of a published view

The visible view depends on how it was reached. Its manifest names the one it
replaced, so two catalogs over the same ledger can disagree about the digest.
A reader that must find the same view again, for example after a restore, can
use the committed history itself:

```sh
pcap-search ingest chain.json ledger catalog members --committed
pcap-search query chain.json ledger catalog --cursor-sequence 7 --transport tcp
pcap-search sync chain.json ledger catalog members --cursor-sequence 7
```

- `ingest --committed` commits the available files, stages their documents and
  publishes nothing. It prints the [committed projection](../schemas/committed-projection.v1.schema.json)
  with its digest.
- `query`, `manifest` and `export-session` with `--cursor-sequence N` read the history that was
  committed at cursor N. Members committed later stay invisible, so the same
  ledger can grow while old positions are read. `chain.json` may be the shorter
  declaration of that time or any longer one. `visibility_sequence` is null.
- `sync` with `--cursor-sequence N` stages what a new or incomplete catalog
  lacks for that history. The digest is the same as before. `migrate` takes the
  option too, for a declaration that ends before the newest member.

Each position shares the staged documents of its members, so a further position
adds no documents. `cleanup` keeps only what the visible view and the newest
history need. Run `sync` for an older position to read it again.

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
a delete marker cannot stand in for the original. If the copy later turns out
to be damaged, reads stop with `source_quarantined`. Migrate again to a good
copy under a new key or version, since the damaged one stays quarantined.
The native adapter stores
a separate CRC32. Library callers can also supply ordered part lengths and a
composite SHA-256. Its input is the concatenation of binary per-part SHA-256
digests. A migrated standalone capture uses its original object and original
capture-point declaration, including an absent one, when re-indexed.

Defaults live in [Limits](../../crates/search/src/lib.rs). The local backend
uses one shard per index. It bounds visible indices and shards at 2,048 each,
members at 4,096, documents at 65,536, each document at 1 MiB, the combined
projection at 64 MiB and each source at 1 GiB. Carried member time extraction
reads the packets in batches that keep to the
[export limits](../../crates/export/src/lib.rs). Querying reads the bounded projection in memory.
The byte budgets constrain encoded data. Allocations, file metadata, transient
copies and earlier immutable generations require additional space.

## Selective query cost

`Catalog::query_matching` and the CLI use the same whole-session filter.
The reader checks every generation seal and manifest content digest,
including documents that cannot match. It borrows JSON keys, parses each
document once, then uses the spans of its embedded session and scope.
The fold checks canonical fields and the history of every group. Only
matching summaries enter the result vector. A selective query still reads
the complete bounded projection, so plan for work proportional to the
visible data.

To measure this cost on Linux, build the release binary and select an
empty scratch directory. Set `EXTERNAL_BYTES` to the measured project
storage outside the checkout and target tree, including any external
baseline. Omit `--baseline` for a single build.

```sh
python3 -B -m scripts.bench_search --bin target/release --scratch "$SCRATCH" \
  --external-bytes "$EXTERNAL_BYTES" --baseline "$OLD_SEARCH"
```

Each shape holds the source at 2,451 packets and 186,287 bytes with one
nine-frame TCP result. The UDP distribution gives 2, 25, 246 or 2,443
visible sessions. Each of eight trials creates a fresh catalog, using
the baseline writer if supplied. The two query processes alternate order
across trials and use the same pin. Any difference in result bytes fails
the run.

On the 2,443-session case we ran two series on a shared Linux x86-64
host. The first overlapped other CPU and disk work. Medians include
startup, pin checks and output. Both versions read about 4.62 MB per
query. The other shapes showed variable startup and storage latency.

| Series | Previous wall ms | Current wall ms | Previous user CPU ms | Current user CPU ms |
|---|---:|---:|---:|---:|
| 1 | 209.0 | 143.4 | 94.3 | 69.3 |
| 2 | 73.6 | 64.5 | 61.8 | 47.6 |

All 64 paired results agreed. A separate glibc allocation trace of
the 2,443-session query measured 79.4 MB of cumulative heap requests
before and 36.0 MB after. Peak requested heap stayed near 8.54 MB.
This reduces allocation churn. Large catalogs still need room for their
encoded documents and parsed rows.

### Repeated query cost

Add `--batch-size 8` to the [search benchmark](../../scripts/bench_search.py)
to repeat the same one-hit filter eight times in one process after the fresh
query. Across eight runs at each of four session counts, every line matched
the individual result. At 2,443 sessions the median logical reads were
4,622,416 bytes for either command. The fresh command took 109 ms and the
eight-query command took 91 ms in this run. The batch runs second with
warm host caches. These timings cannot establish a faster first lookup.
Preparation also retains the complete view and its indexes in memory.

## Qualification

The local gate covers native filesystem behavior on the test host. It includes
process interruption, competing commits, repair, compaction and a pinned
export after cleanup. No network filesystem, OpenSearch alias, remote object
store, deployed service, power-loss durability or representative throughput
is qualified by these tests. External service qualification remains separate.

## Register search

The [register search guide](TRANSACTIONS.md) covers the offline command,
the desktop API, evidence links and incomplete results.
