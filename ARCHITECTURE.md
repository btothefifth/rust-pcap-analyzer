# Architecture

A layered Cargo workspace with one transport pipeline. A dependency-free kernel
owns bytes, capture containers, transport reassembly and storage primitives. One
protocol crate owns every dissector. Three drivers (snapshot, windowed stream,
disk-backed history) run the same pipeline with different retention policies.
Sinks and command-line tools sit on top. Cargo's dependency graph enforces the
layers, and the `deps` gate of `scripts/check.py` holds the graph to the table
below.

The [product roadmap](docs/product/product-strategy-and-local-first-roadmap.pdf)
describes the investigation workflow. The boundaries below describe the implementation.

## Live input

The [live CLI](docs/product/LIVE_CAPTURE.md) keeps interface ownership in a
supervised dumpcap process. Its PCAPNG output enters the stream driver
through `analyze_with_records`. An observer writes the original records and
reads cumulative interface statistics. The same registry and product sink
process files and pipes. The provider must exit successfully before the
reader accepts EOF. The last file published is the receipt.
The [read-only watcher](docs/product/LIVE_CAPTURE.md#watch-events-in-another-terminal)
follows the staged event file across publication. It marks every event
provisional until it verifies the receipt and matches the observed log digest.
[Live directory imports](docs/product/LIVE_IMPORT.md) verify the source
and event chain before indexing a private copy. Capture quality retains the
reported interface counters and receipt digest per source. Ordinary file tools take
a raw capture path and have no receipt requirement. Give them sealed files.

## Local investigation

The [storage and query decision](docs/adr/0005-query-storage.md) separates
immutable captures, native indexes and replaceable search views. It also
sets the criteria for optional database backends.

The [portable storage guide](docs/product/PORTABLE_STORAGE.md) describes
two independent choices. A desktop job can keep a native packet directory,
compressed detail or both. A session query compiles a validated request
against a pinned view and follows the result back to native evidence.
The [shared worker](docs/product/SHARED.md) coordinates publication and
membership in PostgreSQL. It restores pinned files or object versions for
the same native readers. Optional clients stay outside the Cargo workspace.

The CLI and loopback server both call `tools/desktop/workspace.py`. The
[workspace](docs/product/INVESTIGATOR.md) keeps a manifest pointer, immutable
input versions and snapshots. The modules in `tools/desktop/investigation`
coordinate native commands. All versions of a rotation share
[one growing store](docs/adr/0006-rotation-store.md) and read it as it was at their
own cursor. `investigation/follow.py` [keeps up with a recorder](docs/product/RECORDER.md)
in bounded steps, and what is published is its only cursor. `investigation/decoding.py`
decodes for it in advance. Ingest adds to the ledger and the search projection,
views check the projection against the snapshot, and drill-down exports the
session before running the evidence builder. The web client receives
original packet coordinates and field values from those native reports.

Other people may be able to write in the capture root. `tools/evidence/incoming.py` opens each
file there step by step from the root, and what reads, hashes or copies it, native programs
included, gets that [open file](docs/product/DEPLOYMENT.md#capture-folders-where-other-people-can-write)
and never a path that was checked earlier.

The [process timeline](docs/product/PROCESS_TIMELINE.md) consumes verified
session replays, register interpretations and quality rows. The desktop
and CLI use the same builder. A case carries the observations and inputs
needed by the offline reader to check them.

The [question adapter](docs/product/QUESTIONS.md#supply-your-own-question-adapter)
accepts two byte callbacks from a Python host. The workspace owns tool
execution, scope checks and verification of typed claims. The CLI and
desktop ship only the deterministic implementation. Custom drafts remain
outside the v1 case format.

The [topology view](docs/product/TOPOLOGY.md) groups scoped session
records. A verified replay can refine the direction with the history
command's [opening report](docs/history/OPENING.md). Operator assertions
are stored separately from the graph.

The [quality view](docs/product/QUALITY.md) joins two separately identified
components. The frame reader reconciles receipts and indexed record headers.
The replay reader supplies observations for sessions with verified results.

[Register search](docs/search/TRANSACTIONS.md) selects TCP sessions from
immutable index records. One native program makes the rows (`pcap-bundle rows`, called by
`investigation/row_index.py`) and the digest of the evidence that they stand for. The workspace
publishes them with coverage in a disposable SQLite file. Whoever opens a row gets the evidence
from the replay path, which is checked against the packets in Python and compared with the row.
The predicate evaluator keeps map interpretations separate from wire words. It also says what a
condition can give for an outline of many rows (`investigation/row_outline.py`), so that a search
leaves out results without reading them.

[Replay jobs](docs/product/replay-jobs.md) bind an immutable request to its
snapshot. The cache key covers the session, input history and producers.
Publication verifies the complete result directory. The comparison reader
joins fields by the evidence behind the original observation. A search has
[helper programs](docs/search/TRANSACTIONS.md#several-at-a-time) make the next rows. It alone
keeps them, in its own order.

[Portable cases](docs/cases/PACKAGES.md) use a separate stored ZIP format.
The reader checks inventory, original records, evidence references and
dependency claims before attempting reproduction. That step runs registered
local producers only. The retention journal tracks the original dependencies
independently of search projections and portable copies.

## Crates

```mermaid
graph TD
  core[pcap-evidence-core]
  protocols[pcap-evidence-protocols] --> core
  snapshot["pcap-evidence (snapshot engine, report, CLI)"] --> protocols
  stream[pcap-evidence-stream] --> snapshot
  stream --> protocols
  history[pcap-evidence-history] --> protocols
  bgp[pcap-evidence-bgp] --> core
  index["pcap-evidence-index (pcap-index)"] --> core
  index --> protocols
  export["pcap-evidence-export (pcap-session)"] --> index
  export --> snapshot
  export --> core
  bundle["pcap-evidence-bundle (pcap-bundle)"] --> export
  bundle --> snapshot
  bundle --> protocols
  bundle --> index
  bundle --> core
  search["pcap-evidence-search (pcap-search)"] --> export
  search --> index
  search --> core
  product["pcap-evidence-product (sinks, pcap-product, pcap-depth)"] --> stream
  product --> bgp
  product --> bundle
  ffi[pcap-evidence-ffi] --> snapshot
  testkit["pcap-evidence-testkit (dev-dependency only)"]
```

| Crate | Directory | Owns |
| --- | --- | --- |
| `pcap-evidence-core` | `crates/core` | Errors and limits, exact time, SHA-256, the output-only JSON encoder, provenance (`PacketId`, `EvidenceBytes`, spans), PCAP/PCAPNG readers and writer, link/tunnel/IP layers, IP fragment reassembly, TCP reassembly and loss attribution, the transport pipeline, binary codec, sealed-blob framing, no-clobber publication, the argument cursor for command-line tools. Depends on `std` only. |
| `pcap-evidence-protocols` | `crates/protocols` | Every dissector, one module per family (DNP3, Modbus, IEC 104, ISO/S7, OPC UA, CIP, BACnet, fieldbus, STP, IEC 61850, Zigbee, IT protocols), each with probe, framer, decoder and, where it has one, session, correlator and projection; the protocol registry; the one request/response correlator (`transaction`); what the packets before a part of a long connection say about it (`continuity`); the depth model and continuation parser. |
| `pcap-evidence` | `crates/snapshot` | The snapshot engine (whole capture in memory), its analysis report, the correlation adapters, the packet index (`PCIDX001`) and the `pcap-evidence` CLI. |
| `pcap-evidence-stream` | `crates/stream` | The bounded-window streaming engine, typed events, the event sinks (NDJSON), the analyzer plugin registry and window-close correlators, and the `pcap-stream` CLI. Depends on the snapshot crate for shared engine configuration; the parity harness in its tests compares the two engines. |
| `pcap-evidence-history` | `crates/history` | The disk-backed history journal and store, range queries, and the history application path (`pcap-history`, `pcap-evidence-history-app`). |
| `pcap-evidence-bgp` | `crates/bgp` | BGP wire decoding, sessions, the route reducers in `rib/` (`adj_rib_in`, the versioned Adj-RIB-In; `candidate_state`, the reducer of MRT and BMP replay, feed replay and association selection), MRT and BMP import, the BGP stores, persisted analyses, and `render/` (every BGP output document builder and the claims tables). Depends on core only. |
| `pcap-evidence-bundle` | `crates/bundle` | [Transaction evidence](docs/bundle/CONTRACT.md) from original TCP observations and protocol reports, including checks against source records and fresh replay. |
| `pcap-evidence-search` | `crates/search` | [Local search](docs/search/CONTRACT.md), versioned sources, staged projections, atomic visibility, compaction and pinned session lookup. |
| `pcap-evidence-export` | `crates/export` | Selects sessions from pinned index artifacts, verifies ranges from a local source, writes captures and manifests and translates [replay evidence](docs/export/CONTRACT.md) to the original packet coordinates. |
| `pcap-evidence-index` | `crates/index` | The session index of a sealed capture or a [declared rotation](docs/index/CHAIN.md) (`pcap-index`): a fixed-size session ledger that decides TCP generations with `core::tcp::decide`, Community ID, the sealed range index (`range-index.v1`), a bounded external sort, and all-or-nothing publication of a run directory with its receipt. The chain driver checkpoints header state and commits each member through a versioned cursor. Uses bounded protocol probes for advisory hints. Reassembly of TCP streams and application decoding belong to replay. See [docs/index/CONTRACT.md](docs/index/CONTRACT.md). |
| `pcap-evidence-product` | `crates/product` | The product and depth sinks (`ProductSink`, `DeepSink`), the product plugin registry, TLV output, and the `pcap-product` and `pcap-depth` CLIs. |
| `pcap-evidence-ffi` | `crates/ffi` | The C ABI over the snapshot engine; the only crate allowed `unsafe`. |
| `pcap-evidence-testkit` | `crates/testkit` | Test builders (captures, packets, DNP3, Modbus, BGP, MRT, BMP), strict JSON reading with path lookups, scratch directories. Dev-dependency only; it uses no production encoder. |

The fuzz targets live in `fuzz/` with their own lockfile.

## Pipeline

```text
capture bytes
  └─ core::capture        PCAP / PCAPNG records, metadata, secrets redaction
      └─ core::pipeline   link → tunnel → IP → fragment → TCP/UDP, one walk
          │                driver supplies a PacketObserver and an EvictionPolicy
          ├─ snapshot      retains everything; report after the walk
          ├─ stream        retains a bounded window; events as it goes
          ├─ index         header-based ownership, bounded probes, session records at EOF
          └─ history       spills to a sealed store; ranges replay later
              └─ protocols registry: probe → framer → decoder → session
                  └─ correlators (transaction, DNP3 confirmation) → projection
                      └─ sinks: report JSON, NDJSON events, TLV, depth/product
```

Only `core::pipeline` walks the layers; a driver contains no header parsing.
Each protocol is implemented once, in `protocols`; drivers and sinks are
adapters that contain no protocol field offsets. Types that carry a validated
claim keep their fields private and are built only by the decoder that
validated them.

## Rules

- **Typed in, JSON out.** `Json` values are created by projection code and read
  only by encoders. Stored or external JSON is read at one boundary module and
  becomes typed values.
- **Vocabulary is enums.** Statuses, reasons, issues and protocols are enums
  with `as_str()`; code decides on the enum or on `ErrorCode`, never on an
  error's label (`tools/tests/test_error_field_control_flow.py`). `Debug` and
  `Display` text never reaches schema'd or persisted bytes.
- **Compatibility lives at versioned boundaries:** container formats by magic
  and version, output schemas by `name.vN`, the history engine identity. Golden
  files (`scripts/golden.py`) pin each; changing bytes means a stated rule and
  regenerated goldens in the same commit.
- **Budgets.** Every limit has one default next to its struct; no byte budget
  defaults above 1 GiB; a larger one is an explicit flag. Exhausting a budget
  fails explicitly; it never truncates output silently and never lets a
  correlator judge partial input.
- **Claims.** Always-false claim fields (for example
  `endpoint_state_established`) come from claims tables at render time, and the
  golden tests prove every such key is present and false.
- **Evidence semantics.** The policy decisions in
  [ADR 0001](docs/adr/0001-evidence-policy.md) hold: immutable source bytes, exact
  time, no synthesized bytes, explicit gaps and conflicts, no overwrite,
  explicit budget failure.
- **Offline Rust tools** have no external runtime dependencies. Only the live
  CLI starts dumpcap. `unsafe` stays in `pcap-evidence-ffi`.

## Validation

`python3 scripts/check.py quick|full` is the only entrypoint and holds the only
gate table (`--list` prints it: formatting, dependency graph, clippy, tests,
fixtures, Python lint and tests, web tests, goldens, schemas, docs, hosted
workflow syntax, doctests and rustdoc, release builds, feature sets, fuzz corpus
replay, benchmark memory bounds, CLI, semantic cases, output parity, the linked
ABI, offline capture-provider tests, live-capture denial, mutation, and the research tier). Receipts go to the ignored `out/check/`
directory. Acceptance is a local `full` pass. Hosted CI mirrors the entrypoint
when its limited quota allows; it is never the acceptance signal, and a run
skipped for quota is ignored.

## Where to read next

- [docs/STATUS.md](docs/STATUS.md): what is supported now.
- [docs/product/READINESS.md](docs/product/READINESS.md): for which use it is ready, and what is missing.
- [docs/product/OUTSTANDING.md](docs/product/OUTSTANDING.md): the known faults and limits, with a next step for each.
- [docs/streaming/CONTRACT.md](docs/streaming/CONTRACT.md): the streaming
  event contract, including transactions and confirmations.
- [docs/API.md](docs/API.md): the library API and the JSON representation.
- [docs/archive/2026/implementation/ARCHITECTURE_PLAN.md](docs/archive/2026/implementation/ARCHITECTURE_PLAN.md):
  the refactor that produced this layout, with its progress table (archived).
