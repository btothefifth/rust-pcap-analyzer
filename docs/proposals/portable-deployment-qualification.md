# Proposal: portable deployment, scale and migration rehearsal

Design note for the draft pull request of the same name, which holds the
objectives and acceptance criteria. When the feature lands, its contract moves
into a deployment page in the product docs (which does not exist yet), the
figures into [STATUS](../STATUS.md#measured), and this file is deleted.

## What exists today

- **The local gate.** `python3 scripts/check.py quick|full|research` holds the
  only gate table: 26 gates (11 `quick`, 13 more in `full`, 2 `research`).
  Receipts go to `out/check/<commit>[-dirty]/<selection>/` with a
  `summary.json`; a run takes an `fcntl` lock, so the gate is POSIX-only. It
  downloads and installs nothing. A local `full` pass is acceptance; hosted CI
  is a mirror ([CONTRIBUTING](../../CONTRIBUTING.md)).
- **What the gate needs on the machine,** read from the gate code: Rust 1.85.1
  with clippy and rustfmt (`rust-toolchain.toml`), building with
  `--locked --offline`; Python 3.11 or later; ruff 0.17.6 in
  `.local-tooling/venv` (`python-lint`); Node.js (`web-tests`); a C compiler
  `cc` (`live-denial`, `linked-abi`); GNU time at `/usr/bin/time` (`bench`);
  git. The workspace has no external crates, but `fuzz-replay` builds the fuzz
  crate, whose ten registry dependencies (`libfuzzer-sys` 0.4.10 among them)
  must already be in the Cargo cache: `fuzz/README.md` says to fetch them once,
  online.
- **Platforms.** Only Linux x86-64 has run the gate; Windows and macOS are
  untested ([STATUS](../STATUS.md#not-done)). Workbench cancellation on Windows
  is unvalidated ([GUI](../product/GUI.md#local-security-boundary)).
- **Benchmarks.** `scripts/bench.py` `generate`, `run` and `check`. `run`
  times each analyzer under GNU time; `check` is the `bench` gate step, with
  peak-memory ceilings about twice the measured use on one 4 MiB capture. The
  generator writes about 84 bytes per packet (a 4 MiB capture held 50,778
  packets when generated for this note). The figures in STATUS are one core,
  8 and 32 MiB, two runs.
- **#10's measurement plan.** The index path and the replay path are measured
  separately; the small local benchmark stays in the gate; one representative
  chain through the real writer is endpoint evidence, outside the gate; core
  counts derived from one core are planning, not evidence.
- **Not present.** No Compose file, container image, search or object-store
  client, backend contract suite, migration tool or backup procedure. The
  `ObjectSource`, `ObjectSink` and `DocumentSink` interfaces the roadmap calls
  existing are specified in #9 and have no code.
- **Disk ceiling.** [AGENTS](../../AGENTS.md) keeps the project's total local
  disk use strictly below 200 GB, counting build trees, captures, outputs and
  project storage outside the checkout. This checkout, with its build trees,
  measured about 7.5 GB (apparent size) when this note was written.

## Two entry points, kept apart

1. **A one-command demo**, profile A only: a temporary directory, the
   checked-in fixtures, no network. It runs #17's path, exports a case (#19),
   runs a semantic query (#21) and builds the quality view (#22). It becomes a
   `full`-tier gate step, since it downloads nothing.
2. **A qualification script** (working name `scripts/qualify.py`), never a gate
   step: it runs the backend contract suite against profile B and the larger
   benchmarks. Starting containers pulls images, and the gate's rule is that
   nothing is downloaded or installed.

## One backend contract suite

One parametrized suite over #9's interfaces. The filesystem implementation
runs it in the gate; a profile B composition runs it from the qualification
script. Its cases:

- crash and retry at each prepare, commit and visibility step;
- a stale publisher (#9's marker compare-and-swap);
- compaction and reconciliation;
- source quarantine after a failed record verification (#8);
- reads pinned to an older chain revision (#7).

Results are compared after normalization: query result identities, coverage
statements and verified bytes must be equal. Physical identifiers (index names,
version IDs, ETags) may differ and are not compared.

**Capabilities are probed, not assumed.** Before the suite, the script checks
the backend for an atomic alias request that fails when a remove names a
non-member (or an explicit "must exist" flag), and for create-only and
conditional writes. A missing capability selects #9's adapter-only visibility
or is reported `unsupported` with its name. A local emulator passing the probe
is local-service evidence, not proof of the cloud service's behaviour.

## Migration rehearsal

`migration-manifest.v1` (working id) lists every immutable item: object
versions with their version bindings, receipts, sealed artifacts, chain
cursors, workspace manifests and case packages. Per item it records the source
locator, the destination locator, length and SHA-256.

1. Copy each item create-only to a fresh backend. Originals are never moved
   or changed.
2. Verify every copy and the source mapping before activation. A destination
   store assigns its own version IDs, so evidence keeps naming the original
   identity and resolves through the verified mapping; nothing historical is
   rewritten.
3. Activate by moving the workspace's backend selection (#18's manifest
   pointer).
4. Rebuild projections from the committed artifacts and compare normalized
   query outputs with the source backend.
5. Re-export each prior case and compare its manifest digest (#19).
6. Roll back by moving the pointer back; the source backend is untouched.

Backup and restore are the same procedure to a backup location and back into a
fresh workspace.

**Identity hazard.** #6's session identity includes the capture point, which
defaults to the object identity. Re-indexing a migrated object under its new
identity would therefore change session identities. Migration rebuilds
projections from committed artifacts, never by re-indexing, and the demo
declares capture points explicitly.

## Benchmarks and the disk ceiling

Seeded datasets from the existing generator, by its measured density:

| Dataset | Capture | Index outputs (range index 64 B and frame list 8 B per packet) |
|---|---|---|
| 1M packets | about 84 MB | about 72 MB, plus session records |
| 10M packets | about 0.84 GB | about 0.72 GB, plus session records |

The index outputs are estimated from the layout in #6, not measured. Sort
spill is bounded by `pcap-index --work-bytes` (default 4 GiB, outputs
included). The full-output analyzers write 55 to 100 output bytes per input
byte (STATUS), so at 10M packets they would pass the benchmark's 16 GiB output
limit. At that size only the index, search and replay paths run; the
full-output analyzers keep the sizes STATUS already reports.

Profile B's container images and volumes are project storage outside the
checkout and count toward the ceiling. Every run first measures occupancy and
estimates its peak, and stops with headroom.

Each figure records the machine, toolchain, profile, at least three runs, and
for profile B the pinned image digests. The gate checks configured limits and a
pinned local baseline (`bench check` ceilings), never a cloud target.

## Open decisions

1. **Profile B services.** A pinned Compose file with a search service and an
   S3-compatible store bound to 127.0.0.1, images pinned by digest and
   credentials generated per run (recommended), or a search service only, with
   the filesystem object store.
2. **Demo as a gate step.** A `full`-tier step (recommended), or a separate
   command outside the gate.
3. **Fuzz dependencies offline.** Document the one online `cargo fetch`
   (recommended), or vendor the ten crates into the repository.
4. **Run count.** Three runs for every published figure (recommended, as the
   roadmap asks), where #10 proposes two.

## What the external sources say

The roadmap cites OpenSearch's documentation of a Docker Compose setup for
development
([OpenSearch Docker](https://docs.opensearch.org/latest/install-and-configure/install-opensearch/docker/))
and of atomic alias operations with an explicit `must_exist`
([aliases API](https://docs.opensearch.org/latest/api-reference/alias/aliases-api/)),
and S3's documentation of conditional writes
([conditional writes](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html))
and of version-aware and range reads
([GetObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html)).
Its conclusion stands here: local emulation is useful, and it is not proof of
those cloud guarantees.
