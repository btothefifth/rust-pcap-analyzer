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

## Evidence tiers and release scope

Three tiers, each reported on its own and never substituted for another:

1. **Native acceptance (profile A), mandatory.** The gate on one machine, with
   checked-in fixtures and no network. Every change passes it.
2. **Real local-service qualification (profile B).** The qualification script
   against real services on loopback, recorded with their image digests. It is
   evidence about those services on that machine, not a gate.
3. **Cloud endpoint qualification (profile C), later.** The same suite against
   a real versioned bucket and search endpoint. Neither of the first two tiers
   stands in for it.

The first local release is the roadmap's M0 plus M1 on profile A: #17's path,
the #18 workspace, #19 case packages, and #20 pinned replay and diff. It needs
tier 1 only: the demo path below, natively. M2 (#21 to #24) builds on it and
does not gate it. Profile B, the larger benchmarks and cloud qualification do
not gate it, nor does third-party parity (#11, #15, #26). The demo calls none
of the extensions (natural-language answers #25, multi-sensor correlation #27,
baselines #28, live analysis #12 and #16), and their qualification is not part
of the mandatory tier.

## Two entry points, kept apart

1. **A one-command demo**, profile A only: a temporary directory, the
   checked-in fixtures, no network. It runs #17's path in a #18 workspace,
   exports a #19 case and verifies it offline, and runs a #20 pinned replay
   and diff. The #21 semantic query and the #22 quality view join the demo
   when M2 lands; they are not part of the first release. It becomes a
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
- reads pinned to an older investigation snapshot (#18), whose input revision
  set names an older chain revision (#7).

Results are compared after normalization: query result identities, coverage
statements, verified bytes and investigation snapshot identities must be equal.
Physical identifiers (index names, version IDs, ETags) may differ and are not
compared; projection manifests (#9) are compared with them removed.

**Capabilities are probed, not assumed.** Before the suite, the script checks
the backend for an atomic alias request that fails when a remove names a
non-member (or an explicit "must exist" flag), and for create-only and
conditional writes. A missing capability selects #9's adapter-only visibility
or is reported `unsupported` with its name. A local emulator passing the probe
is local-service evidence, not proof of the cloud service's behaviour.

## Migration rehearsal

`migration-manifest.v1` (working id) lists every immutable item a migrated
workspace needs:

- object versions with their version bindings, receipts and sealed artifacts
  (#6);
- chain cursors, and #7's chain declarations, history pages, revision records
  and checkpoints;
- #8's export manifests;
- #14's map versions;
- #18's workspace manifests and investigation snapshots;
- #19's case packages and retention pins;
- #23's annotation revisions.

It includes every item inside a case dependency closure (#19) or under a
retention pin (#19, #20); a pinned item missing from the manifest blocks
activation. Per item it records the original identity, the destination
locator, length and SHA-256.

1. Copy each item create-only to a fresh backend. Originals are never moved
   or changed.
2. Verify every copy and write its locator mapping (below) before activation.
   A single mismatch blocks activation and names the item.
3. Activate by moving the workspace's backend selection (#18's manifest
   pointer).
4. Rebuild projections from the committed artifacts, never by indexing the
   destination objects under their own identities, and compare normalized
   query outputs with the source backend.
5. Re-export each prior case and compare its manifest digest (#19).
6. Roll back by moving the pointer back; the source backend is untouched.

Backup and restore are the same procedure to a backup location and back into a
fresh workspace.

## Identity-preserving migration

**Definition.** A migration is identity-preserving when copying bytes to a
different store, key or version changes where they are read from and nothing
they are called. Every identity minted before the migration keeps its value:
object identities and their version bindings, capture points and epochs,
session identities, receipt keys, evidence references, investigation snapshots
(#18), case manifest digests and case dependency closures (#19). Each resolves
through a verified locator mapping. Nothing historical is regenerated from the
destination's names.

**Why #6 makes this matter.** #6 indexes a lone capture as a one-member chain
whose epoch is the object's source SHA-256. It encodes the capture point as
tagged bytes: the declared `--capture-point` text, or, when none was declared,
the object identity (store, key, version ID) given by `--object-store`,
`--object-key` and `--object-version` (`crates/index/src/config.rs`,
`capture_point_bytes`). The two cases carry different tags, so they never
coincide: declaring the object identity's text as `--capture-point` still
gives other bytes. The receipt records which case applied, as
`capture_point.declared` (the text, or null) and `capture_point.sha256`. The
session identity hashes the capture point, and the run key includes the object
identity. A destination store assigns its own key or version ID. Indexing the
copied object under that new identity would give every session of the capture
a new identity, even though the bytes and SHA-256 are unchanged, and evidence
references, case manifests and pivot links (#26) would name identities nothing
resolves. An explicit `--capture-point` keeps session identities only for
captures that declared one when first indexed.

**Locator mapping** (`locator-mapping.v1`, working id), one entry per migrated
object:

- the original object identity (store, key, version ID), which stays the
  object's name;
- the destination locator (store, key, version ID) as the destination assigned
  it, and that location's validator: its ETag, or the native backend's
  generation. A validator is an opaque token, compared only for equality;
- the length and source SHA-256 verified when the entry was written, equal to
  the original version binding's;
- the digest of the migration manifest that produced it.

A locator mapping is create-only and sealed: the workspace manifest revision
that activates it records its SHA-256, and every read checks that digest
before it uses an entry. A mapping whose bytes no longer match is refused
before any read, naming the mapping.

Rules:

1. An entry is usable only after the copy's length and SHA-256 match the
   original version binding. A mismatching entry is refused; one original
   identity never maps to two digests (#6's version binding rule).
2. Reads start from the original identity: look up the entry, read the
   destination, and verify as today (#8 checks each range read against the
   original range index). Each read names the destination's version ID and
   sends `If-Match` with its validator. A validator that no longer matches,
   because the destination object was replaced, fails the read with #8's
   `source_read_failed`: a read failure, not corruption, so nothing is
   quarantined. A destination locator is never written into an identity, a
   receipt or an evidence reference.
3. Mappings compose to the original. Migrating a migrated object maps the
   original identity to the newest locator and its validator; an intermediate
   locator never becomes an original.
4. Re-indexing after a migration (for example under a new analyzer profile)
   passes the original object identity from the mapping as `--object-store`,
   `--object-key` and `--object-version`, and passes `--capture-point` only
   when the original receipt's `capture_point.declared` is not null, with that
   text. Session identities then stay equal. The rehearsal compares the new
   receipt's `capture_point.sha256` with the original's and refuses a re-index
   where they differ, such as a fallback capture given a `--capture-point`.
   Indexing a destination object under its own identity makes a new capture
   with new identities; it is never published as the migrated one.
5. Rollback deletes nothing. Moving the backend selection back makes the
   original locators current again, and the mapping entries stay as a record.

The rehearsal includes one lone capture indexed without `--capture-point`, so
the object-derived fallback is exercised; the demo itself declares capture
points. Its cases include:

- re-indexing the fallback capture with a `--capture-point` added gives
  different session identities, and the rehearsal refuses it;
- after migration, an export through the mapping sends the destination's
  validator in `If-Match` and verifies against the original range index; with
  the destination object replaced, the export fails with `source_read_failed`
  and nothing is quarantined;
- a locator mapping with one byte changed is refused before any read, naming
  the mapping;
- `migration-manifest.v1` and `locator-mapping.v1` each have a schema file and
  golden cases; the manifest's golden case holds one item of each kind listed
  above.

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
for profile B the pinned image digests.

**Two kinds of measurement, kept apart.** The gate keeps #10's cheap native
regression check: `bench check` on small generated inputs, on every change,
against configured limits and pinned local ceilings, never a cloud target. The
larger seeded datasets, the repeated three-run qualification figures and every
profile B run belong to the qualification script; they are never a gate step
and never block a change. A qualification figure can justify changing a gate
ceiling, in a commit of its own.

**Measured limits, not guarantees.** Benchmarks and recovery tests describe
what was measured on the stated machine and configuration:

- the largest dataset that completed, its rates and latencies, peak RSS and
  peak disk, and where a larger run stopped and why (a budget, the disk
  estimate, a failure);
- for each injected crash, restore and rollback: what was recovered, what was
  redone, the measured recovery time and the bounds it ran under.

A size that was not run is reported as not run, not extrapolated. Core counts
derived from one core stay planning (#10). No figure is a capacity claim,
throughput guarantee or SLA, and no recovery claim covers a failure that was not
injected.

## Open decisions

1. **Profile B services.** A pinned Compose file with a search service and an
   S3-compatible store bound to 127.0.0.1, images pinned by digest and
   credentials generated per run (recommended), or a search service only, with
   the filesystem object store.
2. **Demo as a gate step.** A `full`-tier step (recommended), or a separate
   command outside the gate.
3. **Fuzz dependencies offline.** Document the one online `cargo fetch`
   (recommended), or vendor the ten crates into the repository.
4. **Run count.** Three runs for every published qualification figure
   (recommended, as the roadmap asks). #10's in-gate regression check keeps its
   own inputs and run count.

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
