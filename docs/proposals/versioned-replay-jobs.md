# Proposal: versioned replay jobs, a verified cache and typed analysis diffs

Design note for the draft pull request of the same name, which holds the
objectives and acceptance criteria. When the feature lands, its contract moves
into [GUI](../product/GUI.md) and the product docs, the measured figures into
[STATUS](../STATUS.md#measured), and this file is deleted.

## What exists today

- **Workbench jobs** (`tools/desktop/server.py`, `worker.py`,
  `resources.py`). A job is a random 32-hex directory with `job.json` and
  `state.json`. States are `queued`, `running`, `cancelling`, `complete`,
  `failed`, `cancelled` and, after a restart, `interrupted`. One analysis job
  runs per workspace. `ResourceGuard` enforces a disk budget and a timeout and
  honours a `cancel.request` file; cancellation signals the worker's process
  group. A restart marks unfinished jobs `interrupted` with
  `source_binding: provisional_prefix`. There is no deduplication, no cache
  key, no retry rule and no diff.
- **Exact replay with a trusted executable.** `tools/evidence/index.py`
  `verify` re-runs a named executable with the configuration recorded in the
  `analytics.v1` projection (`replay_args`), rebuilds the projection and
  compares every table. It reports the executable's SHA-256. `build` alone
  reports `semantic_replay_verified: false`. That separation is the one this
  feature needs.
- **The engine's self-description is a version, not a build.** The stream
  engine's `capture.start` names `implementation: pcap-evidence-stream/0.1.0`
  and its configuration. Two builds with different code can print the same
  string, so a cache key cannot rely on it.
- **A typed comparison precedent.** `tools/research/contract.compare_fields`
  compares two `interpretation.v1` snapshots by (layer, key) with outcomes
  `same`, `different` and `not_comparable`, and treats a layer whose coverage
  is not complete as not comparable.
- **Run identity before work.** #6's run directory is named by a SHA-256 over
  every setting that can change an output byte, known before the source is
  read, and published all or nothing by renaming a work directory. A second
  run verifies the first instead of publishing again.

What replay itself needs is specified elsewhere: #8 exports a session and
replays it (`analysis_scope: session_replay`, translated spans), and #13
builds `transaction-evidence.v1` with evidence references. Neither is built.

## The job envelope and the key

A request becomes `replay-job.v1` (working id), written create-only and never
changed. Its key is a SHA-256, in the canonical binary encoding #13 uses
(`core::codec`: little-endian integers, `u32`-length-prefixed byte strings),
over every input that can change an output byte:

- the session identity and the chain revision (#7);
- the committed receipt digests of the members the exported sessions span
  (#6), and the digests of the committed gap records among those members
  (#7), so a `--with-predecessors` export whose predecessor lies across a gap
  keys differently from one over contiguous members;
- the chain declaration's header digest, from the snapshot entry (#18), which
  fixes the logical observation scope #8 supplies to reconstruction. A lone
  capture has none, and each of its (section, interface) pairs is its own
  scope (#8). The receipts, gaps and declaration together fix the coverage
  boundaries and their kinds (`informational`, `reconstruction-limiting`,
  `pairing-limiting`) that #8 applies during replay;
- export options that change the export (including ambiguous packets);
- the SHA-256 of each engine executable the replay runs, and the profile's
  configuration digest;
- each map's identifier, version and SHA-256 (#14);
- analysis options that change output bytes.

A limit that can only make a run fail, never change a successful output (for
example a maximum output size), is recorded in the envelope but kept out of
the key, as #6 keeps it out of the run identity.

**Snapshot.** A request comes from one investigation snapshot (#18). The
chain revision, the receipt and gap digests and the declaration header digest
are taken from that snapshot's entry for the session's chain, and the
executables (by role), profile and maps from its analysis identity. Export and
analysis options are the request's own, not the snapshot's.
The envelope records the snapshot digest; the key leaves it out, so two
snapshots that share those inputs share one result. A result is valid for any
snapshot whose entry and analysis identity give the same key.

State is separate: a small `state.json` updated with the existing atomic
replace. The vocabulary stays the workbench's (`complete`, plus `interrupted`
after a restart) rather than the roadmap's `completed`.

## The cache and publication

A result lives at `results/<key>/`. A worker builds it in its own work
directory and publishes it by rename, with `analysis-manifest.v1` (working id)
written last: the key, the export manifest digest, the coverage boundaries
#8 applied (kind and position), the replay output, the transaction bundles,
and every file's length and SHA-256.

| Crash after | On restart |
|---|---|
| the envelope | the job is re-queued under the same key |
| the export, before replay | the work directory is removed; the job retries |
| the replay output, before the manifest | the same |
| the rename | the result exists and verifies; the job is marked `complete` |
| `complete` | nothing to do |

**Two identical requests.** Submission looks the key up first and attaches a
second request to a queued or running job. If two workers still race (forced
in a test), one rename wins; the other verifies the winner's manifest, removes
its own work directory and publishes nothing.

**Retries** are explicit. A worker exit or a transient I/O error is retried at
most twice under the same key. Record verification failure and
`source_quarantined` (#8), malformed input and budget exhaustion are never
retried: the same request would fail the same way.

**Corruption** is checked before use: reading a result first verifies every
file against its manifest. A mismatch moves the entry to `quarantine/` (kept,
not deleted) with `cache_entry_corrupt`, and the job recomputes with the
executables the key names. When one of them is missing or no longer matches
its SHA-256, which can happen to a pinned entry kept long after its build, the
result reports both `cache_entry_corrupt` and `reproduction_unavailable`
(`pinned_executable_missing` or `pinned_executable_mismatch`). No other
executable is run in its place.

## Verifying old results

| Status | Needs |
|---|---|
| `record_verified` | the spans' bytes and the range index (#6, #8) |
| `digests_consistent` | the analysis manifest and the evidence references |
| `reproduced` | the pinned executable, re-run and compared, as `verify` does today |
| `reproduction_unavailable` | reported with `pinned_executable_missing` or `pinned_executable_mismatch` |

Executables are registered by the operator and recorded by SHA-256. A job never
runs an executable it finds in a result, a package or a request.

**Retention.** Eviction follows #19's retention pins. It removes result
directories only and never touches receipts, range indexes or object versions.
A result a retention pin names is kept, with `retained_pinned_by_case`
recorded; only a recorded release (`released_by_policy`) lets eviction take
it. An unpinned result is a cache entry: evicting it costs a recompute, never a
finding.

## Typed diffs

`analysis-diff.v1` compares two analysis manifests' typed outputs, never their
JSON text. A field's identity across runs is the session identity, the first
request record (object version and record offset) and the field path; run
sequence numbers are not stable. An unpaired response has no request record,
so its fields are keyed by the response's own first record instead, with the
side (`response`) in the identity so the two forms never collide. Each row names the old and new evidence
references and the key inputs that differ. Each side names its investigation
snapshot, so a diff between revision R and R+1 is a diff between two named
snapshots, never between two revision numbers.

| Outcome | When |
|---|---|
| `unchanged`, `changed` | both sides have the typed field |
| `added`, `removed` | the field exists on one side and the other side has no undecoded region covering it |
| `newly_decoded`, `no_longer_decoded` | the other side has an undecoded region there; the row carries its layer-1 reason |

A gap therefore never produces a `changed` or `removed` row, and a later
revision that fills a gap produces `newly_decoded`, not a correction.

## Measurement

Cold and warm replay latency, bytes read (#8's counting reader), cache hits,
peak RSS and disk, on a pinned local dataset: #17's fixtures plus sessions of
three sizes from `scripts/bench.py`, as #10 proposes. Results go into STATUS
with machine and method; no speedup is claimed before it is measured. Inputs
stay in the bench scratch directory, sized in MiB, as
[AGENTS](../../AGENTS.md) requires.

## Open decisions

1. **Key inputs.** Only settings that can change an output byte (recommended,
   as #6 does), or every setting.
2. **Worker concurrency.** Default 1, the workbench's rule today, with an
   explicit maximum of 4 (recommended).
3. **Engine registry.** Operator-registered executables recorded by SHA-256
   (recommended); no discovery on `PATH`.
4. **Diff identity.** Session identity, first request record (the first
   response record for an unpaired response) and field path (recommended), or
   #13's transaction identity once it exists.
5. **State names.** Keep the workbench's `complete` and `interrupted`
   (recommended), or adopt the roadmap's `completed`.
