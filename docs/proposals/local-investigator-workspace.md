# Proposal: local investigator workspace

Design note for the draft pull request of the same name, which holds the
objectives and acceptance criteria. When the feature lands, its contract moves
into [GUI](../product/GUI.md) and a workspace section of the product docs, and
this file is deleted.

## What exists today

The loopback workbench is real code, but it analyzes one capture file per job.
Nothing ties captures, chains, revisions and evidence into one workspace.

- **Server, worker, page.** `tools/desktop/server.py` (`Manager`, `Server`,
  `Handler`) serves a loopback API and the dependency-free page in
  `desktop/web/`. `tools/desktop/worker.py` runs `pcap-product analyze` (or the
  Python container reader) in a child process and projects its NDJSON events
  into a per-job SQLite file (`pcap-evidence.analytics.v1`, defined in
  `tools/evidence/index.py`). That projection is rebuildable and is not the
  evidence authority.
- **Job model.** A job is a random 32-hex directory under `runs/` with
  `job.json` (relative source path, mode, profile, disk budget) and
  `state.json`. Two runs of the same input are two jobs. There is no capture
  catalog, object identity, chain, revision or workspace manifest.
- **Security boundary, already tested** in `tools/tests/test_desktop_http.py`:
  a 127.0.0.1 bind, a random token in the URL fragment, a bearer header,
  exact Host and Origin checks, a static-file allow list, request and response
  bodies capped at 8 MiB, 12 concurrent requests, paths through
  `tools.research.contract.safe_file` (no `..`, no symlink), a capture listing
  that examines at most 10,000 entries and returns 200 per page, and an
  exclusive `.owner.lock`.
- **Storage admission.** `WorkspaceBudget` (`tools/desktop/storage.py`)
  reserves each writer's peak before it starts and never deletes retained
  evidence. Its default `--disk-budget` is 10 GiB, above the 1 GiB default
  ceiling in [ADR 0003](../adr/0003-budgets.md).
- **Not present.** No command-line equivalent of the API. Errors are free text
  (`str(e)[:320]`), not codes. No test asserts that a run makes no outbound
  connection; today only the opt-in corpus fetchers (`tools/evidence/corpus.py`,
  `tools/research/bgp_corpus.py`) open one. No browser test exists
  ([GUI](../product/GUI.md#testing-boundary)).

What the workspace needs from its siblings is mostly not built. The session
index (#6) is implemented on its own branch, not merged. Chains (#7), export
and replay (#8), the filesystem object store and search projection (#9) and the
transaction evidence bundle (#13) are design notes. The milestone's rotated
fixtures (#17) are not built: only the unrotated `dnp3_iin_split.pcap` exists,
on the milestone branch. This feature composes those pieces; it does not
replace any of them.

## The workspace manifest

One versioned file, `workspace-manifest.v1` (working id), says what the
workspace holds. It names identities and locators separately:

| Member | Holds |
|---|---|
| profile | `offline` (profile A); later `local-services` |
| capture catalog | per object version: store, key, version ID, length, source SHA-256, the version binding's digest |
| declared chains | #7's declaration: capture point, epoch, ordered members, interface mapping |
| investigation snapshots | every snapshot the workspace has made, and the current one (below) |
| analysis profile | the `pcap-product` profile name and its configuration digest |
| artifact locators | relative paths of receipts, range indexes, exports, replays and bundles |

Locators are paths and can change; evidence identities are digests and never
do. A later backend replaces locators, not identities.

**Revisions.** Each change writes a new manifest create-only, numbered one
above the last, and then moves a small `current` pointer with the existing
atomic replace (`tools/desktop/resources.publish_state`). The exclusive
`.owner.lock` already makes the manager the only writer, so the pointer needs
no compare-and-swap of its own. A failed operation never moves the pointer.

## The investigation snapshot

A query over several chains cannot be named by one revision number. Each chain
has its own epoch and revision, and revision R keeps gaining members while
ingestion runs (#7). The workspace therefore names what a view was computed
from with an **investigation snapshot** (`investigation-snapshot.v1`, working
id): a canonical, create-only record whose SHA-256 is its identity. It holds
no time, path or random ID.

| Member | Holds |
|---|---|
| input revision set | one entry per (capture point, epoch), ordered by both: the chain declaration's header digest (#7), the chain revision, that revision's committed head (last member sequence) and a digest over its committed receipt digests and committed gaps in sequence order. A lone capture is #6's one-member chain and has no declaration digest: its capture point is the declared `--capture-point`, or, when none was declared, the object identity, and its epoch is the source SHA-256 |
| analysis identity | a map from each executable role (for example the stream engine and the history engine) to that executable's SHA-256, the profile's configuration digest, each map's identifier, version and SHA-256 (#14), and the operator annotation revision (#23) |
| projection identities | for each derived projection a view reads, its schema version and builder digest: #21's transaction projection, #22's quality view, #23's topology and #24's timelines. For session search, #9's projection identity: the index template's version and digest, the document builder's version and #6's format revision |

#6 encodes the two capture point forms with different tags
(`capture_point_bytes` in `crates/index/src/config.rs`), so a declared capture
point never equals an object identity, and the same bytes indexed with and
without `--capture-point` give two different entries. #20 reads the
declaration digest from the entry.

Rules:

- **One snapshot per view.** Search pages, graphs, timelines, quality views,
  evidence drill-down and case export each name exactly one snapshot digest.
  Their cursors, links and exports carry it. A cursor or link presented under
  another snapshot is refused with `snapshot_mismatch`. Nothing is identified
  by a single revision integer.
- **Entries outlive their revision.** An entry's (revision, committed head)
  resolves from #7's history pages, not from the cursor. When a repair makes
  R+1 current, #7 seals R's tail, its head included, into a final page, so an
  entry naming R still resolves.
- **Options stay outside.** Per-request export and analysis options are not
  part of the snapshot. A result that depends on them keys them itself (#20),
  and a view that depends on replay names its options beside the snapshot.
- **Explicit set.** There is no "latest" entry. A chain absent from the set is
  out of scope for every view on that snapshot.
- **Ingestion never changes a snapshot.** A newly committed member, a committed
  gap or a new current revision (#7) is seen only in a new snapshot, made by an
  explicit `refresh`. An open view keeps its snapshot, and its later pages
  return the rows its first page was drawn from.
- **Projections must match.** #9's projection manifest is per chain: it holds
  that chain's inputs and the projection identity, and no analysis identity. A
  view uses a session-search projection only when, for each chain in the
  snapshot, #9's manifest for that chain names the entry's revision and
  committed head, its committed receipt set gives the entry's receipt-and-gap
  digest, and its projection identity is the snapshot's. A derived projection
  (#21–#24) records its own manifest, with the snapshot digest and the
  analysis identity it was built under, and a view reads it only when both
  match. Sessions a projection does not yet cover are reported `pending`
  (#21); rows from two input sets are never mixed.
- **Identities, not locators.** Moving bytes to another store changes locators
  only; it never rewrites a snapshot entry (#29 owns the verified locator
  mapping).
- **Lifetime.** A snapshot stays resolvable while a retention pin (#19) holds
  it: a pin held by a case revision, or one the user placed on the snapshot.
  Opening a snapshot whose inputs were since removed reports each missing
  dependency by name, with the outcome `snapshot_dependency_missing`; it never
  shows a partial view as complete.

Making a snapshot is a manifest revision, so restart reopens the same one.

## Import is ingest, and it is idempotent

Import copies a capture into the workspace's filesystem object store (#9's
native filesystem backend) as a create-only object version, then indexes it
(#6) and commits it to its chain (#7). The declared version is bound to the
bytes the first time:

- the same bytes under the same declared version: a verified no-op, no new
  manifest revision;
- different bytes under that version: refused, as #6 refuses it
  (`source_mismatch`, field `object_version`), with nothing published;
- bytes that differ from a declaration's expected SHA-256: refused before any
  copy.

#9's native filesystem backend is the production backend of profile A, not a
test fake: it syncs every file and directory change, and its create-only
writes are crash-safe.

## One service contract, two front ends

A service module (working name `tools/desktop/workspace.py`) holds the
operations: `init`, `import`, `refresh` (make a new investigation snapshot),
`query`, `open` (a session or transaction), `replay`, `evidence`, `status`,
`cancel`. The HTTP routes in `tools/desktop/server.py` call it, and a command
line (`python -m tools.desktop.workspace ...`) calls the same functions in
process. Neither front end computes evidence. Session identities come from
#6's records, span and derived reference digests from #13's builder, and
every analysis runs as a Rust child process, as the worker does today. That
is what makes the CLI and the UI return the same identifiers. The CLI takes the same
`.owner.lock`, so it is refused while a server holds the workspace.

The roadmap's conceptual `workspace init/ingest/query/replay` commands map to
this module. `pcap-index build`, and #8's `export-session` and
`replay-session`, stay the commands that do the work.

## What the investigator sees

Search lists sessions from the projection, under the current investigation
snapshot. Opening a transaction loads #13's `transaction-evidence.v1` under the
same snapshot. Selecting a field marks its bytes in every contributing packet,
across members, and shows per span the object version, original frame, record
offset and verification scope: record-verified or audited, as #8 defines them.
Unassigned frames (`unassigned-frame.v1`) and undecoded regions stay listed;
they are never hidden to make a view look complete.

## Errors, resources and profiles

Every refusal returns a code, the artifact it concerns, and the smallest
recovery action, all enums:

| Case | Code | Artifact | Recovery |
|---|---|---|---|
| import cancelled | `import_cancelled` | the member | `retry_import` |
| malformed capture | the core's error code and field | the member and record offset | `replace_member` |
| missing chain member | `chain_member_missing` | the chain and sequence | `supply_member` or `commit_gap` |
| path outside the capture root, or a symlink | `path_outside_root` | the requested path | `choose_path_inside_root` |
| disk budget exhausted | `workspace_disk_budget` | the operation's reservation | `free_space_or_raise_budget` |
| cursor or link from another snapshot | `snapshot_mismatch` | the cursor or link, and both snapshot digests | `reopen_under_snapshot` |

None of them moves the manifest pointer or the chain cursor.

**Resources and profiles.** Budgets are the workbench's existing ones plus an
import byte limit and a query page limit, each with one default next to its
struct. Tests run them at the limit and at limit + 1, with a small explicit
disk budget rather than a full disk. Profile A is mandatory: a temporary
directory, no containers, no network, no cloud credentials (the workspace reads
no credential file or cloud environment variable) and no model. Profile B (#9's
adapter with a local search service) is selected at composition time and
changes no route or identifier. Browser authentication for anything beyond
loopback is a later, separate qualification.

## Release scope

The first local release is the roadmap's M0 and M1 on profile A: #17's path,
this workspace, portable case packages (#19), and pinned replay jobs with
typed diffs (#20). M2 builds on it and follows the release without gating it:
transaction search (#21), the quality view (#22), topology (#23) and timelines
(#24). These never gate the first release:

- the M3 follow-ons: the optional model adapter (#25), interoperability
  pivots (#26), multi-sensor correlation (#27), and baselines and anomalies
  (#28);
- live capture and live analysis that would replace a running deployment (#12,
  #16);
- real-feed parity and third-party equivalence (#11, #15, #26);
- profile B with a local search service, and cloud endpoint qualification (#9,
  #29).

## Open decisions

1. **Import copies or references.** Copy into the workspace store
   (recommended: the evidence then cannot change under the workspace), or
   record a path and SHA-256 and re-verify on every read.
2. **Where the service lives.** A Python module beside the workbench, driving
   the Rust binaries (recommended: it reuses the server, budget and worker
   code), or a new Rust service binary.
3. **Workspace disk budget default.** 1 GiB with an explicit flag, as ADR 0003
   requires (recommended), or keep the workbench's 10 GiB and record the
   exception.
4. **Profile A search store.** #9's native filesystem document sink
   (recommended: one contract across profiles), or a SQLite table per
   workspace.
