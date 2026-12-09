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
| selected revision | per chain, the chain revision the investigator pinned |
| analysis profile | the `pcap-product` profile name and its configuration digest |
| artifact locators | relative paths of receipts, range indexes, exports, replays and bundles |

Locators are paths and can change; evidence identities are digests and never
do. A later backend replaces locators, not identities.

**Revisions.** Each change writes a new manifest create-only, numbered one
above the last, and then moves a small `current` pointer with the existing
atomic replace (`tools/desktop/resources.publish_state`). The exclusive
`.owner.lock` already makes the manager the only writer, so the pointer needs
no compare-and-swap of its own. A failed operation never moves the pointer.

## Import is ingest, and it is idempotent

Import copies a capture into the workspace's filesystem object store (#9's
filesystem implementation) as a create-only object version, then indexes it
(#6) and commits it to its chain (#7). The declared version is bound to the
bytes the first time:

- the same bytes under the same declared version: a verified no-op, no new
  manifest revision;
- different bytes under that version: refused, as #6 refuses it
  (`source_mismatch`, field `object_version`), with nothing published;
- bytes that differ from a declaration's expected SHA-256: refused before any
  copy.

#9 describes its filesystem implementation as a test fake. Here it becomes the
profile A product backend, so it needs the durability the fake can skip: file
and directory sync, and crash-safe create-only writes.

## One service contract, two front ends

A service module (working name `tools/desktop/workspace.py`) holds the
operations: `init`, `import`, `query`, `open` (a session or transaction),
`replay`, `evidence`, `status`, `cancel`. The HTTP routes in
`tools/desktop/server.py` call it, and a command line
(`python -m tools.desktop.workspace ...`) calls the same functions in process.
Neither front end computes evidence. Session identities come from #6's
records, span and derived reference digests from #13's builder, and every
analysis runs as a Rust child process, as the worker does today. That is what
makes the CLI and the UI return the same identifiers. The CLI takes the same
`.owner.lock`, so it is refused while a server holds the workspace.

The roadmap's conceptual `workspace init/ingest/query/replay` commands map to
this module. `pcap-index build`, and #8's `export-session` and
`replay-session`, stay the commands that do the work.

## What the investigator sees

Search lists sessions from the projection. Opening a transaction loads #13's
`transaction-evidence.v1`. Selecting a field marks its bytes in every
contributing packet, across members, and shows per span the object version,
original frame, record offset and verification scope: record-verified or
audited, as #8 defines them. Unassigned frames (`unassigned-frame.v1`) and
undecoded regions stay listed; they are never hidden to make a view look
complete.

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

None of them moves the manifest pointer or the chain cursor.

**Resources and profiles.** Budgets are the workbench's existing ones plus an
import byte limit and a query page limit, each with one default next to its
struct. Tests run them at the limit and at limit + 1, with a small explicit
disk budget rather than a full disk. Profile A is mandatory: a temporary
directory, no containers, no network. Profile B (#9's adapter with a local
search service) is selected at composition time and changes no route or
identifier. Browser authentication for anything beyond loopback is a later,
separate qualification.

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
4. **Profile A search store.** #9's filesystem document sink, made durable
   (recommended: one contract across profiles), or a SQLite table per
   workspace.
