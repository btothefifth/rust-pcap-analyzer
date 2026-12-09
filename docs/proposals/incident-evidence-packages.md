# Proposal: portable incident evidence packages

Design note for the draft pull request of the same name, which holds the
objectives and acceptance criteria. When the feature lands, its contract moves
into the product docs beside [GUI](../product/GUI.md), and this file is
deleted.

## What exists today

A package writer and verifier already exist, for a narrower purpose.
`tools/research/bundle.py` writes `pcap-evidence.research-bundle.v1`: a ZIP
that adjudicates a parser disagreement on one capture.

- **Contents.** The whole source capture (at most 32 MiB) as `source.capture`,
  two interpretations, the recomputed differential, source witnesses, the
  specifications and a README. `manifest.json` lists every member's length and
  SHA-256.
- **Member rules on read.** Duplicates, absolute paths, `.` and `..`
  components, backslashes, colons and symlink modes are refused. At most 64
  members, 32 MiB each and 96 MiB in total, expanded.
- **Publication.** Members are sorted, timestamps fixed, and the archive is
  written to a temporary file, synced, then linked to its final name, so an
  existing package is never overwritten and a crash leaves no package.
- **Verification says what it does not prove.** `verify` recomputes the
  differential and the witnesses and reports `authorship_authenticated: false`
  and `semantic_correctness_proven: false`.
- **Workbench export** (`/api/research/export`) requires an explicit
  `include_raw_capture: true`, and the download route serves at most 96 MiB.

It does not fit an incident case: it needs the entire capture, covers one
file, has no evidence references, no chain or revision, no case notes, and its
deflate-compressed bytes depend on the zlib version. Its member rules and its
publication are what this feature reuses.

The pieces a case pins come from siblings that are design notes today: the
receipt and `range-index.v1` (#6, implemented on its branch), the chain
revision (#7), `session-export-manifest.v1` and replay output (#8), map
identity (#14), `transaction-evidence.v1` and `evidence-ref.v1` (#13), and the
workspace manifest (#18).

**A naming clash.** `tools/research/cases.py` already means research cases (a
catalog of parser test cases), and a research bundle can carry a `case.json`.
An incident case is unrelated, and the docs must say so.

## The package

A package is one archive with `case-manifest.v1` (working id) and its members:

| Member | From |
|---|---|
| case manifest | this feature |
| investigation snapshot, query and result IDs | the workspace (#18) |
| receipts and, within a size limit, range indexes | #6, #7 |
| session exports: PCAPNG plus `session-export-manifest.v1` | #8 |
| replay output and transaction evidence bundles | #8, #13 |
| register maps, by identifier, version and SHA-256 | #14 |
| case notes | the investigator, as a separate member |

The manifest pins the workspace manifest digest, the investigation snapshot
(#18) with the query and result IDs bound to it, the receipt digests, the
analyzer executable's SHA-256 and profile digest, the maps, every evidence
reference digest, each finding's dependency closure (below), and the inventory
(path, length, SHA-256 of each member's uncompressed bytes).

**Two coordinate systems.** Each included record keeps its physical source
coordinates (store, key, version ID, record offset, original frame) from #8's
manifest, and its bundle coordinates (member path and export frame). A
reference resolves through the second and reports the first.

## Two modes, labelled by what they can verify

| Check | Self-contained | References-only |
|---|---|---|
| inventory and member digests | yes | yes |
| record bytes against their listed hashes | yes | only if the receiver can read the object version; otherwise `unavailable` |
| listed hashes against the sealed range index | when the range index is included | when the receiver holds it |
| derived reference digests recomputed | yes | yes |
| derivations reproduced by re-running the producer | only with the pinned executable on the receiver | the same |
| full-source audit | only when the entire original object and its version binding are included | never |

References-only distinguishes `unavailable` (no bytes to check) from `invalid`
(bytes present, hash mismatch). The range index records 64 bytes per packet,
so for a large object it can outweigh the case; above a size limit it is left
out and the index binding is reported `not_checkable_in_package`.

**Payload.** #13's `payload_bytes_omitted` mode drops raw payload bytes and
nothing else. Decoded values, addresses, timing, sizes and hashes of short
ranges remain and can be sensitive. Every export says so, and sharing outside
the workspace's owner needs an explicit acknowledgement, as the research export
already requires for raw captures.

## Case dependency closure

Selected field bytes alone may not justify a finding. A read address comes
from pairing, a value from a conflict decision, an interpretation from a map
choice, and an absence from coverage. Every finding in the manifest therefore
lists its dependencies by category and states its **case dependency closure**:

| Category | What it is | Needed for |
|---|---|---|
| `cited_records` | the records holding the cited spans, with their range index entries | record verification |
| `session_records` | every record of the session export the derivation read (#8) | re-running the derivation |
| `scope_map` | the export's logical observation scope map (#8) | re-running the derivation: reconstruction keys on the logical scope |
| `pairing` | the request and response units, the correlation key, and the correlator's verdict with its status and reason (`crates/protocols/src/transaction.rs`); for a read, the `read_mapping` the pairing gives | a paired value or address |
| `conflict` | every captured copy of the overlapping bytes, and the conflict outcome | a value from retransmitted bytes |
| `coverage` | the export manifest's boundaries with their kinds (`informational`, `reconstruction-limiting`, `pairing-limiting`, #8), committed gaps (#7), and #22's quality view rows for the finding's packet scope | an absence or a gap |
| `map` | the map's bytes, version and the selection basis (scope, validity) (#14) | an interpretation |
| `analysis` | the analysis identity from the snapshot: each executable role's SHA-256, profile digest | reproduction |

A write address read directly from the request (#21's `direct_wire_field`
basis) needs no pairing, so it adds no `pairing` category; a read address
through `read_mapping` (#21's `pairing_read_mapping`) does.

Three extension categories apply only when a finding uses them, and a finding
that does not use one never lists it:

| Category | What it is | Needed for |
|---|---|---|
| `annotations` | the operator annotation revision (#23) | a label, role or asset join the finding shows |
| `correlation` | the correlation result (`sensor-correlation.v1`), its clock models and the correlation profile (#27) | a match across sensors |
| `baseline` | the frozen anomaly run (`anomaly-run.v1`) and its baseline rule set (#28) | an anomaly |

Each applicable category is `included` (its bytes are in the package),
`referenced` (named by digest or object version; the receiver must read it) or
`absent`. The closure is one of:

- **`reproducible_offline`:** every applicable category is `included`. The
  engine executables are the one exception: they are always referenced, never
  packaged, so reproduction still needs them registered on the receiver
  (#20); without them the result is `reproduction_unavailable`, not a failure
  of the case. The receiver needs nothing else from the workspace or the
  object store.
- **`reproducible_with_sources`:** every applicable category is `included` or
  `referenced`, and at least one is only `referenced`. The receiver must read
  each referenced item (an object version, a receipt, a #20 result) to
  re-derive the finding; one it cannot read is reported `unavailable` for
  that finding.
- **`selected_records`:** only `cited_records` are present. The receiver can
  verify the selected records' bytes and the derived digests. It cannot
  re-derive the pairing, conflict outcome, map choice or coverage, and the
  verification result says so per finding.

**The range index and `cited_records`.** `cited_records` is `included` only
when both the records and the range index that binds their hashes are in the
package. Above the range index inclusion limit the index is left out: the
records are still included, the index binding is reported
`not_checkable_in_package`, and `cited_records` counts as `referenced`, so the
finding's closure is at most `reproducible_with_sources`.

The verifier recomputes each finding's closure from the inventory. A manifest
that claims `reproducible_offline` while an applicable category is only
referenced or absent, or `reproducible_with_sources` while one is absent, is
refused with `closure_claim_unsupported`, naming every category that breaks the
claim. A self-contained export defaults to `reproducible_offline`, or
`reproducible_with_sources` when the range index is left out; a
references-only export is at most `reproducible_with_sources`.
`selected_records` is an explicit choice, for example to keep a package
small.

## Retention pins

Several deleters act on evidence and derived results in a workspace: #20's
cache eviction, cleanup of superseded #27 correlation versions and of #28
anomaly runs, #7's retention of superseded revisions, source cleanup of object
versions, and case deletion. They follow one rule, owned here because a
retained case is what they must not break. Cleanup removes whole items (an
object version, a superseded revision's pages and records, a #20 result, a
correlation version, an anomaly run); it never removes single records from a
capture.

- **A retention pin** (`retention-pin.v1`, working id) is a create-only record
  with one holder: a case revision, or a workspace snapshot that a user pinned
  (#18 "Lifetime", #9's evidence retention).
  - A case revision's pin names the case's investigation snapshot and every
    dependency its findings list as `included` or `referenced` at export:
    object versions, version bindings, receipts, range indexes, checkpoints
    and history pages (#6, #7), the superseded revision they belong to, export
    manifests with their scope maps (#8), replay results by key (#20), map
    versions (#14), and, when a finding uses them, the annotation revision
    (#23), the correlation result with its clock models and correlation
    profile (#27), and the frozen anomaly run with its rule set (#28).
  - A snapshot pin names the snapshot and what its entries and analysis
    identity reach: the receipts, range indexes, checkpoints, history pages
    and object versions of each entry, the map versions and the annotation
    revision.
- **Every deleter checks pins first.** A pinned item is kept and the outcome
  `retained_pinned_by_case` is recorded with the pin's holder (the case
  revision or the pinned snapshot). Source cleanup of a pinned object version
  is refused with `pinned_by_case`.
- **Derived results are pinned; projections are not.** A derived result is a
  pinnable dependency, like the evidence it was computed from: #20's replay
  results by key, #27's correlation results (`sensor-correlation.v1`) with
  their clock models and correlation profile, and #28's frozen anomaly runs
  (`anomaly-run.v1`) with their rule set. The deleters that act on them, #20's
  cache eviction and the cleanup of superseded #27 correlation versions and
  #28 runs, check pins and record `retained_pinned_by_case` like any other.
  A projection is disposable: session search (#9), #21's transaction
  projection, #22's quality view, #23's topology and #24's timelines are
  rebuilt from pinned inputs and never pinned. A case resolves through
  receipts, sealed artifacts and results, never through search documents (#8,
  #9). #9's compaction and superseded-index removal touch only projections,
  so they check no pins and record nothing about them; they cannot reach
  pinned evidence or results. A package carries the quality view rows a
  finding cites as its own members. A pinned query that needs a projection
  rebuilds it from the pinned inputs, and the projection's manifest (#9's per
  chain for session search, or a derived projection's own, #18) says whether
  a rebuilt projection represents the same inputs.
- **Release is explicit.** Only a recorded retention action
  (`retention-release.v1`, working id) releases a pin, with the outcome
  `released_by_policy` and the dependencies it unpinned. If a later deletion
  removes one of them, verifying that case revision reports
  `dependency_missing` with the item and downgrades its closure; it never
  silently loses a dependency.
- **Packages are independent.** A self-contained package carries its
  `included` dependencies, so no workspace deletion changes what it verifies.
  Pins protect the workspace copy of a case and the `referenced` dependencies
  of a references-only package.

## Verification reports layers, not one verdict

| Tamper | Fails at |
|---|---|
| a packet byte in an included record | record verification |
| a timestamp byte, payload unchanged | record verification (the whole record is hashed) |
| a map member | interpretation: the map's SHA-256 no longer matches the derived references that cite it |
| a manifest field | manifest: the supplied expected digest, or the internal cross-check the field feeds (a pinned receipt digest against the included receipt) |
| a derived result | derived: its output digest no longer matches its reference |

Without re-sealing, the inventory catches every member change first. Each
tamper test therefore re-seals the inventory, as a forger would, so the layer
that owns the item has to catch it. A forgery that re-seals everything up to
the manifest passes every internal check.

**Authenticity.** The manifest's digest is self-declared. Without an
externally supplied expected digest the result is labelled integrity-only and
`authenticity: not_established`. With `--expected-manifest-sha256` it reports
whether the package matches that digest. That binds the package to whatever
channel delivered the digest; it is not a signature.

## Determinism and case revisions

- The manifest is canonical JSON; the reader refuses bytes that differ from
  their canonical re-encoding, so the manifest's SHA-256 is its identity.
- Members are written uncompressed (stored), sorted, with fixed timestamps and
  modes. Two exports of the same pinned input then give the same manifest and
  byte-identical archives, whatever the zlib version.
- Editing case notes writes a new case revision: a new manifest naming the
  previous manifest's digest. Observation members are byte-identical across
  revisions.

## Archive safety and resources

The reader keeps the research bundle's rules and adds: names that collide
after Unicode normalization or case folding are duplicates (they would collide
when extracted on macOS or Windows); a compressed member is refused; a declared
size must equal the bytes read, read with a cap. Members are read into memory
or into a confined temporary directory under generated names, never extracted
by their own names. The writer keeps temporary file, sync, then link. Every
limit (package bytes, member bytes, member count, range index inclusion) has
one default at most 1 GiB ([ADR 0003](../adr/0003-budgets.md)). No member is
ever executed.

## Open decisions

1. **Container.** A stored-only ZIP (recommended: reproducible bytes, no
   decompression surface), deflate as the research bundle uses, or a plain
   directory.
2. **Where verification runs.** A Python container layer that reuses the
   research bundle's rules and calls #13's Rust resolver for references
   (recommended), or one Rust verifier, which needs a new ZIP reader and a fuzz
   target.
3. **Range index inclusion limit.** Include it whole up to 64 MiB
   (recommended), otherwise report the binding as not checkable.
4. **Schema name.** Keep `case-manifest.v1` and document the difference from
   research cases (recommended), or rename it `incident-case.v1`.
5. **Default mode.** Self-contained, behind the existing explicit raw-bytes
   acknowledgement (recommended), or references-only.
