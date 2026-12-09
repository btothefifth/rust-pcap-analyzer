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
| query and result IDs | the workspace (#18) |
| receipts and, within a size limit, range indexes | #6, #7 |
| session exports: PCAPNG plus `session-export-manifest.v1` | #8 |
| replay output and transaction evidence bundles | #8, #13 |
| register maps, by identifier, version and SHA-256 | #14 |
| case notes | the investigator, as a separate member |

The manifest pins the workspace manifest digest, the query, the chain revision,
the receipt digests, the analyzer executable's SHA-256 and profile digest, the
maps, every evidence reference digest, and the inventory (path, length,
SHA-256 of each member's uncompressed bytes).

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
