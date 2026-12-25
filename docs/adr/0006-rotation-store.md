# ADR 0006 — Keep one growing store for each rotation

Accepted for the local workspace. This extends [ADR 0005](0005-query-storage.md).

## Problem

A recorder closes one file after another. The workspace used to give every import a
directory of its own, with a copy of all earlier captures and of the whole ledger.
Snapshots stayed independent that way, but N files imported one by one took the
space of N²/2 files, and each import took longer than the last.

## Decision

All versions of a rotation share one store in `investigation/work/`:

| Path | Content | Changes |
| --- | --- | --- |
| `sources/N.pcap` | The workspace's own copy of file N | Never |
| `ledger/` | The [native ledger](../index/CHAIN.md) | New files only |
| `steps/N.json` | What import N added: declaration rows, member receipts, the index of each and the SHA-256 of every new ledger file | Never |
| `catalog/` | Search documents, the declaration as one file and what the recorder's files looked like | Made again from the rest |

Each step names the SHA-256 of the step before it. A version of the rotation is a
small record with the number and digest of its last step, so it pins everything
before. A snapshot names that version, as it names any other input.

Native commands read the ledger at the cursor of the version
(`--cursor-sequence`). They see neither later files nor a later repair. The search
projection that a version pins follows from the committed history alone. So the
same files give the same snapshot, whether they arrived together or one by one. The
exception is a file that was declared missing and came later. That repair is part of
the history, and its snapshot has a digest of its own.

An import writes files with new names, then one step, then the version, and
publishes by replacing the manifest pointer. The steps of the published version say
which files belong to the store. After a failed or killed import, every other file
is a leftover and is removed, first from the catalog and then from the store.

The catalog is never evidence. A native command checks what it reads there. If a
search document is damaged, the snapshot is `pending` instead of answering from it,
`verify-workspace` reports `projection_pending`, and importing the same or the next
file makes the catalog again.

## Consequences

- Space grows with the captures, and an import reads and writes its own files
  plus small records. A state in `manifests/` names every snapshot, so the workspace
  keeps only the published state and the one before it. With all of them, space
  would still grow with the square of the number of imports.
- An import and a refresh still look at every stored file once, by name and size.
  That takes about 2 ms for each file of the rotation. An import also reads the state of
  every connection so far, so it takes longer in a rotation with many of them.
- One stored file takes about 21 files and directories. A workspace may have 65,536 of
  them, which is enough for about 3,000 files in all of its rotations.
- Discarding a snapshot frees nothing in a store that a later snapshot needs. If
  only earlier ones are left, the store gives up the files that came after them.
  Dropping the oldest files of a rotation is not supported. A retention period
  therefore follows whole rotations.
- A rotation that was imported before this decision is copied once into a store with
  its next import. Its old directories stay as they are for the snapshots that name
  them, and go when those snapshots are discarded.
- One damaged ledger file affects all versions that include it. Opening a snapshot
  compares the index files with their digests, `verify-workspace` and the backup
  read the captures too, and nothing is removed while something is missing.
- A pin of a snapshot names the version and its last step instead of every file, so
  the length of a rotation does not count against the limit of a pin.

## Alternatives

- Hard links from each version to shared files keep one directory for each import. The
  number of names still grows with the square, and a backup, a copy or a filesystem
  without links turns them back into copies.
- One store for all content, named by digest, would also share equal files between
  rotations. That is rare, because every rotation records other traffic, and every
  native reader would need a translation from names to digests.
- Discarding old snapshots automatically would hide the growth by removing
  evidence that somebody may have cited.
