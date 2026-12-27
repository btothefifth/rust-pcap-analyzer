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
| `steps/N.json` | What import N added: declaration rows, member receipts, the index of each, the SHA-256 of every new ledger file and, for the file of a [followed recorder](../product/RECORDER.md#what-the-recorder-lost), its counts of packets and losses | Never |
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

### One name, one content

Everything here cites a capture by its object name: store, key and version. So a name
never gets other bytes while anything still uses it. `identities/<sha256>` holds every
name in use, with the SHA-256, the length and, for a verified recording, the digest of
its live receipt. The manifest cites this record by its digest. One replacement of the pointer
publishes both, so a process that is killed leaves the old pair or the new one, and
perhaps a record that no manifest cites. The next commit removes that.

- An import looks up its names in the record, whatever its capture point. Other bytes
  are refused with `source_mismatch`, field `object_version`, and another receipt with
  field `live_receipt`. The same bytes under another capture point stay allowed. A
  file that was declared missing gets a name only when it comes.
- A name is given up by `discard-snapshots` and by nothing else, and only if no input, no
  snapshot that stays and no saved case uses it. A case that was saved here
  counts for as long as its file is in `cases/`, also after its pin was released.
  A case from another workspace names the captures there and does not count.
  `remove-inputs` gives up nothing.
- If a case cannot be read, nobody can tell which names it uses. Then the discard
  gives up none, and `names_kept` in its answer says why.
- A workspace from before the record gets it with its next import or discard, from
  all that it keeps. If one name has two contents there, every import is refused with
  `object_conflict`, which lists the inputs, snapshots and cases of each content.
  Everything else still works. Discard the snapshots of one of them to go on.
- The manifest also says for which revision the record was written. A program from before the record
  opens such a workspace and works with it, but does not check names and does not write the record.
  After that the record no longer counts, and is made again in the same way.
- `verify-workspace` and the backup compare the record with all that is kept. A lost or
  damaged record is made again from that, if this gives exactly the same record. Otherwise some names were
  only in the record, and every import is refused. `discard-snapshots` with an empty list then makes a new one.

The catalog is never evidence. A native command checks what it reads there. If a
search document is damaged, `verify-workspace` reports `projection_pending`. The next query of the sessions, or the
import of the same or the next file, makes the catalog again. If that fails, the snapshot is `pending`
instead of answering from it.

## Consequences

- Space grows with the captures, and an import reads and writes its own files
  plus small records. A state in `manifests/` names every snapshot, so the workspace
  keeps only the published state and the one before it. With all of them, space
  would still grow with the square of the number of imports.
- An import and a refresh still look at every stored file once, by name and size.
  That takes about 2 ms for each file of the rotation. An import also reads the state of
  every connection so far, so it takes longer in a rotation with many of them.
- One stored file takes about 21 files and directories. A workspace may have 65,536 of
  them, which is enough for about 3,000 files in all of its rotations. (Later the limit became
  262,144, which is enough for about 10,000 files of a recorder.)
- Discarding a snapshot frees nothing in a store that a later snapshot needs. If
  only earlier ones are left, the store gives up the files that came after them.
  Dropping the oldest files of a rotation is not supported. A retention period
  therefore follows whole rotations.
- A rotation that was imported before this decision is copied once into a store with
  its next import. Its old directories stay as they are for the snapshots that name
  them, and go when those snapshots are discarded.
- One damaged ledger file affects all versions that include it. Opening a snapshot
  compares the index files with their digests, `verify-workspace` and the backup
  read the captures too, and nothing is removed while something is missing. Other inputs are not
  affected, and the ledger can be [made again](../product/DEPLOYMENT.md#when-a-stored-file-is-damaged) step by
  step, because the same files and the same program give the same bytes.
- A pin of a snapshot names the version and its last step instead of every file, so
  the length of a rotation does not count against the limit of a pin.

## Alternatives

- Reading all that is kept at each import, instead of a record of names, needs nothing
  new on disk. But a new process would then read the steps of every rotation, the
  description of every other version and every case before each import. The record
  is one file with about 260 bytes for each name. It is written again with each import,
  which takes 0.2 seconds with 60,000 names. It ends at 16 MiB, or about 64,000 names. That is close to
  the most that a workspace can hold today, and then an import is refused until names are given up.
  Larger workspaces need a record in several files.
- Hard links from each version to shared files keep one directory for each import. The
  number of names still grows with the square, and a backup, a copy or a filesystem
  without links turns them back into copies.
- One store for all content, named by digest, would also share equal files between
  rotations. That is rare, because every rotation records other traffic, and every
  native reader would need a translation from names to digests.
- Discarding old snapshots automatically would hide the growth by removing
  evidence that somebody may have cited.
