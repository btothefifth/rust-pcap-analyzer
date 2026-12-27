# Run an offline investigation and rehearse a migration

The full qualification gate and migration rehearsals target Linux x86-64
with POSIX locking, GNU `du` and a private temporary directory. Neither
contacts a service, uses an account or needs a secret.

## Prepare a machine

Install the toolchain in [rust-toolchain.toml](../../rust-toolchain.toml)
(Rust 1.85.1, clippy and rustfmt), Python 3.11 or later, Git, Node.js,
C and C++17 compilers available as `cc` and `c++`, and GNU time at
`/usr/bin/time`. Only the fuzz targets need C++. The demo uses only the built workspace binaries and standard library Python.
For the full gate, seed the [fuzz dependencies](../../fuzz/README.md) in
Cargo's cache and install the pinned development requirements. These setup
commands may use the network once, or use equivalent pre-seeded caches.

```sh
cargo fetch --locked --manifest-path fuzz/Cargo.toml
python3 -m venv .local-tooling/venv
.local-tooling/venv/bin/python -m pip install -r scripts/requirements-dev.txt
```

Ruff is for lint and formatting. PyYAML checks the hosted workflow files,
and the gate imports it, so run the gate with that environment's Python:
`.local-tooling/venv/bin/python scripts/check.py full`.
The main workspace has no registry dependencies. Before building, count
the checkout, ignored files, external build trees and other project storage
and budget for the build under the [disk ceiling](../../AGENTS.md).
Build from the checkout root with `cargo build --locked --offline --workspace --bins`.

## Storage profiles

Use the [desktop storage recipe](PORTABLE_STORAGE.md) for offline operation.
The optional [shared worker](SHARED.md) has separate dependencies and a
local replacement rehearsal. Keep those services and their bindings
outside a movable desktop. Never include service credentials in a case.

## Stage a movable desktop

Build separately on each target OS and architecture. The browser UI is
shared. The stage contains host-native Cargo executables, Python modules
and static assets. It needs Python 3.11 or newer and a recent browser.
The Linux package has a relocation test. Windows and macOS staging and
launch still need verification on those operating systems. Use the
platform Rust linker toolchain, Git and Python. Node and GNU time are
only needed for development checks.

From a trusted checkout, build the default executables with
`cargo build --locked --offline --workspace --bins --release`. Choose a
new private directory under an existing parent. Staging uses
Git to select tracked Python, schema and web files and copies their working
bytes. Use a clean checkout. It includes eight executables and the license,
excludes tests and captures, and limits the payload to 1,024 files and
512 MiB. A failure can leave an incomplete directory. Start again at a
new destination.

```sh
python3 -B -m scripts.stage_desktop /private/desktop
python3 -B -m scripts.stage_desktop /private/desktop --verify "$MANIFEST_SHA256"
```

On Windows run the same commands using `py -3.11` or newer and a private
path such as `C:\PCAP\desktop`. Supply digest values directly or use
PowerShell variables. Windows stages use `.exe` names and check file
writability. POSIX stages check exact permission bits. A stage with
symlinks or junctions is rejected.

Keep the printed `manifest_sha256` independently. After copying with file
modes preserved, use a trusted verifier and that digest before running the
copy. Verification checks the payload inventory, hashes, modes, OS and
machine type. It cannot authenticate the sender or check system library
compatibility. On a compatible host with Python 3.11 or newer, run
from the installed directory. Keep the workspace and sources outside it.

```sh
cd /private/desktop
python3 -EBS -m tools.desktop.workspace --workspace /private/investigation --capture-root /private/captures --bin-dir bin init
python3 -EBS -m tools.desktop.server --workspace /private/investigation --capture-root /private/captures --engine bin/pcap-product --disk-budget 1073741824
```

On Windows pass `--engine bin/pcap-product.exe`. On any platform, open
the complete printed URL in your own browser. See the [packet inspector](GUI.md).

The CLI and desktop take turns owning the workspace. The stage includes the
[backup command](#back-up-or-restore-an-offline-investigation) and leaves
out the development scripts. The [pilot](PILOT.md) uses the source checkout
to prepare fixtures. Test a different host independently before rollout.

## Profile A demo

```sh
python3 -B -m scripts.demo
```

The default binary directory is `$CARGO_TARGET_DIR/debug` or `target/debug`.
Use `--bin DIR` to select another build. The demo and the
[qualification](#separate-local-qualification) measure the checkout and an
external Cargo target tree. Pass `--external-bytes N` for other project data
outside those trees. They reserve 2 GiB of headroom below
200,000,000,000 bytes and require that much free space in the temporary
filesystem. Workspace admission, native limits and retained byte checks
bound the exercise. They do not provide a filesystem quota or measure
transient disk peaks.

The demo imports a [rotation](ROTATED_SESSION.md) with a missing member,
pins a replay, restores the member, refreshes the [workspace](INVESTIGATOR.md)
and opens the earlier snapshot again. It checks the [replay diff](replay-jobs.md)
for newly decoded fields, verifies the Modbus read address 43981 and DNP3
IIN 2192 across original records, then exports a [case](../cases/PACKAGES.md).
A second workspace receives just the package. Expect one JSON line with
`reproduced` equal to 2 and digests for the case, snapshots and diff.
Executable changes can change these digests. All fixture copies are temporary.

Each rotation has a 64 KiB source allowance and a 128 KiB expected-answer
allowance. Workspace limits include 320 MiB per workspace, 16 MiB of sort
memory, 65,536 sessions and as many search documents.
Replay jobs have an 8 MiB limit and a 30 second deadline. Native calls time
out after 30 seconds. A Python audit hook denies socket connects, address
lookups and datagram sends. It does not sandbox child executables. The test
runs with only PATH, HOME and TMPDIR in the environment and a new home
directory. A fresh operating system account has not been qualified.

The first local release requires native acceptance of the rotated session,
workspace, portable case and pinned replay path. The full gate includes
the demo. The demo invokes
no semantic transaction query, quality view, assistant, correlation,
baseline or live capture operation. The current workspace still imports
derived view modules when building snapshots. Removing those modules is
untested.

## Separate local qualification

```sh
python3 -B -m scripts.qualify
python3 -B -m unittest tools.tests.test_portable_migration
```

Qualification owns a new temporary directory and accepts no existing
workspace as input. It exercises the following sequence on synthetic data.

1. Add a standalone capture without a declared capture point, a register
   map, an annotation revision and retention pins including a replay job.
   Export the case after committing the workspace revision it identifies.
2. Inventory every generation outside the disposable catalogs. The
   [migration manifest](../schemas/migration-manifest.v1.schema.json)
   uses workspace-relative paths at both ends, lengths, digests and original
   identities. Check the journal and package inventories independently.
   The exercise allows 2,048 files and 16 MiB of retained workspace data
   per copy.
3. Copy create-only to a fresh backup. Recheck all bytes and bindings.
   Rebuild the search catalogs with `pcap-search sync` from the copied
   ledger. Use [native migration](../search/CONTRACT.md) to register the
   chain objects under new keys and versions. Separately re-index the
   standalone copy under a changed probe profile, preserving the original
   object and the receipt's optional capture point. Compare session IDs
   and capture point digests before activation.
4. Seal the [locator rows](../schemas/locator-mapping.v1.schema.json) with
   their local generation guards. Atomically select the verified copy
   using a pointer outside the workspace. On opening a selected backend
   the rehearsal checks the seals and file generations before reading the
   mapped copies. Native search exports use the versioned registration
   and native validator. Workspace case exports use the verified copies
   at the original relative paths.
5. Compact, compare pinned session and unassigned frame pages and native
   export bytes, verify the pin closure, and re-export the case under the
   same digest. Repeat to restore into another fresh directory. Roll back
   the selector and compare every original file with its starting digest.

This single-owner exercise assumes trusted, quiescent fixture directories.
Its file generation check precedes the native reads. It does not protect
against racing writers or establish HTTP conditional read semantics.
The selector is local to the rehearsal. To move a real investigation, use
the [backup command](#back-up-or-restore-an-offline-investigation).

For additional capability and failure probes, build the search library
tests with `cargo test --offline --locked -p pcap-evidence-search --lib --no-run`.
Pass the printed test executable as `--native-tests PATH` to
`scripts.qualify`. The tool records its digest and runs named tests for
create-only writes, conditional writes and reads, stale publishers, alias
removal, publication interruption, process recovery, reconciliation,
compaction and quarantine. A missing probe fails the run. Each has a
60 second timeout. The report distinguishes whole test durations from
the elapsed times of backup, restore and rollback including verification.
A failed step exits nonzero with its error and retry count. No step is
automatically retried by the harness.

Use `--bench-jsonl FILE` to attach at most 64 KiB of results from
`scripts.bench run` filtered to `pcap-index` and `pcap-session`.
The report retains numeric fields and a digest of the supplied file.
Those samples have separate provenance. The rehearsal runs no scale
benchmark. See [measured results](../STATUS.md#measured) for local limits.

The separate [profile B rehearsal](SERVICES.md) runs digest-pinned
OpenSearch and S3-compatible services on loopback. Profile C still requires
a deployed endpoint. The native and service exercises establish no remote
capacity, third-party parity or physical endpoint state.


## Capture folders where other people can write

The capture root is often a folder that a recorder or a colleague writes to. Somebody could
then change it between the moment when a file is checked and the moment when it is read. So
a file is opened once, starting from the capture root, and all the rest is done with that
open file. Other programs get the open file or the workspace's own copy, and not a name.

- **Links are refused**, wherever they point to, for the file itself and for each folder on
  the way to it. The workspace answers with `path_outside_root`. Only the capture root may be
  a link, because you choose it when you start the program. To use files from another place,
  choose that place as the capture root, mount it below the root, or copy the files.
- **Named pipes, sockets and devices are refused.** The program does not wait for them.

This holds for captures, rotations, recordings and the folder of a recorder, checksums,
register maps, attachments, cases, logs of other programs, and the source of a backup.

It does not show that a file is genuine. Whoever can write in the folder can also change
what is in a file. The import keeps its own copy and the digest of exactly that copy. The
workspace itself must stay private: only its owner may write there.

Linux is the supported system. macOS opens the files in the same way, but the other programs
open a capture again by its name. Windows has no such way to open a file. There the names
are checked one by one, and the file that was opened has to be the one that was checked. On
both, somebody who swaps a folder at the right moment can still lead a program elsewhere, so
do not use a folder there in which people you do not trust can write.

## Check a workspace

```sh
python3 -B -m tools.desktop.workspace --workspace /data/workspace \
  --capture-root /data/captures --bin-dir target/release verify-workspace
```

`verify-workspace` reads every capture, index, map, snapshot, case and pinned result
in the workspace and compares it with its recorded SHA-256. `intact` is true when
nothing is wrong. Otherwise `items` names up to 50 records, `damaged` counts all and
the exit status is 1. A `projection_pending` item is a search catalog, which is made from
the rest. The next look at the sessions makes it again. `older_cases` counts the saved cases of an
earlier version. Their digests are right, so they are not damage and a backup has them, but this
version cannot [check more of them](../cases/PACKAGES.md#in-the-desktop). It also decodes up to 8
connections again that a search has the rows of, other ones each time, and compares all that the search
kept with the evidence. `rows_compared` counts them, and `rows_skipped` those whose evidence could not
be made now, for example because the programs are others by now. If both are 0, no row was checked. In the
same way it divides up to 4 long connections again from their first packet, for at most 30 seconds, and
compares that with what went on from file to file (`plans_compared`, and `plans_skipped` for those without
the time for it). If either is another one
(`reproduction_mismatch`), the program has a fault. Please report it, and delete `investigation/plans.v1` and
`investigation/search.v1` with the workspace closed. Both are made again. The command repairs nothing. Run it
on a schedule that suits the storage, and before a backup replaces an older one. The
other commands compare only what they open.

## When a stored file is damaged

A damaged file affects only the capture or rotation that it belongs to. The others can be searched, new
captures can be imported and recorders go on. In `status` each input has:

| Field | Meaning |
| --- | --- |
| `state` | `intact`, or the worst of its files: `missing`, `unreadable`, `corrupt` or `incompatible` (made by a program that this one does not know). |
| `files`, `file_count` | Up to 20 of these files, each with its `state`, `reason` and the `member` of the rotation. |
| `first_timestamp_ns`, `last_timestamp_ns` | The time that these files cover, or `null` if the index cannot tell. |
| `action` | `repair_input`, `restore_backup`, `check_disk` or `update_program`. |
| `checked` | When all captures of the input were last read in full, in seconds since 1970. `null` if some were not since the workspace was copied or restored. |

Every answer that should have looked at a damaged input has the same report in `damaged_inputs`. A
search is then `incomplete` with the reason `input_damaged`. A request that names the input, or evidence
from it, is refused with `input_damaged`. The period of a request does not matter, because nobody can tell
when the lost connections were. A pin keeps its identity and says what is damaged.

Opening a snapshot compares names and sizes, and the digests of the index. It reads a capture again only if
the system says that the file changed since. If the system does not, for example because the disk returns
other bytes, the damage is found when somebody opens evidence with these bytes, by `verify-workspace` or
by a repair.

**Nothing can be removed while an input is damaged**: not by `discard-snapshots`, by the rule of a recorder
or by the cleanup after a crash. Only a snapshot can go that alone needs the damaged part.

### Repair it

Use **Repair** under *Damaged captures* in the desktop, or:

```sh
python3 -B -m tools.desktop.workspace --workspace /data/workspace --capture-root /data/captures \
  --bin-dir target/release repair-input '{"input":"INPUT_DIGEST"}'
```

- **A capture** is copied again from its original in the capture root. If the original was moved, name it
  with `path`. For a rotation or a recording this is the path that you would import. Nothing is written there.
- **The index** is made again from the copies in the workspace. This takes about as long as the import did.
  It needs the programs that made it, or later ones that make the same bytes.

A file takes its place only if it has exactly the digest from the import, so snapshots, pins and cases stay as
they are. The damaged one goes to `investigation/quarantine`. `restored` names what is back and `left` what is
not, with the reason in `why`:

| `why` | What to do |
| --- | --- |
| `original_missing`, `original_unreadable` | Put the original into the capture root, or name it with `path`. |
| `original_changed` | The original has other bytes now. Look for a copy, or restore a backup. |
| `needs_capture` | Its capture is damaged too. Repair that first. |
| `other_bytes` | The installed programs make another index. Use the version that imported it. |
| `restore_backup`, `earlier_layout` | A record is damaged that says what belongs to the input, or the rotation was imported by a version before the common store. Only a backup has it. |
| `check_permissions` | The file may not be read. |

A repair that was interrupted can be started again. Until it ends, other requests wait or are refused
with `workspace_busy`. If nothing helps, [remove
the input](INVESTIGATOR.md#free-space-from-old-snapshots), refresh, and discard the snapshots that have it.
Then the capture can be imported again.

### What needs no repair

The decoded rows, the division of long connections, the search catalog and the record of object names are made
from the rest. Who finds one damaged makes it again and goes on. `made_again` in `status` says which, how
often and why. If one is damaged more than six times within an hour, its `state` is `rebuildable` and it is no longer
made again by itself. Then check the disk.

### What still stops the workspace

If the current state (`investigation/current` and its file in `manifests/`) is damaged, every command is refused and
nothing is changed. A damaged record of a snapshot stops that snapshot, and everything that removes. Restore the
workspace from a backup, or import the captures into a new one.

## Back up or restore an offline investigation

Stop the workspace CLI and server first. The destination must be a **new**
directory name under an existing private parent. Run the command from the
checkout, or from an installed desktop with `--bin-dir bin`.

```sh
python3 -B -m tools.desktop.backup /data/workspace /backup/copy --bin-dir target/release
python3 -B -m tools.desktop.backup /backup/copy /data/restored --bin-dir target/release --expected-sha256 "$INVENTORY"
```

The first command prints an `inventory_sha256`. Keep it apart from the
backup and pass it when restoring. Without it the copy is checked only
against itself, and the receipt says `"compared_with_expected": false`.

The backup holds the `investigation/` tree: captures, maps, annotations,
ledgers, snapshots, replay jobs and results, pins and cases. It leaves out
what the workspace rebuilds from them: the search catalogs, published
session views, unfinished replay work, and the [rows](../search/TRANSACTIONS.md#rows-and-their-evidence)
of decoded traffic. Run a complete search after restoring to have these again. It also leaves out the external
capture root and the desktop's own analysis jobs.

Before copying, the command checks every record that carries a digest and
everything a snapshot or active pin depends on. If anything is damaged or
missing it copies nothing. It exits with `evidence_damaged`, the `total`
and up to 50 `items`, each naming the record and what is wrong with it.
After copying it compares every file by SHA-256 and checks all records once more in
the copy, because somebody else may be able to write where the source is. Then it
rebuilds the catalogs at the new path and compares each snapshot's projection. The copy becomes a
workspace only when its `current` file is linked at the end.

The command needs free space for about twice the copied bytes, and fails
with `disk_space` and the exact figure if there is less. Filesystems must
support hard links. Leave a backup unopened until you restore it, because
running a job changes its inventory. A backup proves neither who produced the
evidence nor that it survives a power failure. Before you retire the
source, open the pinned cases from the restored path.

## Recover from an interrupted run

One process owns a workspace at a time, through the `.owner.lock` file in
the workspace directory. Ctrl+C, SIGTERM and a closed terminal release it.
A killed process or a power failure leaves it behind, after a power failure perhaps
without content.

On Linux and macOS the owner also locks that file, and the programs it starts
inherit the lock. The system releases it when the last of them ends. The next
command then takes the workspace over and tidies up before it runs. It removes
imports that were never published and scratch files, and marks interrupted
replays so that the next search runs them again. Published captures, snapshots,
cases and pins stay. `status` shows the last such cleanup under `recovery`:
the process that ended (`null` if the file had lost its content), the time, and what was
removed. If the published state
itself is damaged, nothing is removed and `refused` says why. The cleanup then
stays due, and the next command after a repair does it.

The file `investigation/current` names the state that counts. If it is missing
although later states exist, for example after an incomplete copy, every command
stops with `missing_manifest` and changes nothing. `newest` in the answer names the
last state in `manifests/` whose inputs are all there. Restore `current` from a
backup, or write `{"manifest":"NAME"}` to it with that name. If there are two names,
use the file that was written later. The other one was never published.

A command that finds the workspace in use stops with `workspace_busy`. The
message names the file, the process that wrote it and whether it still runs.
A program that a killed owner started can hold the workspace a little longer.
Some cases still need you to check that nothing uses the workspace, delete the
file and retry: Windows, a filesystem without file locks, and a file from a
version whose `status` has no `recovery`, which did not lock it.

An interrupted backup or restore leaves the source unchanged and an
incomplete destination without a `current` file. Delete that destination,
then repeat the command.
