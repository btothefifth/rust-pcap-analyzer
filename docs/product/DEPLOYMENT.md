# Run an offline investigation and rehearse a migration

The full qualification gate and migration rehearsals target Linux x86-64
with POSIX locking, GNU `du` and a private temporary directory. Neither contacts a service, uses an account or needs a secret.

## Prepare a machine

Install the toolchain in [rust-toolchain.toml](../../rust-toolchain.toml)
(Rust 1.85.1, clippy and rustfmt), Python 3.11 or later, Git, Node.js,
a C compiler available as `cc`, and GNU time at `/usr/bin/time`.
The demo uses only the built workspace binaries and standard library Python.
For the full gate, seed the [fuzz dependencies](../../fuzz/README.md) in
Cargo's cache and install the pinned development requirements. These setup
commands may use the network once, or use equivalent pre-seeded caches.

```sh
cargo fetch --locked --manifest-path fuzz/Cargo.toml
python3 -m venv .local-tooling/venv
.local-tooling/venv/bin/python -m pip install -r scripts/requirements-dev.txt
```

Ruff is for lint and formatting. PyYAML checks the hosted workflow files.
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
new private directory under an existing parent. Set EXTERNAL_BYTES to the
other project storage outside the checkout and binary tree. Staging uses
Git to select tracked Python, schema and web files and copies their working
bytes. Use a clean checkout. It includes eight executables and the license,
excludes tests and captures, and limits the payload to 1,024 files and
512 MiB. A failure can leave an incomplete directory. Start again at a
new destination.

```sh
python3 -B -m scripts.stage_desktop /private/desktop --bin target/release --external-bytes "$EXTERNAL_BYTES"
python3 -B -m scripts.stage_desktop /private/desktop --verify "$MANIFEST_SHA256"
```

On Windows run the same commands using `py -3.11` or newer and a private
path such as `C:\PCAP\desktop`. Supply byte counts and digest values
directly or use PowerShell variables. Windows stages use `.exe` names and
check file writability. POSIX stages check exact permission bits. On
Windows and macOS the preflight walks local files without GNU `du`.
It counts logical bytes and any larger reported allocation. Keep extra
space for filesystem overhead. Reject a stage with symlinks or junctions.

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

The CLI and desktop take turns owning the workspace. The installed backup
command takes `--bin bin`. The [pilot](PILOT.md) uses the source checkout
to prepare fixtures. Test a different host independently before rollout.

## Profile A demo

```sh
python3 -B -m scripts.demo
```

The default binary directory is `$CARGO_TARGET_DIR/debug` or `target/debug`.
Use `--bin DIR` to select another build. Both scripts measure the checkout
and an external Cargo target tree. Pass `--external-bytes N` for other
project data outside those trees. They reserve 2 GiB of headroom below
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
allowance. Workspace limits include 320 MiB per workspace, a 16 MiB index
work limit, 512 KiB sort memory, 4,096 sessions and 16,384 search documents.
Replay jobs have an 8 MiB limit and a 30 second deadline. Native calls time
out after 30 seconds. A Python audit hook denies socket connects, address
lookups and datagram sends. It does not sandbox child executables. The test
runs with only PATH, HOME and TMPDIR in the environment and a new home
directory. A fresh operating system account has not been qualified.

The first local release requires native acceptance of the rotated session,
workspace, portable case and pinned replay path. Run
`python3 scripts/check.py full` locally for acceptance. The demo invokes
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
The selector is local to the rehearsal. Use the offline copy command below
for a quiescent investigation.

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


## Back up or restore an offline investigation

Stop the workspace CLI and server. Use trusted, private paths with an
existing parent and a **new** destination directory name each time. Follow
the native setup above and set EXTERNAL_BYTES to include any project
storage outside the checkout and binary tree. Keep the reported
`inventory_sha256` separately from the backup. Set INVENTORY to that
digest when restoring.

```sh
python3 -B -m scripts.backup_workspace /data/workspace /backup/copy --external-bytes "$EXTERNAL_BYTES"
python3 -B -m scripts.backup_workspace /backup/copy /data/restored --expected-sha256 "$INVENTORY" --external-bytes "$EXTERNAL_BYTES"
```

The command takes the workspace owner marker and copies only the
`investigation/` tree, including original workspace capture copies, maps,
journal, snapshots, jobs and cases. It verifies committed source bytes
and snapshot dependencies, rebuilds path-dependent search catalogs at
the new location, checks pinned projections and compares the remaining
files byte for byte by SHA-256. The current pointer is linked last.
Keep the backup at its original path and unused until restore. Running
jobs or editing the copy changes its inventory.

The limit is 4096 entries and 256 MiB per investigation, including catalogs.
The preflight reserves 2 GiB. Filesystems must support hard links.
No live writers, symlinks within the tree or missing historical inputs
are supported. The operation excludes the external capture root and other
desktop state. It does not authenticate a source, migrate a live service
or guarantee durability across a power failure. On error leave any
partial destination unused. Verify the original and retry under a fresh
name. Before retiring the source, open pinned cases and check reproduction
from the restored path.
