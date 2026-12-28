# Inspect a transaction across capture files

The [Modbus](../../fixtures/rotated/modbus/expected.json) and
[DNP3](../../fixtures/rotated/dnp3/expected.json) fixtures each split a field
between two files. Use the [workbench](GUI.md) to find each connection and
see the original bytes in both members.

For a completed live capture, [import the recording directory](LIVE_IMPORT.md)
to check the receipt and event chain before indexing.

## Create the offline workspace

Start in the checkout root with Bash, Python 3 and the Rust toolchain. The
example copies the small fixtures to a fresh directory. Keep the declaration
and its numbered members together. Each import path is relative to the
capture root.

```bash
cargo build --locked --offline --workspace --bins
demo=$(mktemp -d)
mkdir "$demo/captures"
cp -R fixtures/rotated/modbus fixtures/rotated/dnp3 "$demo/captures/"
bin="${CARGO_TARGET_DIR:-target}/debug"
ws=(python3 -B -m tools.desktop.workspace --workspace "$demo/workspace"
    --capture-root "$demo/captures" --bin-dir "$bin")
"${ws[@]}" init '{}'
"${ws[@]}" import '{"path":"modbus/chain.json"}'
"${ws[@]}" import '{"path":"dnp3/chain.json"}'
"${ws[@]}" refresh '{}' > "$demo/snapshot.json"
python3 -B -m tools.desktop.server --capture-root "$demo/captures" \
  --workspace "$demo/workspace" --engine "$bin/pcap-product" --disk-budget 1073741824
```

Open the local URL the server prints, including its private token. Choose
**Investigator**. The snapshot digest identifies the inputs used for this
view. Imports can add data while an open view keeps its snapshot. Choose
**Refresh snapshot** to include committed changes. The server holds the
workspace owner lock. Stop it with Ctrl+C before running another workspace
command on the same directory.

## Find each session

Select **Exact capture scope** and use the following filters for **Search sessions**. Leave the additional
scope fields blank to select section 0 with no link index, VLANs or tunnels.
The start time is inclusive and the end time is exclusive.

| Filter | Modbus | DNP3 |
| --- | --- | --- |
| Endpoint A | `192.0.2.1:41000` | `192.0.2.1:41000` |
| Endpoint B | `192.0.2.2:502` | `192.0.2.2:20000` |
| Start, Unix ns | `1700000000000000000` | `1700000000000000000` |
| End, Unix ns | `1700000001000000000` | `1700000001000000000` |
| Logical interface | `7` | `7` |
| Transport | TCP | TCP |

Each search selects one session. Choose **Open session** and look under
**Decoded values**. Use **Next →** if the field is on a later page.

- Select the Modbus request's `read_start_zero_based` (43981, or `0xabcd`).
  The inspector marks `ab` in member 1 and `cd` in member 2.
- Select the DNP3 response's `iin` (2192, or `0x0890`). The two octets appear
  in wire order, `90` in member 1 and `08` in member 2.

Each witness shows the original object version, the frame within that
member, the record offset and the verification scope. `record_verified`
covers the selected records. A whole-object audit is a separate operation.
**Check references** offers a stored-bundle comparison, a check against
source records and reproduction of the derivation. Keep pending projections,
unassigned frames and undecoded regions in mind when interpreting a result.

## Repeat the checks

After building the binaries, run this test with Node available on the path.

```bash
python3 -B -m unittest tools.tests.test_investigator_demo
```

The test compares the CLI and authenticated loopback API across a workspace
restart. It checks the snapshot, both session identities and evidence
references. A DOM harness selects each field using the actual API response
and checks every highlighted byte against the fixture's expected answers.
This exercises synthetic local captures and the web controller. Browser
layout and external services are outside the test.

## Compare observations in the desktop

Open **Investigator**. Give each standalone file a distinct **Capture point**
when comparing the same traffic from several locations. A chain supplies its
own name. Use **Refresh snapshot** after importing. Leave **Register map**
blank to keep the current map, or enter a path under the capture directory.

- **Saved observations and evidence exports** reads [Zeek logs and saved Arkime
  session lists](INTEROP.md). Name the capture point that saw the same traffic.
  Without one, records only suggest sessions. Pick a status to see its records.
  **List saved imports** opens an earlier import again. Choose **Check candidate**
  to verify the link and export manifest, then **Open local session** or
  **Export this session**. Structured exports retain coverage and links. CSV
  contains a small set of session fields. Select the original format and provide
  the digest to read an export again.
- **Find register activity** and **Find points of DNP3 and IEC 104 stations** are covered by the search guides
  for [Modbus](../search/TRANSACTIONS.md#search-in-the-desktop) and for
  [the other two](../search/POINTS.md#search-in-the-desktop), and **What was written before a shutdown?** by
  that for [questions](QUESTIONS.md). **Device names** can be used in all of them.
- **Compare capture points** runs a [sensor comparison](SENSORS.md) of two
  points. The reference point is the first selection. Without clock models all
  timing stays unknown. **Fill in a clock template** writes a JSON array to
  complete, with one model for each point. Limit the work to one conversation
  or a time if the input is large. If the points see one network on different
  interfaces or VLANs, open **Same network at both points** in the result and
  declare it. Each group names the point without a match and what limits that
  answer. **Save as a case with the packets of** one of the points cites the group.
  **List saved comparisons** shows those of this snapshot. More than two points
  at once need the CLI.
- **Compare Modbus behavior** uses [four rules](BASELINES.md). Supply a named
  point, two windows and a bin width. Times are UTC, such as `22:14` after a
  date, or Unix nanoseconds, and each end is exclusive. The form asks for three
  quarters of the baseline bins to be covered and alerts on more than twice the
  busiest bin of writes. A custom rules document overrides the form. Keep the run
  digest to reopen or compare results. An alert shows who did what, and each
  contributing transaction opens its session. To review it, save a case with a
  citation to the first contributing transaction, or enter the digest of an
  existing case that cites this alert. Each review creates a new revision, adds one
  line below its note and preserves the prior revision.

Below an open transaction, a comparison and an alert, **Save as a case** makes one
[file for somebody else](../cases/PACKAGES.md#in-the-desktop). Below a transaction you
choose whether it has the whole connection, only the packets of this transaction, or no
packets. **Show what would be saved** then counts the packets, the other transactions, the
names of devices and the size, and says how sure it is that the reply belongs to the
request. Nothing is saved before you have seen this and confirmed the content of the
packets and the names one by one. Nothing is sent anywhere.

Saved files are relative to the workspace. Results are paged for display.
A snapshot refresh clears the tools. **Cancel task** applies to the active
request and may arrive after publication. The loopback server limits bodies
to 8 MiB. **Open session** shows a busy session in pages: `open` returns the
transactions from `offset` on that fit about 4 MiB, names every transaction of
the session and gives the `next_offset`. A session with more than 16,384 packets, or with too many
transactions, [opens in parts](#open-a-long-session). The server sets an output limit of 8 MiB for baseline runs and evidence
exports. The baseline limit is part of the run identity. Use the same limits when comparing a CLI run.

## Open a long session

**Open session** shows a list of the parts of such a session, with their times and packets. **Begin at**
goes to a time, and **Open part** shows the transactions of one part. They are the same
[parts](../search/TRANSACTIONS.md#long-connections) as those that a search decodes, so they are as certain.

`session-parts` gives this list, 100 at a time:

```bash
"${ws[@]}" session-parts '{"snapshot":"SNAPSHOT","link":LINK,"from_ns":"1700000000000000000"}'
```

`link` is that of a session in a list. Without `from_ns` the list begins with the first part, or with the one
after `offset`. `next_offset` is the next page, and the `link` of each part works with `open`. The times are those of
the packets of the part itself. If the clock was set back, `from_ns` gives the first part with a packet at that time
or later. Packets without a time do not count, and a part that has no others is taken as well. A session has no parts
if `reason` is there:

| `reason` | Meaning |
|---|---|
| `no_protocol_sign` | It looks like none of Modbus, DNP3 and IEC 104, by its ports or its first bytes. Most often it is a file transfer. If it is one of them, name [its port](#devices-on-other-ports). |
| `not_tcp` | Only TCP sessions are divided. |

The [packets](#look-at-the-packets-of-a-session) of such a session can be listed.

## Look at the packets of a session

**Packets of the session** lists the packets of any session, whatever is in it and however many it has, 100 at a time.
Each has its time, its two ends, how much data it carries, its TCP flags and sequence number, and its frame
in the capture. **Begin at** goes to a time, and **Show bytes** shows the captured bytes of one packet, up to
65,536 of them.

```bash
"${ws[@]}" session-packets '{"snapshot":"SNAPSHOT","link":LINK,"offset":100}'
```

- `link` is that of a session in a list, without a `part`. The page begins with the first packet, with the one after
  `offset` others, or with the first one at the time `from_ns` or later, in the order of the capture. `next_offset` is the
  next page. With `packet` instead of these, the answer is that one packet, with its bytes in `data_hex`. `packet` counts from 0,
  as `offset` does. The page counts from 1.
- The other members of a packet are those of [`pcap-session packets`](../export/CONTRACT.md#packets-of-a-session). Every
  record that the page shows was compared with its digest in the index.
- Only the packets of the page are read. For a time, those before it are read too, and up to 4,095 after it.
- These packets belong to the session as the [index](../index/CONTRACT.md) divides the capture. Frames that it could give to no session,
  for example a packet that was not captured whole, are not in the list. The
  command `unassigned` lists those.
- For a tunnel, the ends are those of the packet inside. If the outer packet was sent in fragments, they are those of the tunnel.
- A time that is not a whole number of nanoseconds counts as unknown, as everywhere in the workspace.

## Check the loopback workflow in Chrome

The optional browser test needs the built debug binaries, Node.js and a
locally installed Playwright package available to Node. Use the Chromium
build installed for Playwright or set `CHROME_BIN` to an existing Chrome
executable. The test does not install dependencies.

```bash
python3 -B -m scripts.test_browser
```

The test starts an authenticated loopback server with a 512 MiB workspace
budget. It drives a disposable headless profile on synthetic inputs, names a
device, searches its registers, asks what was written to it, checks
clock uncertainty and modeled time, opens the local evidence, compares
baseline runs, saves and checks a case, saves and revises an alert case, and reads back
an evidence export. It also checks the narrow layout for horizontal page overflow.
The browser blocks page requests outside this server. No deployed backend
or operator data is required.

## Workspace lifetime and limits

`init` creates an empty offline workspace. A command takes its request as a JSON
argument, as `@FILE` to read a file, or as `-` to read standard input. An
operating system can limit one argument to about 128 KiB, so pass larger
requests such as a saved answer in a file. A request can hold up to 8 MiB. The
CLI and HTTP server share a single owner lock. The service does one operation at a time. Up to
eight more wait in the order in which they came. One that waits 15 seconds for others stops with
`workspace_busy`. The steps of a [recorder](RECORDER.md) take turns with them and do not count. A
`cancel` stops the operation that runs, also while it copies or indexes, and those that wait. It cannot
tell who asked for them. Keep source captures in a separate directory. Import a single file with `{"path":"file.pcap"}` and
an optional `capture_point`. For a rotation, supply the declaration path.
Use `"gaps":[1]` only when the first file really is missing. Import the
declaration again after restoring it. A different file under an existing
object version is refused.

To keep up with a recorder, [describe its folder](RECORDER.md) and let the workspace
import each finished file. Or extend a declaration yourself and import it
again. Either way the workspace keeps one store for each rotation. An import copies and
indexes the new files only, and every earlier snapshot goes on reading the rotation
as it was then. The recorder may delete a file after its import, because the store
has its own copy. A file that is still there is read again only if its size, times
or inode changed since.

A successful import publishes one manifest pointer after staging and checking
the source copies, ledger and search projection. Importing the same input
again leaves the pointer alone. The first command that opens a snapshot reads the
index files behind it and compares their SHA-256. A running desktop does not repeat
that while a file's size, times and inode stay the same. `verify-workspace` reads
every stored file again and lists what is missing or changed. Run it from time to
time, because no other command notices damage in captures that it does not open. One
[damaged file](DEPLOYMENT.md#when-a-stored-file-is-damaged) affects only its own capture. A refresh pins
one set of receipts, executable digests and search settings. A plain refresh
keeps the selected map and annotation revision. Supply a new `register_map`
path to replace the map or `{"register_map":null}` to clear it. Use
`select-annotations` with revision `"0"` to go on [without labels](TOPOLOGY.md#label-sets). Pass the returned
`snapshot` to `query` or `unassigned` and keep the same filters when using
`next_cursor` as `cursor`. Pass the snapshot and a result's `link` to
`open` or `replay`. The `evidence` operation also takes the
[bundle check request](../bundle/CONTRACT.md). A missing dependency or
changed executable prevents reopening under the old identity. Restore the
dependency, or refresh to work under the new executable identity.

The local profile allows 64 inputs, 1,024 files in a rotation, 1 GiB of new
captures per import, and at most 100 results per page. An input can hold 65,536
connections. In a rotation a
connection counts once for each file that contains it, and once more for the file in
which it ends, if that is a later one. A closed one ends two minutes after its last packet. An import above
that fails with `import_sessions`. An import reserves
three times the size of its new captures, and at least 128 MiB. If its connections need
more, it starts again with up to 1 GiB on top. It keeps a copy of the
captures and their index, and frees the rest. Session extraction reserves 64 MiB
and refresh 32 MiB. The command line allows the whole workspace 10 GiB
by default (`--disk-bytes`). The desktop allows it 10 GiB as well
(`--disk-budget`), of which the investigation directory may use three quarters.
If an operation finds too little room, the workspace first removes old
[replay results](replay-jobs.md#checking-and-retaining-a-finding), which can be
made again. Live recordings and shared workspaces still take 16 MiB per import.
Disk admission
counts retained files and checks staged output during native operations and
before publication. These are logical limits. Native allocation between
checks can overshoot a reservation. Use a filesystem quota for a hard cap.
A workspace may have 262,144 files and directories. One file of a rotation takes about 25
of them. An operation that finds too little room fails with `workspace_disk_budget`. If the number of files
is the reason, the error has `"limit":"entries"`, and only removing something helps. An import that needs a 65th input fails with
`input_limit`. A workspace that is full by size or by number still lists and discards
[snapshots](#free-space-from-old-snapshots) and removes inputs.
After a process crash, follow the [recovery steps](DEPLOYMENT.md#recover-from-an-interrupted-run).
The next command after a killed one removes what an unfinished import left. So
does a retry of that import.

## Devices on other ports

Modbus is usually on TCP port 502, DNP3 on 20000 and IEC 104 on 2404. The port says which end of a Modbus
connection is the device. Without that nobody can tell a request from a reply, and a search shows no
register but the reason `message_role_unknown`. If the devices of your network listen on other ports, say so
once in **Modbus ports**, **DNP3 ports** or **IEC 104 ports** beside **Refresh snapshot**, or with

```console
"${ws[@]}" refresh '{"ports":{"modbus":[502,5020],"dnp3":[20000,20100]}}'
```

- The list replaces the usual port. A protocol that is not named has its usual one. `{"ports":null}` goes
  back to the usual ports for all three.
- The ports belong to the snapshot, as the register map does. Later refreshes keep them, and an
  earlier snapshot goes on without them. What was decoded for it is not used again, so the next search decodes
  what it needs once more.
- Cases contain them. Who checks a case does not have to know them, and is told that the sender
  [named them](../cases/PACKAGES.md#what-a-check-shows).
- One port can have one protocol only, and all three together can have 128 ports.
- A [recorder](RECORDER.md#decode-in-advance) can name them in its description.

## See what takes the space

```bash
"${ws[@]}" storage '{}'
```

`storage` changes nothing. It goes by the names of the files, so it also works for a damaged workspace,
and beside another program that uses the workspace, such as the desktop or a follower. Only a symbolic
link or a special file inside the workspace makes it refuse, with `workspace_denied` and the reason. For
each kind of data it gives the number of files, their `bytes`, and the `allocated_bytes` that the disk
uses for them. The sums are those of the whole workspace.

| Kind | What it is | Can be made again from | Goes |
| --- | --- | --- | --- |
| `captures` | Our copies of the capture files | The original files, if they are still there | With the last [snapshot](#free-space-from-old-snapshots) that needs them |
| `index` | Which packets belong to which connection, the order of the files, and the gaps and counts of a recorder | Nothing. Only a [backup](DEPLOYMENT.md#back-up-or-restore-an-offline-investigation) has it | With the last snapshot that needs it |
| `catalog` | The connections in a form that is quick to search | The index | With the last snapshot that needs it |
| `rows` | What searches show, at most 1 GiB | The captures. After an update of the programs only for a new snapshot, not for the ones before | When the room is needed |
| `plans` | How [long connections](../search/TRANSACTIONS.md#storage-and-rebuilding) were divided, at most 64 MiB | The captures | When the room is needed |
| `evidence` | Messages that somebody opened | The captures | When the room is needed, before all others. What a pin holds stays |
| `earlier_evidence` | The same, made by another version of the programs | Nothing. Only that version can make it | With the last snapshot that needs it |
| `damaged` | Evidence and other files that did not match their digest | The captures. A repaired capture or index is in its place again | When you delete `investigation/quarantine` |
| `records` | Snapshots, names, labels, maps and the state of recorders | Nothing | It stays, except for the records of discarded snapshots and the [label sets](TOPOLOGY.md#label-sets) that you remove |
| `cases` | Cases, pins, baselines and other saved findings, and the imported and exported files of the packet inspector | Nothing | When you remove them |
| `scratch` | Files of the step that runs now, and the mark of the program that uses the workspace | Nothing, and nothing needs them | At the end of the step |
| `jobs` | Runs of the packet inspector | The original files, if they are still there | When you remove them |
| `other` | Files that these programs did not write | Nothing | When you remove them |

`highest_bytes` is the most that this program saw since it started, `budget_bytes` the limit, and
`disk_free_bytes` what the disk has left.

The files that a recorder brings never take all of the space. A quarter of it stays free, at most
400 MiB, and so do 2,048 files and directories. What goes by itself counts as free. So when a recording
has filled the workspace, you can still search it and save a case. The follower then reports
`workspace_disk_budget`, with `"limit":"entries"` if there are too many files, and goes on when there is room. This needs a workspace of at least 1 GiB. In a
smaller one a recording can take all of the space, and saving a case can fail.

## Free space from old snapshots

Every import, refresh with a change and label edit adds a snapshot. The
snapshots of one rotation share its captures and indexes, so an old one takes
little space by itself. Two things can be worth discarding: snapshots of a capture
that you no longer need, and those of a rotation that an earlier version
imported. That version gave each import a directory with a copy of all files so far.
The next import moves the rotation into one store, and the old directories stay
for the snapshots that use them. List what each snapshot holds, then name the ones to
discard:

```bash
"${ws[@]}" snapshots '{}'
"${ws[@]}" discard-snapshots '{"snapshots":["SNAPSHOT_DIGEST"]}'
```

An input stays part of every new snapshot until you remove it. To give up an old
rotation or capture and its space, remove the input, refresh, and discard the
snapshots that still have it:

```bash
"${ws[@]}" status
"${ws[@]}" remove-inputs '{"inputs":["INPUT_DIGEST"]}'
"${ws[@]}" refresh '{}'
```

Removing deletes nothing by itself. If you import the same files again while a
snapshot still has them, nothing is copied. Another capture under the name of a
removed one is refused with `source_mismatch`, because a snapshot or a case may still
cite that name. The name becomes free when you discard the last snapshot that
has it, unless a saved case still cites it. If no snapshot ever had it, discard with
an empty list. `freed_names` counts the names that a discard gave up.
[ADR 0006](../adr/0006-rotation-store.md#one-name-one-content) has the exact rule. Files cannot be dropped from the start
of a rotation, so begin a new rotation, for example each day, for the period that
you want to keep or give up as a whole.

`only_here_bytes` is the space that snapshot alone keeps, without its replay
results. `held_by` says why a snapshot must stay: it is current, a pin names
it, or a saved baseline, comparison, observation import or evidence export
cites it. A held snapshot is refused with `snapshot_in_use`. First release the
pin, or remove the saved result with `baseline-evict` or
`delete-sensor-correlation`. For an observation import or an evidence export,
delete the `file` that `held_by` names.

> **Earlier versions could remove captures that were still needed.** Your version
> is affected if its `status` has no `recovery` member. This happened if a recording had been imported as a file first, then as a
> verified recording directory, and the older snapshot was discarded. The current
> snapshot then fails to open. Restore the workspace from a
> [backup](DEPLOYMENT.md#back-up-or-restore-an-offline-investigation), or import the original recording into
> a new workspace. No other kind of import shares its captures between two versions.

A workspace with a [damaged input](DEPLOYMENT.md#when-a-stored-file-is-damaged) refuses to discard anything,
because it cannot tell which captures the damaged part needs. It says so before it changes anything. `snapshots`
still lists everything, with the
`damage` beside each snapshot that it affects and `interrupted` as `null`. You can
discard a damaged snapshot if no other one needs the same part. Discarding cannot be undone. It removes captures, indexes, replay results
and session views that no remaining snapshot uses. What people made stays: every revision of the labels, the register maps and
the ports of devices. If the last snapshot goes, the next one has them as that one had, unless a file of them is
[damaged](DEPLOYMENT.md#what-a-workspace-goes-on-without). Later requests for
the snapshot fail with `snapshot_discarded` and the workspace revision that
dropped it. An exported case still verifies from its own package, and
reports the released local copies as missing.

Every edit of a label adds a whole [label set](TOPOLOGY.md#label-sets), and discarding removes none. If they get large,
remove those that nothing uses.
