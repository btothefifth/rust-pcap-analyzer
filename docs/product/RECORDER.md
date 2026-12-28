# Follow a recorder

Many recorders write a new capture file every minute or every few megabytes. This guide
is about keeping a [workspace](INVESTIGATOR.md) up to date with such a folder: each file is
imported soon after it is finished, and people search and open sessions meanwhile.

The follower reads the folder of a recorder. It never captures traffic, never changes or
deletes a file there, and does not control the recorder. It works on the computer that has
the workspace. It was tested on Linux with synthetic traffic, also with files that `dumpcap`
wrote. No real network has been followed yet. [Status](../STATUS.md#following-a-recorder)
lists what was measured.

## Describe the recorder

Put a description somewhere under the capture root, for example next to the files:

```json
{
  "schema": "pcap-evidence.recorder.v1",
  "capture_point": "line 4 tap",
  "recording": "line4-a",
  "files": "line4_{n}_*.pcapng",
  "sealed": "next_file",
  "missing_after": 20,
  "decode": [502]
}
```

This one suits `dumpcap -i eth1 -b duration:60 -w line4.pcapng`, which writes
`line4_00001_20300101120000.pcapng` and so on.

| Field | Meaning |
| --- | --- |
| `capture_point` | Where the traffic was seen. Use one name for each place. |
| `recording` | A name for this run of the recorder. Choose a new one when its numbers start again, or when the capture point, pattern or folder changes. |
| `files` | How the files are called. `{n}` stands for the number and `*` for anything. |
| `sealed` | How the recorder shows that a file is finished. See below. |
| `folder` | Where the files are, under the capture root. Without it, the folder of the description. |
| `first` | The first number to expect. Without it, the first file that is there. |
| `since`, `until` | Only the files from this time on, or before this time, as their names say it. See [below](#a-recorder-that-is-started-again). |
| `missing_after` | Go on without a missing or refused file after this many later ones. Without it, wait for a person. |
| `files_per_input` | Start a new input of the workspace after so many files, at most 1,024. |
| `keep_files` | Give up what is older than so many of the newest files. Without it, the workspace keeps all. See [below](#give-up-old-files-by-a-rule). |
| `decode` | TCP ports of Modbus, DNP3 and IEC 104 servers to decode in advance, so that a search does not have to. A list, or the ports of each protocol. See [below](#decode-in-advance). |

The files, their folder and the description must not be
[links](DEPLOYMENT.md#capture-folders-where-other-people-can-write).

**Say how a file is finished.** The follower does not guess this from the time or the
size of a file, because a quiet network looks the same as a finished file. Choose what your
recorder really does:

| `sealed` | Use it when |
| --- | --- |
| `renamed` | The recorder writes under another name, such as `x.pcap.part`, and renames the finished file. The pattern must not match the first name. |
| `next_file` | The recorder writes straight to the final name. Every file but the last is then finished. The last one waits, because nothing says that it is complete. When the recorder has stopped for good, change `next_file` to `renamed` to import it. |
| `sha256` | The recorder writes `NAME.sha256` after `NAME`, in the format of `sha256sum`. The digest is checked too. |

**Numbers show what is missing.** With `{n}` the follower knows that a file did not come. With
names that have only a time in them, such as `site_*.pcap`, it takes the files in the order of
their names and cannot know that one is missing.

### A recorder that is started again

It counts from the beginning. Nobody can tell then which file goes
on from which. So the import stops as soon as two files have the same number, also if one of them is
imported already and no longer in the folder. It cannot notice a new run whose numbers meet none
of the earlier ones, for example if the follower did not run while the first files of the new run
came and went. Give the new run its own `recording` name and a
pattern or folder that finds only its files. This works only if the names differ in something
else, such as the time. A recorder that writes the same names again replaces its files, and the
follower lists them as `changed_after_import`. Files of a new run whose numbers come before the first imported
file are not imported. They are listed as `too_late`, and the desktop says so.

If the names have a number and, in the place of `*`, a time such as `20300102010000` (signs between the parts do no harm), the names show
the new run: a later file has a lower number. `new_run` in the status and the desktop then name its first file
and a command. Nothing changes until somebody runs it, in the folder of this program:

```bash
python3 -B -m tools.desktop.recording new-run --capture-root captures \
  --since 20300102010000 -- line4/recorder.json
```

It writes `line4/recorder-20300102010000.json` beside the old description, with a `recording` name of its own and `since`, and sets
`until` in the old one. So each finds only its files, also in the same folder. Both descriptions stay. **Follow the new one too**, with
`--follow` or a second command. The old one stops waiting, and with `next_file` its last file counts as finished. No connection goes
on from one recording into the other.

- The times are compared as the names have them, by the clock of the recorder. If it was set back, or in the hour that comes twice
  in autumn, look at the names first. Only a run that begins after all files of this recording in the workspace is offered.
- Without a time in the names nothing is offered. The same holds if a file from after the restart was imported as one of the old run.
- A file whose name has a number and no time stays with the old run, because nobody can say when it began. If it is of the new
  one, the old one lists it as `too_late` or waits with `two_files_one_number`. Rename it then.
- If the time is so early that the workspace has a file from after it already, following the new description stops with
  `file_of_another_recording`, and nothing is imported twice. Delete that description, take `until` out of the old one and choose a later time.
- To run the command again does no harm. If the new description is there, `changed` is null.

## Run it

Either let the desktop follow while it is open. This needs the
[setup](INVESTIGATOR.md#create-the-offline-workspace) of the Investigator, and
`--follow` can be given several times:

```bash
python3 -B -m tools.desktop.server --capture-root captures --workspace workspace \
  --engine target/release/pcap-product --follow line4/recorder.json
```

Or run it without the desktop, for example as a service that is started again when it
ends:

```bash
python3 -B -m tools.desktop.follow --workspace workspace --capture-root captures \
  --bin-dir target/release --status-file status.json line4/recorder.json
```

One program owns a workspace at a time, so use the first form if people work with it
meanwhile. Both stop within a step when told to, and nothing half done is kept.
Neither needs a cursor or a journal of its own. What the workspace has published says which
files it has, so after a crash or a restart the next step goes on there. A file is
imported once, also if the program was killed right after it.

In the desktop, **Investigator** shows each recorder. A view that is open stays as it is. **Show
the newest files** appears when it is not the current snapshot of the workspace, and opens that one. It has
the files of all recorders. Searching for sessions and reading the status
go on during an import. Other work, such as opening a session or a search for
transactions, waits for the import that is running, at most two minutes. Decoding stops
at once for any of them. If that has happened three times before anything was decoded, one
connection, or one part of a long one, is finished first.

## Decode in advance

A search for registers, transactions and [points](../search/POINTS.md) needs the messages in the traffic, not only the list of
sessions. Without `decode`, the first search of new files decodes them, which can take long. With
`decode`, the follower does it whenever there is nothing to import. If you add `decode` or a port
later, the files that are there already are decoded too.

If the devices of your network do not use the usual ports, say which protocol each port has:

```json
"decode": {"modbus": [502, 5020], "dnp3": [20100]}
```

The follower then adds them to the [ports that the workspace knows](INVESTIGATOR.md#devices-on-other-ports). It
never takes one away. If a device uses the usual port of another protocol, for example DNP3 on 502, a person has to
name the ports of the workspace first. With a list such as `[5020]` it decodes the connections on that port, but
without the protocol it cannot tell the requests of Modbus from the replies.

A connection that stays open for hours has more packets in every new file, so what it decodes to
changes with every file. The follower therefore takes one snapshot, decodes everything new in it, and
then takes the latest one. Files that come meanwhile are imported at once and decoded in the
next round. An open connection is decoded again from its beginning, or from the beginning of its last
part or two once it has more than about 600 requests of one register.
`decoded_snapshot` in the status names the last snapshot that is finished: a search of the
capture point of this recorder finds everything decoded in it. The snapshot also has what other
recorders and people imported, which can still need decoding. **Show the newest decoded files**
beside a recorder in the desktop opens it, if it is neither the one on screen nor the current one. The latest snapshot can be some files ahead. A search of that one
decodes the connections that went on since.

This uses up to four processor cores for as long as there is something to decode. Start the
desktop or the command with `--decoders N` for [more or fewer](../search/TRANSACTIONS.md#several-at-a-time).
If the traffic has more requests than they can decode, `decoded_through` falls behind and
the files are still searchable by session. If several recorders are followed, they take turns.

People come first: when somebody asks for something, the follower stops at once and goes on later. Its
helper programs [mostly finish](../search/TRANSACTIONS.md#several-at-a-time) what they have begun, so decoding
gets on also while people look and search all the time.

Some connections cannot be decoded, for example because one is too large for a replay. The status
counts them in `not_decoded`. A search in the mode `complete` tries them again.

A new [register map](INVESTIGATOR.md#compare-observations-in-the-desktop) or new programs decode to something else. Everything is then
decoded once more.

## Read its status

The desktop shows a summary and how old it is, with the newest file and the one that is still being written. **Up to
date** only says that no finished file waits. If the recorder has stopped, nothing waits either, so a
warning appears when [no file has come for long](#when-no-file-comes-any-more). A report comes after each step, so while a large file
is imported the last one still says what was true before. The status file has the whole report and is written after every
step, so if it is old, the follower does not run. While no other program has the workspace open, this
command makes the same report:

```bash
python3 -B -m tools.desktop.workspace --workspace workspace --capture-root captures \
  --bin-dir target/release follow-status '{"path":"line4/recorder.json"}'
```

It also says why the last step stopped. Only if the disk had no room for that note either, just the status
file, or what the follower itself printed, can tell.

| Field | Meaning |
| --- | --- |
| `sealed_through` | The last file that the recorder finished. |
| `being_written` | The file that does not count as finished yet. With `next_file` it stays out until the next one comes. `null` if there is none, and always with `renamed`. |
| `newest_file_seconds` | How long ago a file [last came or changed](#when-no-file-comes-any-more). `null` if there never was one. |
| `silent` | `null`, or the same time in `seconds` if it is clearly longer than the `usual_seconds` between two files. |
| `indexed_through` | The last file that is imported. |
| `searchable_through` | The last file that a search of the current snapshot covers. |
| `decoded_through`, `decoded_snapshot` | The last file and the snapshot up to which [everything new was decoded](#decode-in-advance). |
| `decode_pending` | How many imported files are not decoded yet. All of them count again if the decoded results were deleted, or if a port or the programs changed. What is still there is then found quickly. |
| `not_decoded` | Connections that could not be decoded, with the reason. At most 4,096 are kept. |
| `decoded_dropped` | The store of decoded results was full, so the oldest had to go for newer ones. A search in the mode `complete` decodes them again. It stays set until the [store](#make-room) is made anew. |
| `error` | Why the last step stopped, or could not do all of its work. |
| `decode_error` | What stops the decoding altogether. Files are imported meanwhile, and it is tried again. |
| `decode_storage_full` | There was no room to decode more. It is tried again. |
| `pending` | Files that are finished and not yet imported, their size and how long the oldest has waited. |
| `seconds_to_searchable` | How long the last 1,000 files took from when the follower first saw them. It looks every two seconds, and about every second while it decodes. |
| `files`, `packets` | The files of this recording in the workspace, and the packets in them. If you remove an input, its files no longer count. |
| `packets_cut_by_snaplen` | Packets among these that the recorder shortened, so that their end is unknown. |
| `files_without_counts` | Files that are in `files` but not in the packet counts or the losses, because an earlier version imported them. |
| `packets_dropped_by_recorder` | What the recorder says it lost itself. `null` if no file says anything. See [below](#what-the-recorder-lost). |
| `pauses` | Where the recorder [stood still](#when-the-recorder-stood-still) between two files: how often, and the latest 20 with the first file after each. |
| `missing`, `refused` | Files that never came, and files that cannot be imported, with the reason. |
| `changed_after_import` | Files in the folder that are different now from what was imported. |
| `new_run` | Where the recorder was [probably started again](#a-recorder-that-is-started-again): the first file, its time, how many files there are since then, and the command that makes them a new recording. `null` if nothing shows it. |
| `too_late` | Files without a place: they come before the first imported one or before `first` of the description, or their input was removed. Also files with a number that [the rule](#give-up-old-files-by-a-rule) gave up, if they are not the files that it gave up. |
| `expired` | What [the rule](#give-up-old-files-by-a-rule) of `keep_files` removed: how many `inputs` and `files`, and the last file `through` which that is so. `next` lists the inputs that the next step gives up, also those that somebody removed by hand before, and `still_there` those that take space until a snapshot or something that cites one is gone. |
| `history` | Files that were `refused`, `changed` after the import, or `crashed` a program, also if they have left the folder since. Each has a count and the latest 20, with the time of the first and the last try. |

These are different problems with different causes. Packets that a recorder dropped never reached
a file. The analyzer did not lose them, and no setting here brings them back. Files that wait are
not lost, only not searchable yet.

The counts of packets and losses are kept in the workspace with each file, so they are the same after
a restart, and in a restored backup. The `history` and the waiting times are notes of the follower. If
its file in `investigation/recorders/` is lost or damaged, they start again, and `since`
in the `history` says when that was. A backup does not have them. The history counts one trouble with
the same content of a file once, however often it is tried.

Times are measured by the clock of this computer. The times that the files have are used only for what is
usual in `silent`, because a copied file can have any. If more than 2,048 files wait, the time of the others
begins when they move up.

### When no file comes any more

Nothing tells the follower that a recorder has stopped. It only sees that no file comes any more, and that none
changes. If this lasts three times as long as usual, and longer than a minute, `silent` says so, and the desktop
shows a warning. What is usual is told from the last 11 files, also those that have left the folder. It needs three.
A description with `until` never has this warning, because its files go on in another recording. This is a hint and no error: `condition` stays as it is. If the recording has ended on purpose, ignore it.

- When a file came or changed is taken from the file system, which notes that by itself. So a wrong clock on the
  recorder, or a copy with the time of the original, hides no silence and makes none. If that cannot be true, because
  the folder is on another computer with a wrong clock, a file counts from the first look that finds it.
- How far apart the files usually come is taken from the times that the files have, in the order of the recorder.
- The seconds count until the last look at the folder. If one step takes long, nothing is said about that time.
- To rename a file, or to change who may read it, looks like a sign of the recorder too.
- If files are brought over in batches, for example every hour, `silent` can appear between two batches.
- A file that somebody else puts into the folder, for example a missing one, looks like a sign of the recorder too.
- If the recorder makes a new file by size, files come less often when the traffic is low.

### When the recorder stood still

The numbers of the files go on also if the recorder was off for an hour between two of them. The follower keeps with each file
its first and its last time and what the recorder says of itself. A pause is in `pauses`, and a [search](../search/TRANSACTIONS.md)
that it concerns names it. `because` says how much is known:

| `because` | What is known |
| --- | --- |
| `counts_fell` | The recorder was started again, because its [count of lost packets](#what-the-recorder-lost) began again. `stopped` is true. Nobody knows for how long it was off. The times are the last one before and the first one after. |
| `recorder_times` | The recorder wrote into its files when it ended and when it began again, and more than a second lies between. If the count fell there as well, `stopped` is true. If not, `stopped` is false: the recorder stopped, **or its clock was set forward**. Both look the same. |
| `longer_than_usual` | Only that there is no packet, for more than a minute and much longer than usual. The recorder **probably** stood still. `stopped` is false. |

The first two count like a missing file: a search that they concern is not `complete`, and a request is `unresolved` if its reply can lie
there. The last one is only named, because a quiet network looks the same. What is usual is told from up to ten steps from one file to
the next before it, and ten after. The longest quarter of these does not count, because they can have a pause as well:

- If the files come regularly, there is no packet for as long as between two of them and half of their usual distance more.
- Otherwise it is three times as long as each of these files and as the time between two of them.
- A file without packets shows that the recorder went on, and a missing file is [named as such](#read-its-status). So
  nothing is said there.

A recorder that was killed leaves its last file without a count. The files before and after it then show that it was started again, but not
between which two of them. The pause is then the whole time between those with a count. If the clock was set back as well, or no
file there has a time, `from_ns` and `until_ns` are null.

This misses some pauses and can be wrong about others. In a file for each hour, less than about half an hour is not noticed. If the network is often
quiet, a pause has to be much longer than that. If more than a quarter of the files nearby have a pause, that is what is usual. If the
recorder writes no file while the network is quiet, a quiet night looks like a pause. If it was started again and its count
is not lower than before, for example because it lost nothing at all, only the times are left. Whether a recorder writes
these times depends on the program: files that `dumpcap` 4.6 made from a pipe had none. A pause within one file, or beside a file that
an earlier version imported, is not in `pauses`. One between two inputs is, and a search names that time as
[`not_recorded`](../search/TRANSACTIONS.md#what-is-in-no-session) too.

### What the recorder lost

A PCAPNG file can say for each interface how many packets were lost since the recorder was
started. There are two counts: `ifdrop` for the interface and `osdrop` for the operating system.
`interfaces` has the last ones that the recorder gave, and `place` says in which file.

- `null` means that no file gave this count. That is not the same as 0.
- The last file in the order of the recording counts, not the one that was imported last.
- One lost packet can be in both counts, so they are not added. `packets` is what the
  recorder lost **at least**: the larger of the two counts for each interface, added up over
  the interfaces and over the runs of the recorder.
- A count that is smaller than in an earlier file means that the recorder was started
  again. `restarts` names the file and the counts before and after. The count before it
  stays in `packets`. If the new count has already passed the old one, nothing shows the restart, and
  `packets` is too low.
- If you remove an old input, the runs of the recorder that were only in its files no
  longer count.

## What to do when it stops

`condition` is `current`, `importing`, `decoding`, `waiting` or `failing`. The last two need
a look, and so does `silent` with any of them.

| Status | Cause | What to do |
| --- | --- | --- |
| `silent` | No new file has come for [much longer than usual](#when-no-file-comes-any-more). | Check whether the recorder still runs and can write to the folder. |
| `too_late` | Files come before those in the workspace, or before `first` of the description. An input that you removed has such files too. | Nothing, if you do not need them. If the recorder was started again and counts from the beginning, [describe the new run](#a-recorder-that-is-started-again) as a new `recording`. `new_run` has the command if the names show it. |
| `waiting`, `missing_file` | A number is missing and later ones are there. | Put the file into the folder. If it is lost, [go on without it](#go-on-without-a-file). The gap stays visible in every result that it touches. |
| `waiting`, `refused_file` | A file is damaged or its checksum is wrong. | Replace the file. It is tried again when it changes. Or [go on without it](#go-on-without-a-file). |
| `waiting`, `refused_file`, `file_unreadable` | The system does not let the follower read the file or its checksum. `errno` has the reason. | Allow it. The file is tried again when it changes, and once a minute. |
| `waiting`, `missing_file`, and `file_name` under `refused` | A name has bytes that are not UTF-8, so no document can hold it. | Rename the file. |
| `waiting`, `two_files_one_number` | Two names have one number. The recorder was probably [started again](#a-recorder-that-is-started-again). | Move away the one that does not belong, or start a new `recording`. `new_run` has the command if the names show it. |
| `waiting`, `numbers_jump` | More than 1,024 numbers are missing. | The recorder counts differently now. Start a new `recording`. |
| `failing`, `recorder_missing` | The description or the folder is not there. | Check the path and whether the storage is mounted. |
| `failing`, `file_of_another_recording` | A file from after `since` is in the workspace already, as one of the old run. `file` and `input` name it. | [Choose a later time](#a-recorder-that-is-started-again). |
| `failing`, `recorder_changed` | The capture point, pattern or folder changed under the same `recording`. | Give the new one its own `recording` name. |
| `failing`, `workspace_disk_budget` | The workspace or the disk is full. While a run of **Analyze** goes on in the desktop, it has almost all of the free space. | Wait for the end of the run. Otherwise [make room](#make-room) or allow more: with `--disk-budget` for the desktop and `--disk-bytes` for the commands. If only a late file has no room, newer ones are still imported and decoded. |
| `failing`, `workspace_disk_budget` with `"limit":"entries"` | The workspace holds too many [files and directories](#limits). More disk space does not help. | [Remove old inputs](#make-room) and discard the snapshots that still have them. |
| `failing`, `input_limit` | The workspace has 64 inputs, and the next file needs a new one. | Remove [old inputs](#give-up-old-files-by-hand). Old files still go by a [rule](#give-up-old-files-by-a-rule), if there is one. If `files_per_input` is small, a larger one lasts longer. |
| `workspace_denied` when the command starts | The workspace belongs to another user, holds a link or a special file, or has more files than allowed. | `detail` has the reason. |
| `failing`, only `error` in `expired` | Old files could not be removed. New ones are imported as before. | Look at the reason. Nothing is removed while [an input is damaged](DEPLOYMENT.md#when-a-stored-file-is-damaged), so repair it. It is tried again each minute. |
| `failing`, only `decode_error` | The files are imported, but not decoded. | Look at the reason. Damaged results are made again by themselves. If `invalid_projection` stays, they are damaged [again and again](DEPLOYMENT.md#what-needs-no-repair), so check the disk. |
| `failing`, `port_of_two_protocols` as `decode_error` | A port of this recorder has another protocol in the workspace. New files are imported as before, but not decoded as this description says. With `too_many_ports` there would be more than 128. | Correct the description, or the [ports of the workspace](INVESTIGATOR.md#devices-on-other-ports). |
| `failing`, any other | One step failed. The report has the reason. | It tries again, after 2 seconds at first and after a minute at most. A file that ends the program three times is refused. |

### Go on without a file

A file that is missing or refused holds back all later ones until it comes, unless the description has `missing_after`. Nothing sets that by
itself, because a file that is only late could then be left out. It is the number of later files that
must be there before the import goes on. `stopped_by` in the status and the desktop have the command:

```bash
python3 -B -m tools.desktop.recording go-on --capture-root captures \
  --after N -- line4/recorder.json
```

Put a number in the place of `N`. A small one waits less. A large one gives a late file more time, and with a new file each minute 20 are 20
minutes. The number holds for every file that is missing from then on, not only for this one. A running
follower reads it at its next step.

A file that arrives late takes its place if its gap is known and the files after it can
still be matched with it. The files after it are then indexed again. If it cannot,
it is listed under `refused` as `late_member_outside_horizon`. Import it as a
single file with a capture point of its own if you need it.

**A file that was written again.** The workspace keeps what it imported, because saved
evidence names those bytes. The new content is not used. If you need it, import it
separately. Find out why a recorder rewrites finished files: often `sealed` is wrong and
the file was not finished.

**The recorder is faster.** `pending` grows and `oldest_seconds` with it. Nothing is lost
while the files stay in the folder. The follower then takes up to 32 files or 256 MiB at a
time, which costs less for each file. If it does not catch up when the traffic is low, let
the recorder make fewer and larger files, leave out `decode`, or use a faster disk. The recorder
must have room for the files that wait. The follower cannot slow it down.

**A stored file is damaged.** The follower goes on, and `damaged_inputs` in its status names the input.
If it is the one that grows, the next files begin a new input, and connections are cut there. Late files of a damaged
input wait, its files are not decoded, and nothing is removed until it is [repaired](DEPLOYMENT.md#repair-it).
Only if the record of an input that may be of this recorder is damaged does its follower stop
with `input_damaged`, because nobody can tell which files are imported. Restore the workspace from a
[backup](DEPLOYMENT.md#back-up-or-restore-an-offline-investigation) then. Files that are still in the recorder's
folder are imported again from where the backup ended.

**Going back to an earlier version.** Stop the follower and make a backup before an
update. After it, the follower makes a new snapshot with the new programs and tries refused files
once more. To go back, restore that backup with the old programs.

## Make room

[`storage`](INVESTIGATOR.md#see-what-takes-the-space) shows what each kind of data takes. New files stop
before the workspace is full, so that you can still search what is there and save a case. In a
workspace of 1 GiB a quarter stays free, and in a larger one at most 400 MiB. So much stays free on the disk too, and an
import needs at least 128 MiB more. So new files wait if the disk has less than about 550 MB left.

Each file takes about two to three times its size: the copy of the capture and its index. Small
files take more. The recorder may delete a file once it is below `searchable_through`,
unless you want to keep it for your own reasons. The workspace deletes its copies of captures only
if you say so, by hand or by a rule.

### Give up old files by a rule

```json
"files_per_input": 60,
"keep_files": 1440
```

With a new file each minute this keeps at least the last day. The follower never deletes a file in the
folder of the recorder. It removes only what this workspace made from it: its copy, the index and the
decoded results. **If the recorder has deleted the file too, the traffic is gone for good.** Without
`keep_files` nothing goes by itself.

- The rule counts files and not hours, because the clock of a recorder can jump. Files that never came do not count.
- An input goes as a whole, once so many newer files are there. So up to `files_per_input` files
  more than `keep_files` stay. A smaller number frees the space in smaller steps, but connections are cut
  where an input ends. The last input always stays.
- `keep_files` can be at most 32 times `files_per_input`. More is refused. A workspace has room for 64 inputs, and the
  other half is for files that never came, inputs that began early, and other captures. All recorders share the 64. It also has room for only
  [about 10,000 files](#limits).
- New snapshots go on without the input at once. The earlier ones that have it stay for ten minutes
  more, for the people who look at one, and as long as they are being decoded. If a new file has no
  room, they go at once. After that, opening one says `snapshot_discarded`. The workspace remembers the last 1,000 that went.
  Older ones say `snapshot_dependency_missing`.
- A pin, a baseline or another saved result keeps the snapshot that it cites, with all inputs of it, for as long as it is there.
  Saving a case makes a pin. If you release that pin, the case stays and its snapshot can go.
  `still_there` in the status names those inputs in `held_by`. Their space is not freed, so watch it if you save many cases.
- An input of this recorder that somebody removed by hand goes too, once so many newer files are there. The rule never
  removes any other capture. If somebody removed one by hand and only one snapshot still has all of it, this snapshot stays
  with all it has, and `held_by` says `only_here`. That also holds for what the rule of another recorder gave up, if nobody
  follows that one any more. Discard it by hand if nobody needs it. While a snapshot
  is being decoded, `held_by` says `decoding`.
- Files that are older than the rule and still in the folder are not imported again. If the recorder is started again
  with low numbers, the new files are not imported either, and `too_late` names them. [Describe the new run](#a-recorder-that-is-started-again).
- If the notes of the follower are lost and no snapshot has the old inputs any more, `too_late` names the old files too.
- If you raise the number later, what is gone does not come back. What waits to go stays, if the rule would keep it now. The
  same holds if you remove newer inputs by hand. If you take out the rule, let the follower make one more step. Before
  that, what it gave up can still go with the snapshots of another recorder.
- To see beforehand what goes, stop the follower, write the rule and ask for the [status](#read-its-status). `next` in `expired` lists it,
  and nothing is removed.
- If the disk is nearly full, importing and decoding stop, and the snapshots that can go make room by themselves. They
  need almost no room for that.

### Give up old files by hand

See
[free space](INVESTIGATOR.md#free-space-from-old-snapshots). `inputs` in the status
lists the inputs of a recording, the oldest first. Remove the oldest ones and discard the
snapshots that still have them. The follower does not import those files again as long as a
later input is there. Without any it begins with the files in the folder again, and an input that a
snapshot still has comes back as it was. A smaller `files_per_input` gives smaller pieces to
remove.

Pins, also those of cases, and saved results keep the snapshots that they cite.

Decoding in advance keeps about 1.3 KB for each request, and the results of the last eight
snapshots that were decoded or searched, in a store of at most 1 GiB. The oldest make room for new
ones, and when the workspace itself is full the whole store goes first, because it can be
decoded again. If `decode_storage_full` is set, there is no
room for more results and decoding waits. It needs about 420 MB to be free, both of the disk budget and on the disk, so
that it never takes the space of the next import. To stop it, remove `decode` from the description. Searches
then decode what they need.

## Limits

- A connection is cut where one input ends and the next begins. A request at the end of one
  input and its response at the start of the next are not paired.
- An input holds 1,024 files, 65,536 pairs of a connection and a file, and the workspace 64
  inputs. A new input starts by itself when one of the first two is reached. With 64 inputs the import
  stops with `input_limit` until you remove one. A connection has
  one more pair if it ends in a later file without a packet of its own: a closed one ends two minutes after its last
  packet. Most short
  connections so make two pairs, and an input holds about 32,000 of them.
- A file may have 1 GiB. A workspace may have 262,144 files and directories, and one file
  of a recorder takes about 25 of them. That is about 10,000 files.
- Both directions of a line must arrive on one interface. A tap, a small box that copies a line, often gives
  them out on two plugs. If the recorder writes them as two interfaces, as `dumpcap -i eth1 -i eth2`
  does, no request is paired with its reply. Use a tap or a mirror port of a switch that puts both on one
  plug, or let the system join the two into one interface, on Linux for example with a bond. Neither
  was tried with this program.
- A new input also starts when the interfaces of a file differ from those before.
- Only Modbus over TCP, DNP3 over TCP and IEC 104 can be decoded in advance.
- The follower needs a local workspace. A [shared one](SHARED.md) has its own workers.
- It prints file names, counts and reasons, and never the content of packets.

[`pcap-search follow`](ROTATION_REHEARSAL.md#follow-a-growing-directory) is a smaller native command for
one ledger and catalog without a workspace. It expects files called `1.pcap`, `2.pcap` and
so on, and a declaration that somebody else extends.
