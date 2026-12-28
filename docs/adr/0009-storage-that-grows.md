# ADR 0009 — Rows, sessions and states that grow with the recording

Proposed. Nothing of it is built. It says how to build steps 5 and 6 of [ADR 0007](0007-long-recordings.md#order) and
part 6 of [ADR 0008](0008-what-is-certain.md#6-groups-are-only-places-on-the-disk). An independent review found 21 faults in the
first version of this text. This version has the corrections.

Two programs belong to it, and neither changes the product. The rules for who sees which rows are tried by a small model,
`tools/tests/storage_model.py`, in random histories (`tools/tests/test_storage_rules.py`). What is built later is compared with this model.
The numbers come from `scripts/storage_benchmark.py`. See [what was measured](#what-was-measured) and [what was not](#what-was-not-measured).

## Problem

| What | Now |
| --- | --- |
| Decoded rows | One compressed document for each part of a connection, about 800 bytes for a request. 1 GiB in all |
| A page of a search | Goes through all results again, in no order of time. Stops at 4,096 connections or parts and at 16,384 rows |
| What a snapshot sees | A list of all its results, written again for each view |
| Sessions | All in memory, and an index in memory for each snapshot: 2 s for 61,000. More than 65,536 are refused |
| State of the native index | All open connections again after each file, about 400 bytes for each |
| Storage groups | Each cuts all open connections |
| Old data | Whole groups go by a count of files. Nothing says later that they were there |
| Backup | A full copy each time |

## Decision

| Part | Decision |
| --- | --- |
| [1. What a snapshot sees](#1-what-a-snapshot-sees) | Each result and each state of a session says from which step of the recording to which it counts. No lists |
| [2. Rows](#2-rows) | Typed columns in SQLite files that end. The rows of one result lie together |
| [3. Publishing](#3-publishing-reading-and-crashes) | First the rows, then one commit in the catalog |
| [4. Pages](#4-pages-coverage-and-counts) | A walk back in time that stops when the page is full, and says what is not there and why |
| [5. Sessions](#5-sessions) | In the catalog, one transaction for each file |
| [6. States](#6-the-state-after-each-file) | Few stay. Others are made again when needed |
| [7. Groups](#7-storage-groups) | A group goes on from the one before, and can be read without it |
| [8. Keeping and removing](#8-budgets-removal-backup-versions) | One budget for each kind, whole files go, and a record says so |

SQLite does all of this. There is no new program and no new dependency. The workspace must be on a local disk, because the journal of SQLite needs that.

### 1. What a snapshot sees

| Word | Meaning |
| --- | --- |
| **Step** | What one import adds to the [store](0006-rotation-store.md) of a group: a file, a gap for a missing file, or a missing file that came late. A **group** is a store with at most 1,024 files |
| **Session** | A connection, or two addresses that send UDP to each other. Its **state** is what the native index says of it after a step |
| **Part** | A piece of a connection that is decoded at once. The **planner** makes the parts. What a part gives is a **result**: rows, and what could not be decoded |
| **Replay** | How a part was decoded. Its name is a digest of all that goes in: the files up to the last one of the part, the programs, the ports, the packets, and what waited before and came after |
| **Catalog** | A small database that says which sessions and results there are. Each group has its own |
| **Mark** | A number that a catalog gives to each step. It counts up and is never used again, also if the step is given up |
| **Analysis** | A number for the programs that make rows, the profile and the ports |

**A snapshot sees what its analysis has at its mark.** It names its steps already, one for each group. The catalog finds the mark by the SHA-256 of the step,
so nothing is written for a new snapshot. Two snapshots of the same step with other ports have the same mark and another analysis. Without the
analysis, one would show the rows of the other.

Register maps are not in the analysis, and no longer in the name of a replay. They change how a value is shown and not what was decoded. The evidence is made without a map first, which must give the stored digest, and then with it.

A result, and a state, counts from the mark `since` until before the mark `until`. "No end" is written as 2^62.

| What happens | What is written, in one commit |
| --- | --- |
| A step adds packets to a session | A new state. The earlier one ends at the new mark, and so do the results of the session that are not settled, in all analyses |
| A missing file comes as member `k` of the group | Each state and each settled result that was made with member `k` or a later one ends. This is also true for sessions that the file does not touch, because the names of all later replays change. If a session had only the gap, its last state before it counts again |
| A session is decoded for a mark, the newest or an earlier one | Each result counts from the `since` of the state at that mark. If it is not settled, it ends with that state. If it is settled, it ends at the first later mark that brought a missing file at or before the member that settled it. That mark may be there already |
| A replay with that name has a result in this group already | It is not decoded again. The period grows if the two touch or overlap, but never over the mark of a file that came late. Else the result gets a second period |
| The newest snapshots are given up, and the store goes back | Later marks, states, periods and work go. What ended there counts again. What was settled by a member that is gone is not settled any more |
| No kept snapshot sees a period, with its analysis | It goes. The newest states stay |

- **Settled** means that no later file changes the result: the packets that the planner looks at beyond the end of the part are there, and no request in it waits. The
  planner says so for each part, and names the member that settled it. The last part of an open connection is not settled.
- **What waits.** `work` has for an analysis and a state the time before which all rows are there. If nobody looked yet, there is no such row. If a step adds packets, the
  import puts the lowest time of the results that it ended and of the new packets there. So a page can say "this connection waits since 09:12", and everything before is shown.
- So the answer of a snapshot changes in two ways only: "not decoded yet" becomes rows, and rows become ["not here any more"](#when-the-answer-is-not-all-there).

**Example.** Connection `a` sends one request in file 1. File 2 is missing at first. File 3 has only another connection. Then file 2 comes, and also has nothing of `a`.
The test `test_the_example_of_the_decision` goes through this table:

| What happens | Mark | Results of `a`: outcome and marks | What a snapshot says |
| --- | --- | --- | --- |
| File 1 comes and is decoded | 1 | `open` from 1 | At 1: `open` |
| File 2 is missing, so the reply may be in it. File 3 comes | 2, 3 | `open` 1 to 2 | At 2 and 3: `a` waits since its first message |
| File 2 comes. Mark 4 is decoded first | 4 | `open` 1 to 2, `open` from 4 | At 3 still: `a` waits. The name of the replay is the same as at 1, but between them it was wrong |
| Mark 3 is decoded late | | `open` 1 to 2, `unresolved` 2 to 4, `open` from 4 | At 2 and 3: `unresolved`. It was decoded for 3, but its state began at 2 |
| Snapshot 4 is given up | | `open` 1 to 2, `unresolved` from 2 | At 1, 2 and 3 as before |
| The next file comes | 5 | The same | The mark 4 is not used again |
| The file with the rows of `unresolved` is removed | | The same, without rows | At 2 and 3: one message of `a` is not here any more |

**Several groups.** A step belongs to one group, so one commit in one catalog is enough for it.

- The catalog of a new group begins at mark 0 with the connections that are open. Their last results that are not settled are decoded once more for the new group. So no
  catalog names a file of another group, and nothing has to be written in two at once.
- A snapshot that has the next group leaves open connections and results that are not settled out of the earlier one. Each connection is listed by the last group that has it.

### 2. Rows

```
investigation/
  catalog.v1/recordings        the recordings, their groups, the analyses
  catalog.v1/<group>           the marks, sessions, results and files of rows of one group
  rows/<group>/tail            results at the end of what is there
  rows/<group>/<number>        all others. The newest file is written, the others never change
```

`<group>` is the name of the group's store. A file of rows belongs to one group and one analysis. It is closed at 1,000,000 messages, 256 MiB, 65,536 kinds, after one day,
when its group ends, or when another analysis is used.

- **Tail and files.** A result goes to the newest file as soon as the packets beyond its end are there, also if a request in it still waits. If the reply comes later, the catalog ends the result, and the new one goes to
  the newest file. The closed file does not change. Otherwise one request without a reply would keep a part in the tail for as long as the connection lives. So the tail has the last one or two parts of each open connection.
- The files are divided by when results came, not by the times of the packets, because clocks jump. Each knows its lowest and highest time.
- **One message is one row, and lies whole in one result, and a result whole in one file.** If a request and its reply are in different parts, each has its own row (`answered_later`, `asked_earlier`), as today. So no search has to
  join files.

| Table in each file of rows | Columns | Key |
| --- | --- | --- |
| `meta` | Version of the format, group, analysis, `purged` | |
| `results` | Number, name of the replay (`analysis_key`), SHA-256 of the result, identity of the session, part, member that settled it, and a small compressed document: findings, gaps, what was not decoded | Number |
| `kinds` | Number, and as JSON all that many messages have in common | Number, and the JSON is unique |
| `ends` | Number, and as JSON flow, scope, client and server | The same |
| `groups` | Result, relation, kind, ends, count, first and last time, lowest and highest value | Result, relation, kind, ends |
| `exchanges` | The columns below, and `reply` | Result, untimed, time, member, frame, offset |
| `items` | The columns below, `request` and `words` | The same |
| `points` | The columns below, ordinal, point, last point, value, quality, command status, device time, sequence, details, `reply` | The same, and ordinal |
| `texts` | Result, place, field, and what does not fit a column | Result, place, field |

All tables with a key of several columns are `WITHOUT ROWID`, so the rows of a result follow each other on the disk in the order of time. A page of the file has 4,096 bytes. Numbers of results and files go up over the whole
workspace and are never used again: `recordings` gives them out in blocks, in a commit before they are used.

| Column of a row | Meaning |
| --- | --- |
| `untimed`, `time` | 1 and 0 for a message without a time. Else 0 and nanoseconds in 64 bits: of the message itself |
| `member`, `frame`, `offset` | Where its first byte is. With session and role this gives the name of the row, so the name is not stored |
| `kind`, `ends` | What it shares with others |
| `number`, `evidence`, `packet` | Its number in the protocol, its place in the evidence of the result, and its first packet in the session |
| `reply`, `request` | Nanoseconds to the other half. NULL if there is none |
| `words` | The values of one message, two bytes each, the highest first. Bits are packed |

- A **kind** has: role, unit, function, operation, space, ranges of the read and the write, outcome, code of the refusal, association, framing, state and
  reason of the pair. For points: protocol, station, partner, type, kind, operation. If a result has more than 256 kinds, its ranges go to the rows
  instead, as with the [outlines](../search/TRANSACTIONS.md) today.
- `groups` is the outline of today in typed form, and has the same rule: it may leave out only what cannot match.
- `texts` has times outside of 64 bits, values of points that SQLite cannot keep exactly, and the packet of a value if it is
  not the first one of its message. The row then sorts by the nearest number that fits, and shows the exact one.
- **The references to parts of the evidence are not stored.** Today the SHA-256 of these references are most of the bytes of a row. With them a
  request takes 588 bytes, and without them 93. A row says `evidence: {analysis_key, result_sha256, flow, transaction}`. The evidence is found by the name of the replay and must have that SHA-256.
- What a row says must follow from the name of its replay. So what the planner tells a part about later packets must also say whether a request still waits or was left without a reply.
- Register maps are applied when a row is shown, and the filter on a converted value reads rows.

**The rows of a result lie together**, and not all rows in order of time. In order of time they need twice the space with an index for the connections, and 45 % more without it (earlier run). A device with
many short connections is slower to find, and a replaced result is spread over the file. A search through all values would be a little faster. [The numbers](#what-was-measured).

### 3. Publishing, reading and crashes

The catalogs and the files that are written use the write-ahead log of SQLite with `synchronous=FULL`. One process writes, as today. Readers do not
wait for it.

| File | Table | Columns |
| --- | --- | --- |
| `recordings` | `groups` | Recording, first member, store, whether it is listed, not listed or expired |
| | `analyses` | Number, programs, profile, ports |
| | `numbers` | The next free block |
| `<group>` | `marks` | Mark, SHA-256 of the step, last member. For a file that came late, its member |
| | `members` | Number, first and last time, whether it is there, missing or damaged, packets that belong to no session |
| | `sessions`, `states`, `work` | See [sessions](#5-sessions) |
| | `results` | Number, file, analysis, session, first and last packet of the part, name of the replay, SHA-256 of the result, `since`, `until`, settled by, lowest and highest time, count of messages and of what was not decoded. A second period is a second row with the same number |
| | `files` | Number, analysis, state (`tail`, `open`, `closed`, `gone` and why), last result, `purged`, counts, bytes, lowest and highest time, SHA-256 |

**One commit is never spread over two files.** With this kind of log, SQLite can lose one half of such a commit in a crash. That is why marks, results and files are in the
catalog of their group, and `recordings` has only what can be found again from the stores. A catalog has a random number as its identity, so one that was made again is noticed.

| Step | Written | Seen by others |
| --- | --- | --- |
| 1 | The import publishes its step and the snapshot, as today | A snapshot whose step has no mark yet: "files after 1,024 are not listed yet" |
| 2 | One commit in the catalog: mark, member, new sessions and states, the end of states and results, `work` | The list of sessions. What waits |
| 3 | Results go to `tail` or to the open file, one commit in each | Nothing |
| 4 | One commit in the catalog: the new results and `work` | The rows |
| 5 | Results that no kept snapshot sees are removed from the catalog, then from `tail` | Nothing |

**A reader** opens one read transaction in the catalog and keeps it for its page. It looks for the mark first. Without it, it does not use the mark before. Then it opens the files that the catalog names. A result that a file has and
the catalog does not is not there. Before the catalog forgets results of the tail, it counts `purged` up, and the tail gets the same number with the
deletion. If a reader finds a higher number in the tail than in its catalog, or a file is gone, it begins again once. If that does not help, it reports the file, and the results in it count as gone.

**A file is closed** in this order: `VACUUM INTO` a new name, sync the file, take its SHA-256, rename it, sync the folder, and one commit in the catalog that names it. The old file goes afterwards. Closing it
in its place does not work: as soon as anybody has it open, SQLite says "database is locked". For a moment both are there, so 256 MiB must be free.

| Killed | What is left | Then |
| --- | --- | --- |
| After 1 | A step without a mark | The catalog reads the steps that it lacks from the native index |
| After 3 | Results with numbers above `last result` of their file | They are deleted before the next round of decoding. Also if nothing was killed, but the disk was full and step 4 failed |
| In 4 | SQLite takes it back | As after 3 |
| After the catalog in 5 | Results in the tail that nobody sees | They are deleted |
| While a file is closed | A file that the catalog does not name | It is deleted, and the closing begins again |
| While old files go | The same | They are deleted |

The catalog and the rows are never evidence. A lost or damaged catalog is made again: sessions from the native index, and results from the table `results` in each
file, which names the replay that it holds. A closed file cannot know when its results ended. So a snapshot is planned again, without decoding, and each part whose replay a file has is taken from there.
The new catalog need not equal the lost one, but each answer is the same or says "not decoded". A damaged file of rows is deleted, and its results wait to be decoded again.
`verify-workspace` compares each closed file with its SHA-256.

### 4. Pages, coverage and counts

**Order.** Newest first is: time, member, frame, offset, each from the highest, then the values of one message from the first. If two recordings have equal times, their number
decides. Oldest first is the reverse, but the values of a message keep their order. Messages without a time come last in both, by member, frame and offset.

**Walk.** One heap has files, results and rows. A file waits in it with its highest time, a result too, and a row with its own. The highest one is taken:

1. A file is opened. Its `groups` are compared with the filter by the rules for outlines (`predicate.compile_options`), with their ends. Results that this and the times of the filter leave go into the heap.
   The answer for a closed file is kept in memory for the next page.
2. A result gives its next rows by its key, first 4, then more. Rows whose bytes cannot match are left out by SQLite, for example if a value is asked for that is not in `words`.
3. A row is decided by `predicate.compile_query`, the only judge, and goes to the page.

The walk ends with 100 rows, or after one second. Then it has fewer rows, and the page says how far it came: "Looked back to 09:12. Go
on". It never says that there is nothing before the last file was looked at. A page takes at least one thing from the heap, whatever the time, so that it never ends where it began.

**Cursor.** It names the version, the snapshot, the SHA-256 of the filter with maps and relation, and the order. It also has four things about the walk:

- The **place**: the highest key that is still in the heap. It is not the last row that was shown. So a page that found nothing also comes further.
- The **highest number of a result** when the walk began.
- Whether **anything was missing** at the first page.
- The **identities of the catalogs**. If one was made again, the walk begins again.

Rows can arrive behind the place while a person goes from page to page. The last page says "complete" only if nothing was missing at the first page and at the last one, and no result of this snapshot has a higher
number than when the walk began. Otherwise it says how many came since, and offers to start again. A cursor fits only the same question. For any other, the answer is `restart_query` as today.

**A page checks only the mark.** Today each page looks at every index file of the snapshot. That takes 0.19 ms for each recorder file: 22 ms for 120, and about 2 s for 10,000 (calculated). Later these files are checked when evidence is opened, and by `verify-workspace`.

#### When the answer is not all there

A page shows the rows that it has, and at their place in the order of time a line for what is not there. It never leaves a time out without such a line. Each line comes from the catalog,
and reads no rows:

| The page says | Why | What a person can do |
| --- | --- | --- |
| Looked back to 09:12 | The second is over | Go on |
| 12 connections wait to be decoded, the first since 09:12 | `work` | Nothing. The newest are decoded first, in the background. Or have this time decoded now |
| 40,000 messages from 08:00 to 08:40 are not here any more | Their file of rows was the oldest, and went for space. The catalog keeps each result without its rows: connection, times, count | "Decode again" for a time. It says how much this is, and refuses more than fits. The rows get a new number and lie in the newest file, so they are the last to go again |
| 300 messages are lost with a damaged file, or were not in the backup | The same, with another reason | Nothing. They are decoded again in the background |
| 2 connections could not be decoded | `failed`, with the reason | As today |
| Files after 09:30 are not listed yet. What waited for a reply then is not decided | No mark for this step | Nothing, it is short. If the catalog went for space: "List again" |
| Nothing was recorded from 09:02 to 09:05. File 17 is missing | `members` | Import the file, if there is one |
| Everything before Monday 10:00 was removed by a rule | The [record of the removal](#8-budgets-removal-backup-versions) | Restore a backup in another folder |
| 210 packets belong to no connection. 3 connections have no sign of this protocol | `members`, `sessions` | See the list, as today |
| For 5 rows the filter has no answer | `unknown_predicate`, as today | See the rows |

**The background never removes newer rows for older ones.** If the budget for rows is full, it stops at what is older than they are, and marks it as not here any more. Otherwise old and new rows would push each other out for ever, also after a catalog was made again and does not know what went.

If the filter names a device or a time, only what can match counts. An answer with any of these lines is not called complete.

**Counts** are an operation of their own, `count-transactions`. If the groups decide the filter, it adds up their numbers and is exact: 31 ms for 1,000,000 requests, and 117 ms for 100,000 in 5,000 results.
Until it ends, the page shows "100 shown, more exist". It never shows an estimate. Exact counts for other filters can come later.

### 5. Sessions

| Table | Columns | Indexes |
| --- | --- | --- |
| `sessions` | Number, identity, transport, address and port of both sides, scope, first time, application | Identity, first time, each side, application |
| `states` | Session, `since`, `until`, last time, packets, bytes, signs of TCP, ended, member and line in the native index, SHA-256 of that member's receipt | Session and `since`. Last time for the current ones. `until` for the others |
| `work` | Analysis, session, `since` of the state, time before which all rows are there, reason | Analysis and that time, for those that wait |

- A file adds its changed sessions in one transaction. All other sessions are not touched.
- A line in the native index is only right for its own receipt. A reader compares the identity that it finds there.
- Addresses are stored as bytes, so `10.0.0.10` comes after `10.0.0.9`. Today they are sorted as text.
- The newest page reads the current states by last time. An older snapshot also reads the states that ended after it. These are few, because states that no kept snapshot sees are removed
  with the next file.
- The list can be sorted by 13 columns today. Those without an index read all sessions of the snapshot.
- What is not in a column is read from the native index by member and line.

| 1,000 sessions that go on and 60 new ones in each file | 10 files | 100 files | 1,000 files |
| --- | --- | --- | --- |
| Sessions | 1,600 | 7,000 | 61,000 |
| Add one file | 33 ms (21 to 50) | 50 ms (32 to 74) | 66 ms (55 to 135) |
| Store one result for each session that waits | 15 ms (9.1 to 19) | 16 ms (11 to 25) | 28 ms (22 to 50) |
| Newest page of 100 | 0.2 ms (0.2 to 0.9) | 0.3 ms (0.2 to 1.6) | 0.2 ms (0.2 to 7.7) |
| The same for the snapshot before | 0.9 ms (0.9 to 1.3) | 1.3 ms (1.0 to 3.0) | 0.7 ms (0.6 to 1.2) |
| The same in the order of packets, without an index | 0.3 ms (0.3 to 0.5) | 1.0 ms (0.9 to 1.4) | 7.4 ms (6.0 to 8.9) |
| Newest page of one application | 0.3 ms (0.3 to 0.5) | 1.2 ms (1.2 to 2.3) | 10 ms (7.8 to 10) |
| How many wait | 0.7 ms (0.6 to 0.9) | 2.8 ms (2.7 to 3.9) | 18 ms (17 to 23) |
| Size, with two snapshots | 1.4 MB | 4.2 MB | 33 MB |
| Size, with a snapshot of each file | 3.1 MB | 29 MB | 307 MB |
| Oldest snapshot then | 1.9 ms (1.7 to 2.3) | 90 ms (84 to 105) | 1.1 s (1.0 to 1.2) |
| Today: index in memory for one snapshot | 68 ms (68 to 69) | 370 ms (360 to 400) | 2.0 s (2.0 to 2.1) |

The size includes a row in `results` and one in `work` for each session. A new file takes about twice as long with 1,000 files before it as with 10. Why was not looked into.

### 6. The state after each file

The native index saves all open connections after each file (`checkpoint.bin`), to go on with the next one:

| Open connections | One state | One more file | All states of 1,440 files, a day | Kept as below |
| --- | --- | --- | --- | --- |
| 100 | 40 KB | 0.2 s | 57 MB | 1 MB |
| 1,000 | 388 KB | 0.3 s | 559 MB | 10 MB |
| 16,384 | 6.3 MB | 1.1 s | 9.1 GB | 170 MB |

A state has about 390 bytes for each open connection, however many files came before (measured up to 1,000), and also for one that is silent.

**Decision.** These states stay: the two newest, that of each 64th member, the first and the last one of a group, and the one before each gap. The others are removed after the next file is published.

**A state is no dependency of a snapshot any more.** It may be absent. If it is there, it must have the SHA-256 that the receipt of its member has. No step says that it was removed, because a snapshot reads only the steps up to its own and
would not find that. The format of the steps does not change. `verify-workspace` knows which states must be there.

| Who | Needs | Then |
| --- | --- | --- |
| The next file | The newest | It is there |
| A search, a snapshot or a pin | None | `resolve` and `resolve_with_ranges` must no longer read the state of the member that they open. They do today |
| `verify-chain` | None. It makes all of them again from the first file | It compares the SHA-256, also of those that are gone |
| A file that comes late | The state before its gap. Only a gap that was declared can be filled | It is there |
| A program from before this change | All | It refuses the snapshot with `snapshot_dependency_missing`. `restore-states` makes them again, from the nearest one before, over at most 63 files |

If the captures are damaged, a removed state cannot be made again. But then what needs it cannot be made either.

**Compared:**

| Way | 16,384 open connections, 1,440 files | What it costs |
| --- | --- | --- |
| All, as today | 9.1 GB | The space |
| All, compressed (zlib, level 1) | 0.8 GB | A compressor in the native programs, which have no dependencies |
| Every 64th whole, and the changes between | 0.7 GB if all connections have traffic, 0.2 GB if one of 100 has | A second format. One damaged change loses all after it |
| Only the newest | 6 MB | A late file makes the whole group again: up to 1,023 files, about 13 minutes |
| **Few, as above** | 170 MB, and 6 MB for each gap | `restore-states` for an earlier program: 47 seconds for 63 states, or 10 with 1,000 connections |

The example is regular, so real states compress less well. The decision does not depend on it.

### 7. Storage groups

The declaration of a group that goes on is `pcap-evidence.capture-chain.v2`. Its header has two more fields:

```json
{"capture_point": "...", "epoch": "...", "interfaces": [],
 "first_member": 1025,
 "predecessor": {"header_sha256": "...", "member": 1024, "receipt_sha256": "...", "checkpoint_sha256": "..."}}
```

- **Epoch, numbers of members and identities go on.** An identity has capture point, epoch, birth member, source, frame and scope. None of them names the group.
- A group goes on only if the epoch and the interfaces are the same and the member before is there. A declared gap at the border is a member as in a group. Another run of the recorder begins anew.
- The group before is closed with a last step, and takes no more files. One group has at most one successor.

**Every border of groups is a border of parts, and a group is read without the one before it.** Without this rule a part has no limit in files: with one request in each file, a test had one part over 120 files, because
parts end only by packets and bytes. And today the planner reads a connection from its first file to open any row, so nothing could be opened once the first group is gone.

The new store therefore has all that waits at its border, in `ledger/start`:

| What | For |
| --- | --- |
| The last state of the group before, by the SHA-256 in the header | The native index |
| For each open connection and analysis: the next sequence numbers, the requests that wait, and the bytes of a message that has begun, each with its place | The planner |

- **A replay and its check read the captures of one group.** Its name has the SHA-256 of the start that it used.
- If a request is in one group and its reply in the next, there are two rows, `answered_later` and `asked_earlier`, as at any border of parts. The first one names the place of the reply.
- A message that crosses the border is a row of the group in which it ends.
- What waits depends on the ports and the programs. So the planner's part of the start is made for each analysis that is used, as long as the group before is there. When that group is removed, the
  starts of the analyses that kept snapshots have are written first, and the record of the removal has their SHA-256. For any other analysis the first part says "not known what waited", as after a gap.
- As long as the group before is there, `verify-workspace` makes the start again and compares it. Afterwards it is known only by its SHA-256, and the evidence says so.

What assumes today that members begin at 1:

| Where | Today | Then |
| --- | --- | --- |
| `declaration.rs` | `sequence` is the place in the list plus one | Plus `first_member` |
| `chain/cursor.rs` | The first page begins at 1. A page has 64 members | At `first_member`. Pages keep their borders at multiples of 64 |
| `ledger/checkpoint.rs` | A birth is not after its member | The same. Births before `first_member` are allowed already |
| `rotation.key`, `rotation.place` | Capture point and epoch | And `first_member` if it is not 1. Stores of today keep their names |
| `rotation.expand`, `snapshots._receipts` | Rows 1 to the count | From `first_member` |
| `snapshots.build` | One input for each capture point and epoch | One for each `first_member`. The ranges of one epoch must be linked and may not overlap |
| `basis._Chain` | Looks for the earlier states of a session in the same chain | Begins with the sessions of `ledger/start` |
| `recorder.epoch`, `follow._inputs` | The epoch is made from the first file of each group, and checked against it | It comes from the header. The first file is checked in the first group only |
| `job_key`, `follow._group` | Members up to 1,024 in one input | A part names its members, all in one group |

`pcap-session` still opens one chain and one folder of captures. `MAX_MEMBERS` of the native index (16,384) counts the members of one group, and `u32` holds their numbers.

**A loss.** Today a file that comes late for an earlier group is taken in. For a group that has a successor it is refused with `late_member_outside_horizon`, because all later groups would have to be made again. A person can import it as a capture of its own.

**Two limits on groups change with this step.** A group no longer ends after 65,536 pairs of a connection and a file, which 1,000 busy connections reach in about an hour. And a workspace may have more than 64 groups.

### 8. Budgets, removal, backup, versions

| Kind | Budget unless set | At the limit |
| --- | --- | --- |
| Captures and native index | The workspace less all others | The rule removes whole groups. Without a rule, the import stops and says so, as today |
| Catalogs | 256 MiB in all | The one of the oldest group goes, and its times say "not listed". If only the newest is left, it takes no more files, and later ones say the same |
| Rows | 1 GiB, as today | The oldest closed files go |
| Tails | They count as rows | Decoding waits, and says so |
| Plans, evidence that can be made again | As today | As today |

**Only captures and their index can stop a recording.** What can be made again never does.

**A rule** has any of: at most so many days, bytes or files. The oldest groups go until all hold. Days count from the last packet of a group to the last one of the recording, so a wrong clock of this computer
removes nothing. The newest group stays.

**A case or a pin holds only the groups that have packets which it cites**, with the reply if that is in the next group. It does not hold its whole snapshot, as today, or one old case would stop every rule and then the import. The
snapshot still opens, and says `expired` for its other groups. Groups between two that stay can go, because each has its own start. A saved result that names only the snapshot, as a topology, holds no group. If nobody can tell what a case or pin of today cites, it holds all groups, as now. A **hold** is a pin on a time range with a reason. Only a person removes it.

`expire --preview` gives the list: groups, times, bytes, what holds the others. `expire` takes the SHA-256 of that preview and refuses if it no longer fits. The recorder's own files are never touched.

**What was removed** is a document like the record of [names](0006-rotation-store.md#one-name-one-content), and the manifest cites it by its SHA-256: recording, first and last member, first and last time, count of files and sessions, header, last receipt, the starts that were kept,
the rule and when. It has about 400 bytes for each group. Then the catalog of the group goes, then its files of rows, then its store. A kill between them leaves only files that nobody names. Connections that began there stay in the list of the next group.

**Backup** to a folder:

```
objects/<first two digits>/<SHA-256>   each file once
backups/<number>.json                  path, size and SHA-256 of each file, and the SHA-256 of the backup before
```

- It holds the lock of the workspace, as today, so nothing is written meanwhile. Only the first backup is long.
- Captures, native index, steps, closed files of rows, cases and records never change under their name. Only those that `objects` lacks are copied. Catalogs are copied with the backup function of
  SQLite. The tail, the open file, plans and evidence that can be made again stay out.
- Each object is written under another name, compared with its SHA-256, synced and renamed. `current` is read last. `backups/<number>.json` comes after all others. Without it there is no backup.
- `backup --check` reads all objects of one backup again. A backup skips an object that is there with the right size, so only this finds a disk that lost bytes.
- **Restoring** goes to a new folder. Each file is compared while it is copied. The catalogs then mark the files of rows that are not there as gone, with the reason `not in the backup`. `current` comes last, and the folder gets its name when all is there, else it is removed. It never writes into a workspace.

**Pack files.** A workspace may have 262,144 files and directories, and a recorder file takes 19 to 24: about 10,000 of them, a week with one a minute. That is too few for a recording that does not end. So 64 closed members are put together in one file with an index. Then a recorder file
takes about 1.4, and the limit is near four months (calculated). All native programs that open a member must read both forms, so this is a step of its own, and a late one. In the same step the lines of a session after its first leave out what does not change
(addresses, scope), about 40 % of them (calculated from one line).

**Versions.** Each file says its format and version. A program that does not know one names it, and changes nothing:

| Format | Today | Then | An earlier program |
| --- | --- | --- | --- |
| Rows | `search.v1` | `catalog.v1/`, `rows/` | Goes on with its own `search.v1`, or makes it again. Both can lie side by side |
| Native index | All states | Few | Refuses the snapshot until `restore-states` has run |
| Declaration, input | `capture-chain.v1` | `v2`, only for a group that goes on | Refuses the snapshot by name |
| Manifest | Without `expired` | With it | The same |
| Page of a search | `search-result` of today | Next version: `evidence` instead of the single references, then what is not there, no total | |
| Backup | A full copy | `backup.v1` | Does not read it. A restored workspace is a normal one |

## Invariants

| What always holds | Test that shows it |
| --- | --- |
| **A snapshot shows only rows that are true for it, each once, and gives a reason for each other one** | The model: 400 random histories in each run of the tests, 20,000 were tried once, with files, gaps, late files, other ports, discarded snapshots, late decoding, removed rows and lost catalogs. Then the same histories against the product, compared with the model after each step |
| A walk that says "complete" showed every row | The same. A page is read between any two events |
| Each rule of part 1 is needed | The model without it shows a wrong row, a row twice, or a row that is missing without a word |
| The same rows as from the documents, for every fixture and random connections, filters and orders | Both stores get the same results. All pages together equal the sorted list of today |
| `groups` and `words` leave out only what cannot match | The same search with and without them |
| After a kill at each step, a start gives the state before or after it | Kill at each commit, rename, sync and unlink, and fill the disk there. Compare all answers with an undisturbed workspace |
| A catalog made again gives the same answers, or "not decoded" | Delete it after each file |
| A state that was made again has the SHA-256 of its receipt | Remove each state. Fill each gap |
| Divided into groups at any file, or not at all: the same identities and the same messages. The outcomes too, but a pair over a border is two rows | All borders of a small rotation, with a request on one side and its reply on the other, and a message over the border |
| Each row opens when all groups but its own are gone, except a pair over the border | Remove each other group, open each row |
| Removal takes nothing that a case, pin or hold cites | Random rules and pins. Open each of them afterwards |
| A restored workspace gives the same answers, or "not decoded". A damaged object gives none | Flip a byte in each object |

The model does not have: crashes, filters, a time limit for a page, register maps, and what the planner needs at the start of a group. These have only the tests that are named here.

## Order

Each step is a change of its own that can be reviewed at once. No step removes a store before the next one answers every question that it answered.

| Step | Done when | Way back, and what happens to workspaces, cases and pins |
| --- | --- | --- |
| 1. Few states | `resolve` reads no state. The invariant on states holds | `restore-states`. Only new files are affected until `thin-states` is called. Cases and pins need no states |
| 2. Catalog of sessions | The list, its filters, 13 orders and pages are the same as today, also for older snapshots, with 200,000 sessions. A new file takes at most about twice as long with 1,000 files as with 10 | Delete `catalog.v1`. It is made from the native index at the first start |
| 3. Rows name their evidence | Rows are still documents, but have `evidence` instead of each reference. Opening a row, cases and pins work as before | Rows are decoded again, as after each change of the format. Cases keep their own copy of the evidence |
| 4. The typed format | Writer and reader for all relations, with points and findings. The tests compare it with the documents. The product does not use it | Nothing to undo |
| 5. Publishing | Tail, closing, `work`, periods, full disk and kills. The histories of the model with one group run against it. The product does not use it | Nothing to undo |
| 6. The switch | Everything that [reads `search.v1`](#who-reads-searchv1-today) asks the typed rows by the same calls, and gives the same answers. Rows that went for space say so. The product no longer writes `search.v1` | An earlier program goes on with `search.v1`. It stays until rows of the newest snapshot are all there, then it goes. Rows are taken over from it or decoded again |
| 7. Pages | Walk and cursor as above. The limits of 4,096, 16,384 and 65,536 are gone from a search | A cursor of today ends with `restart_query` |
| 8. What is not there, and counts | Each line of [the table](#when-the-answer-is-not-all-there) has a test | None |
| 9. Groups: the native format | A chain that goes on, with its start. The invariant on groups holds in the native programs | Nothing uses it yet |
| 10. Groups: the readers | Snapshots, sessions, planner and replays of linked groups. Each row opens without the group before. The histories with several groups run too | The same |
| 11. Groups: the recorder | New groups go on. One recorder with two groups shows each connection once | `groups=separate` for new groups. Groups that are there stay divided, and so do snapshots, cases and pins of them |
| 12. Rules and `expired` | The invariant on removal holds. A preview is equal to what goes | Off unless set. A rule that counts files stays as it is. What was removed comes back only from a backup |
| 13. Backup that adds | A second backup of an unchanged workspace copies only catalogs and records | The full copy stays |
| 14. Pack files | All programs read both forms | New files only, until a command packs the others |

- Steps 1 and 2 do not depend on each other. Step 11 comes after silence no longer ends a connection ([ADR 0008](0008-what-is-certain.md#order)). A rule by days (12) is of use for long connections only after it.
- Two stores are written at once only in tests. In the product, dense traffic leaves no time for it.
- Later, if somebody needs it: exact counts for each filter, removing old backups, and a summary for each file of rows.
- **A migration can stop at any point.** Rows and sessions are built beside what is there, one round for each commit, and continue after a start.

### Who reads `search.v1` today

| Reader | What it asks |
| --- | --- |
| `semantic_search`, `question` | Rows by a filter, and which units were given up |
| `decoding` | Which parts are there, which waited. It writes the results |
| `follow` | How many results went for space |
| `quality`, `quality_replay`, `topology_graph` | Findings |
| `baseline_inputs`, `timeline_service`, `interop_export` | Rows of a time, and what was not decoded |
| `replay`, `integrity` (`verify-workspace`) | One result by its name with source, findings and outline, and some of all, to compare them with a new replay |
| `workspace`, `usage`, `backup` | Which names are in use, its size, and that it stays out of a backup |
| `scripts/bench_outlines.py` | Outlines |

## What was measured

One computer with 32 logical processors, 62 GB of memory and an NVMe disk, Python 3.14.4, SQLite 3.46.1. **Other work ran on it all
the time** (load 28 to 42, in the earlier run up to 93). So each value is the middle one, with the lowest and highest where it matters. The rows are copies of real ones from a small capture, with other numbers:
200 connections, 500 requests a second, reads of 10, 2, 1 and 1 registers, 2 % writes, some refused or without a reply, 600 requests in each result. The files are closed after a tenth of the requests, or at the next commit of 50 results.
"First" is a new process after the files were dropped from memory (3 tries), "again" the same question in the same process (9 tries). "Again" may use what is in memory by then: which results of each file can match.
The documents are those of today without the limits of a real search, which stops earlier and says that it is incomplete. All layouts had to give the same rows, and did.

|  | Documents, as today, 100,000 requests | One file, by time, 1,000,000 | One file, by result, 1,000,000 | **Files, by result**, 1,000,000 | The same, a tenth replaced |
| --- | --- | --- | --- | --- | --- |
| Write 1,000 requests | 80 ms (78 to 91) | 32 ms (22 to 48) | 17 ms (15 to 22) | 16 ms (13 to 20) | 20 ms (15 to 24) |
| Bytes for a request | 795 | 187 | 94 | 95 | 118 |
| Remove the oldest tenth | 82 ms, gives back 0 % | 730 ms, gives back 0 % | 122 ms, gives back 0 % | 16 ms, gives back 12 % | 18 ms, gives back 20 % |
| Most memory for a question | 72 MiB | 7 MiB | 12 MiB | 30 MiB | 33 MiB |
| Newest 100 messages, again | 4.6 s (4.0 to 5.3) | 1.5 ms (1.4 to 1.9) | 2.8 ms (2.5 to 3.7) | 1.8 ms (1.6 to 2.3) | 2.1 ms (1.9 to 2.4) |
| One of 200 devices, again | 52 ms (48 to 62) | 0.9 ms (0.8 to 1.1) | 0.9 ms (0.9 to 1.4) | 0.8 ms (0.6 to 1.0) | 0.9 ms (0.8 to 1.0) |
| One value that is there once, again | 55 ms (52 to 62) | 8.8 ms (8.1 to 10) | 0.1 ms (0.1 to 0.2) | 0.1 ms (0.1 to 0.2) | 0.1 ms (0.1 to 0.3) |
| One value that every file can have, again | 3.8 s (2.8 to 5.1) | 70 ms (63 to 84) | 106 ms (70 to 117) | 82 ms (75 to 114) | 101 ms (90 to 118) |
| A range of two such values, again | 4.0 s (3.0 to 4.6) | 1.7 s (1.6 to 2.0) | 2.0 s (1.8 to 2.4) | 2.0 s (1.8 to 2.3) | 2.1 s (2.0 to 2.4) |
| Page 100 of all messages, again | 4.1 s (3.5 to 4.8) | 1.3 ms (0.9 to 1.8) | 4.7 ms (4.0 to 5.6) | 3.5 ms (2.1 to 4.1) | 2.5 ms (2.1 to 3.2) |

In the last column every tenth result has an end, and a later mark sees another one in its place, in a file that is still written while others read it. This costs a page nothing that can be seen. The additional space is that of these results, and of the journal of the open file.

| Files, by result | 100,000 requests | 1,000,000 | 100,000 in results of 20 | 100,000 reads of 125 registers, in results of 50 | 5,000,000, earlier run |
| --- | --- | --- | --- | --- | --- |
| Write 1,000 requests | 29 ms | 16 ms | 35 ms | 86 ms | 19 ms |
| Bytes for a request | 93 | 95 | 143 | 373 | 108 |
| Remove the oldest files | 31 ms, gives back 24 % | 16 ms, gives back 12 % | 21 ms, gives back 8 % | 10 ms, gives back 9 % | 58 ms, gives back 10 % |
| Most memory for a question | 14 MiB | 30 MiB | 17 MiB | 28 MiB | 33 MiB |
| Newest 100 messages, first, again | 34 ms, 2.1 ms | 23 ms, 1.8 ms | 27 ms, 2.1 ms | 52 ms, 2.3 ms | 264 ms, 2.0 ms |
| One of 200 devices, first, again | 32 ms, 1.1 ms | 20 ms, 0.8 ms | 41 ms, 0.8 ms | 31 ms, 0.8 ms | 208 ms, 0.7 ms |
| Nothing matches, first, again | 19 ms, 0 ms | 18 ms, 0 ms | 25 ms, 0 ms | 22 ms, 0 ms | 56 ms, 0 ms |
| One value that every file can have, first, again | 137 ms, 10 ms | 462 ms, 82 ms | 217 ms, 26 ms | 507 ms, 59 ms | 7.6 s, 411 ms |
| A range of two such values, first, again | 478 ms, 205 ms | 2.9 s, 2.0 s | 524 ms, 220 ms | 3.3 s, 2.4 s | 15 s, 6.4 s |
| Page 100 of all messages, first, again | 61 ms, 3.6 ms | 28 ms, 3.5 ms | 29 ms, 3.7 ms | 20 ms, 1.1 ms | not comparable, 3.3 ms |
| Count all messages | 7.7 ms | 31 ms | 117 ms | 47 ms | 1.1 s |

With results of 20 and 50 requests, each result is a connection of its own. As documents, reads of 125 registers take 3,042 bytes each (10,000 requests). The earlier run is that of the first version of this text. Its files were closed in another way and are a little larger, and it had searched 99 pages before it measured "first" for page 100.

**Against the targets:**

| Target | Result |
| --- | --- |
| First page of sessions at most 1 s | Met by the catalog in every order that was tried: at most 10 ms with 61,000 sessions. Only an old snapshot among 1,000 kept ones took 1.1 s. Today's page also checks all files of the snapshot. Without the change in [part 4](#4-pages-coverage-and-counts), this alone passes a second at about 5,000 files (calculated) |
| Evidence at most 2 s | Not changed by this decision. [STATUS](../STATUS.md) has the numbers |
| Repeated search at most 3 s | Met by all questions but one: a range of values that every result can have. It reads all messages with this register, and took 2.0 s for 1,000,000 requests, and in an earlier run 6 s for 5,000,000. For reads of 125 registers it already takes 2.4 s for 100,000. Asked first after a start it takes 2.9 s for 1,000,000. That is why a page ends after one second and says how far it looked |
| A closed file searchable within one rotation, decoded within two | The catalog adds less than 0.2 s, and rows a few seconds, to what import and decoding take today. The whole way was not measured |

**The last part of an open connection** is replaced after each file. With 200 connections and 60 new
requests of each in a file, that takes 114 ms for 1,000 new requests on average, until a part is full at 600. Rows that are written once take about 16 ms.
At 500 requests a second and one file a minute this is 3.4 s for each file.

## Limits that remain

| Limit | Number | What a person sees |
| --- | --- | --- |
| Rows of all recordings | 1 GiB unless set. About 11,000,000 requests of this mixture, 6 hours at 500 a second. The documents of the same rows would be 45 minutes. Reads of 125 registers: 2,900,000 | "Not here any more", and a button to decode a time again |
| A page | 100 rows or one second | Fewer rows, "Looked back to 09:12" and "Go on" |
| Catalogs | 256 MiB: about 500,000 sessions with one result each and two snapshots (calculated). Each further kept snapshot adds the sessions that changed since | "Not listed" for the oldest times. The recording goes on |
| Files and directories of a workspace | 262,144: a week with one file a minute, until step 14 | The limit by name, as today. A rule by files keeps below it |
| Sessions in the native index | 1.4 KB for each connection with traffic in a file: 2 GB a day for 1,000 connections and one file a minute. For slow polling that is up to 8 times the captures | It counts as native index in `storage`, and goes with its group |
| Topology, quality, baselines, timelines and exports of all sessions | 65,536 sessions, until each reads the catalog | The refusal of today, and only there |
| Open connections | 16,384 silent ones after ADR 0008. A state may have 256 MiB | As in ADR 0008 |
| A file that comes late | Only for a gap that was declared in the newest group | The refusal, and that it can be imported by itself |
| Another analysis after the group before was removed | The first part of each open connection does not know what waited | The row says so |
| Times | 64 bits, the years 1677 to 2262 | Rows outside come first or last. The exact time is shown |

## What was not measured

- The sketch is not a product: one process, no HTTP, no rows of points, no register maps, and no writer beside the reader.
- Kill tests and a full disk. The order of the commits is a design. Only single facts were tried: that a file cannot be closed in its place while it is open elsewhere, and that `VACUUM INTO` can.
- The model shows that the rules fit together. It does not show that a program follows them, or how fast it is.
- Real traffic. The values and the sequence numbers are regular, so compression looks better than it will be. The size of typed rows does not depend on it, because they are not compressed.
- A slow disk. "First" is a new process, after the files were dropped from memory.
- **DuckDB with Parquet, the other choice of ADR 0007.** It is not installed here, it would be a new dependency, and nothing may be downloaded for this. So SQLite is enough for what was measured, but the comparison is open.
- 5,000,000 requests, and the states of [part 6](#6-the-state-after-each-file), were not measured again for this version. An independent run gave the same sizes of states for 100 and 1,000 connections. 16,384 were tried over 10 files only.
- Groups that go on, the planner's start of a group, pack files, backup, removal by a rule, and bringing rows back. Their cost is estimated from the parts.
- Files of rows of 1,000,000 messages each. The tests closed them at a tenth of all.

## Alternatives

- **Larger limits for the documents.** A page would still go through all of them: 4.6 s for 100,000 requests, and in an earlier run 55 s for 1,000,000.
- **One file for all rows.** Once it is in memory it is as fast. But to remove the oldest tenth takes 122 ms instead of 16 ms, and gives no space back until the whole file is packed again.
- **Rows in order of time.** A search through all values is faster, 1.7 s instead of 2.0 s. The rows of one connection are found as fast, if there is an index for it. But all rows then need 96 % more space, writing takes longer, a device with many short
  connections takes 48 ms instead of 0.8 ms, and a replaced result is spread over the file. See [above](#2-rows).
- **A list of results for each snapshot**, as now. It gives the reader the same, but the whole list is written again with each file.
- **A single catalog for all groups.** Then the whole catalog would have a limit, and data that can be made again would stop the recording there. What is thrown away together lies in one file now.
- **Marks that go on over all groups.** Nothing needs their order, and each step would need two commits.
- **Removed rows wait to be decoded again.** Then the background would bring back the oldest rows, and push out newer ones for them.
- **Rows with the references.** They would take six times the space, for digests that are only used once a row is opened.
- **A group that reads the one before it** for what waits at its border. Then no group could go before the ones after it, and a case would hold them all.
- **Only the changes between states.** See [above](#6-the-state-after-each-file).
- **One group without an end.** What one index can be checked and removed in is a group.
