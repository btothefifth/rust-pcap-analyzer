# ADR 0009 — Rows, sessions and states that grow with the recording

Proposed. Nothing of it is built. It says how to build steps 5 and 6 of [ADR 0007](0007-long-recordings.md#order) and
part 6 of [ADR 0008](0008-what-is-certain.md#6-groups-are-only-places-on-the-disk). The numbers come from
`scripts/storage_benchmark.py`, which has a sketch of the new layout and changes nothing in the product. See
[what was measured](#what-was-measured) and [what was not](#what-was-not-measured).

## Problem

| What | Now |
| --- | --- |
| Decoded rows | One compressed document for each part of a connection, about 800 bytes for a request. 1 GiB in all |
| A page of a search | Goes through all results again, in no order of time. Stops at 4,096 connections or parts and at 16,384 rows |
| What a snapshot sees | A list of all its results, written again for each view |
| Sessions | All in memory, and an index in memory for each snapshot: 2.1 s for 61,000. More than 65,536 are refused |
| State of the native index | All open connections again after each file, about 400 bytes for each |
| Storage groups | Each cuts all open connections |
| Old data | Whole groups go by a count of files. Nothing says later that they were there |
| Backup | A full copy each time |

## Decision

| Part | Decision |
| --- | --- |
| [1. What a snapshot sees](#1-what-a-snapshot-sees) | Each result and each state of a session says from which mark of the recording to which it counts. No lists |
| [2. Rows](#2-rows) | Typed columns in SQLite files that end. The rows of one result lie together |
| [3. Publishing](#3-publishing-reading-and-crashes) | First the rows, then one commit in the catalog |
| [4. Pages](#4-pages-coverage-and-counts) | A walk back in time that stops when the page is full. Counts are another question |
| [5. Sessions](#5-sessions) | In the catalog, one transaction for each file |
| [6. States](#6-the-state-after-each-file) | The two newest, every 64th and the first of a group stay. Others are made again when needed |
| [7. Groups](#7-storage-groups) | A group goes on from the last state of the one before |
| [8. Keeping and removing](#8-budgets-removal-backup-versions) | One budget for each kind, whole files go, and a record says so |

SQLite does all of this. There is no new program and no new dependency.

### 1. What a snapshot sees

A recording only grows. Each step in its [store](0006-rotation-store.md) follows one other step, also when a missing file comes
later. So the steps of a recording can be numbered: this number is a **mark**. It goes on over the groups of one recording. A single
capture has the mark 1.

A result, and a state of a session, has `since` and `until`. A snapshot at the mark `m` sees what has `since <= m < until`. As long as nothing
replaces it, `until` is 2^62. Nothing is written for a new snapshot except its mark.

| What happens | `since`, `until` |
| --- | --- |
| A file adds packets to a session | Its state ends at this mark, and a new one begins. Its results that are not settled end too, in the same commit |
| A part is decoded for the mark `m` | The new result has `since = m`. It has no end if it is settled, else the end of the session's state at `m` |
| A part of the mark `m` has a result with the same name already | Nothing is decoded. The time of that result is made longer, so that it includes the state at `m` |
| A missing file comes | The states and results that it changed end at the mark of the repair. All others stay |
| Other programs, register maps or ports | New results. The earlier ones end at the current mark, and older snapshots keep them |

- A part is **settled** once the packets that the planner looks at beyond its end are there and no request in it waits. Files that come later
  do not change it. The last part of an open connection is not settled.
- A session that has a new state waits to be decoded. A snapshot at this mark sees its settled results, but not the last part as it was before, because that could say `open`
  about a request that has its reply in the new file. The page says how many sessions wait and since when.
- The same name of a replay means the same files, packets and requests that wait. So a result that is right at two marks is right at all between them.
- So the answer of a snapshot can change in one way only: from "not decoded yet" to rows.
- What no kept snapshot sees is removed: no mark `m` of a kept snapshot has `since <= m < until`.

### 2. Rows

```
investigation/
  catalog.v1                   which results and sessions there are, and who sees them
  rows/<group>/tail            the results that are not settled
  rows/<group>/<number>        settled results. The newest file is written, the others never change
```

`<group>` is the name of the storage group's store. A file of rows belongs to one group and to one set of programs, maps and ports. It
is closed at 1,000,000 messages, 256 MiB, 65,536 kinds, after one day, when its group ends, or when the programs change. When a file is closed, its
journal is written into it, it is synced and gets a SHA-256 in the catalog. From then on it is opened as unchangeable.

The files are divided by when results came, not by the times of the packets, because clocks jump. Each knows its lowest and highest time.

**One message is one row, and lies whole in one result, and a result whole in one file.** A long connection has many results in many files.
If a request and its reply are in different parts, each has its own row (`answered_later`, `asked_earlier`), as today. So no search has to
join files.

| Table in each file of rows | Columns | Key |
| --- | --- | --- |
| `meta` | Version of the format, group, programs, maps, ports, `purged` | |
| `results` | Number, name of the replay (`analysis_key`), SHA-256 of the result, session, part | Number |
| `kinds` | Number, and as JSON all that many messages have in common | Number, and the JSON is unique |
| `ends` | Number, and as JSON flow, scope, client and server | The same |
| `groups` | Result, relation, kind, ends, count, first and last time, lowest and highest value | Result, relation, kind, ends |
| `summary` | Relation, kind, count, first and last time, lowest and highest value in the whole file. Written when it is closed. In a file that is still written, `groups` gives it | Relation, kind |
| `exchanges` | The columns below, and `reply` | Result, untimed, time, member, frame, offset |
| `items` | The columns below, `request` and `words` | The same |
| `points` | The columns below, ordinal, point, last point, value, quality, command status, device time, sequence, details, `reply` | The same, and ordinal |
| `texts` | Result, place, field, and what does not fit a column | Result, place, field |

Numbers of results go up over all files and are never used again. All tables with a key of several columns are `WITHOUT ROWID`, so the
rows of a result follow each other on the disk in the order of time.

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
- `groups` is the outline of today in typed form, and has the same rule: it may leave out only what cannot match. `summary` does the same for a whole file. A
  filter that no kind can match reads nothing else: 56 ms after a start for 5,000,000 requests.
- `texts` has times outside of 64 bits, values of points that SQLite cannot keep exactly, and the packet of a value if it is
  not the first one of its message. The row then sorts by the nearest number that fits, and shows the exact one.
- **The references to parts of the evidence are not stored.** Today the SHA-256 of these references are most of the bytes of a row. With them a
  request takes 645 bytes, and without them 108. They come from the evidence, which is found by the name of the replay, the SHA-256 of its result and `evidence`, and which must have that SHA-256.
  A row says `evidence: {analysis_key, result_sha256, flow, transaction}`.
- Register maps are applied when a row is shown, and the filter on a converted value reads rows. What was not decoded, the gaps and the
  findings of a result stay one small compressed document in `results`.

**Why the rows of a result lie together** and not all rows in order of time:

| 1,000,000 requests in one file | By result | By time |
| --- | --- | --- |
| Bytes for a request | 106 | 154 |
| Write 1,000 requests | 21 ms | 37 ms |
| Newest 100, asked again | 3.4 ms | 1.2 ms |
| The same for one of 200 devices | 0.9 ms | 61.6 ms |
| Remove the oldest tenth | 0.4 s | 3.1 s |

It also lets a replaced result go without a search for its rows.

### 3. Publishing, reading and crashes

`catalog.v1` and the files that are written use the write-ahead log of SQLite with `synchronous=FULL`. One process writes, as today. Readers do not
wait for it.

| Table in the catalog | Columns |
| --- | --- |
| `recordings` | Number, capture point, epoch |
| `marks` | Recording, mark, group, number and SHA-256 of the step, last member |
| `sessions`, `states` | See [sessions](#5-sessions) |
| `files` | Number, group, programs, state (`tail`, `open`, `closed`), last result, `purged`, counts, bytes, lowest and highest time, SHA-256 |
| `results` | Number, file, session, first and last packet of the part, name of the replay, SHA-256 of the result, `since`, `until`, settled, lowest and highest time, count of messages and of what was not decoded, left out or missing |
| `expired` | See [removal](#8-budgets-removal-backup-versions) |

A file of the recorder and a round of decoding are two transactions, in this order:

| Step | Written | Seen by others |
| --- | --- | --- |
| 1 | The import publishes its step and the snapshot, as today | A snapshot whose sessions are not in the catalog yet |
| 2 | One commit in the catalog: mark, new sessions, new states, the end of the states and of the results that are not settled | The list of sessions. They wait to be decoded |
| 3 | Results go to `tail` or to the open file, one commit in each | Nothing |
| 4 | One commit in the catalog: the new results, and which states are decoded | The rows |
| 5 | Replaced results are removed from the catalog, then from `tail` | Nothing |

A **reader** opens one read transaction in the catalog and keeps it for its page. It then opens the files that this names. A result that a file has and the catalog does not is not there.
Before the catalog forgets results of the tail, it counts `purged` up. The tail gets the same number with the
deletion. If a reader finds a higher number in the tail than in its catalog, or a file is gone, it begins again.

| Killed | What is left | At the next start |
| --- | --- | --- |
| After 1 | A mark is missing | The catalog reads the steps that it lacks from the native index |
| After 3 | Results with numbers above `last result` of their file | They are deleted |
| In 4 | SQLite takes it back | As after 3 |
| After the catalog in 5 | Results in the tail that nobody sees | They are deleted |
| While a file is closed | A file without a SHA-256 in the catalog | It is closed again |
| While old files go | Files that the catalog does not name | They are deleted |

The catalog and the rows are never evidence. A lost or damaged catalog is made again: sessions from the native index, and results from the table `results` in each
file, which names the replay that it holds. A damaged file of rows is deleted, and its sessions wait again. `verify-workspace` compares each closed file with its SHA-256.

### 4. Pages, coverage and counts

**Order.** Newest first is: time, member, frame, offset, each from the highest, then the values of one message from the first. If two recordings have equal times, their number
decides. Oldest first is the reverse, but the values of a message keep their order. Messages without a time come last in both, by member, frame and offset.

**Walk.** One heap has files, results and rows. A file waits in it with its highest time, a result too, and a row with its own. The highest one is taken:

1. A file is opened. The kinds in its `summary` are compared with the filter by the rules for outlines
   (`predicate.compile_options`), then the `groups` of those that are left, with their ends. Results that this and `since`, `until` leave go into the heap.
2. A result gives its next rows by its key, first 4, then more. Rows whose bytes cannot match are left out by SQLite, for example if a value is asked for that is not in `words`.
3. A row is decided by `predicate.compile_query`, the only judge, and goes to the page.

The walk ends with 100 rows, or after one second. Then it has fewer rows, and the page says how far it came: "Looked back to 09:12. Go
on". It never says that there is nothing before the last file was looked at.

**Cursor.** Version of the cursor, snapshot, SHA-256 of the filter with maps and relation, order, and the last place: untimed, time, recording, member, frame, offset, ordinal. The place is
that of the last row that was looked at, also if it did not match. The next page begins there and does not go through the earlier ones. It fits only the same question. For any other,
and for another version, the answer is `restart_query` as today. If a rule removed rows of the snapshot since, the answer says `expired` from when on.

**Coverage** comes with each page and reads no rows and no sessions one by one:

| Question | Answered by |
| --- | --- |
| How many sessions wait or failed, and since when | `states` at this mark by `decoded`: 9 ms with 61,000 sessions |
| What was not decoded, left out or missing | Sums over `results` at this mark |
| How far the search came | The place in the cursor |
| Which times are gone | `expired` |

If the filter names a device or a time, only sessions that can match count.

**Counts** are an operation of their own, `count-transactions`. If the groups decide the filter, it adds up their numbers and is exact: 0.1 s for 1,000,000 requests, 3 s if they are in 50,000 results.
Else it goes through one file after the other in steps of one second, and says `counted_to`. The result for a closed file is kept in memory for the same question.
Until it ends, the page shows "100 shown, more exist", then "at least 12,400 since 09:12", then the number. It never shows an estimate.

### 5. Sessions

| Table | Columns | Indexes |
| --- | --- | --- |
| `sessions` | Number, recording, identity, transport, address and port of both sides, scope, first time | Identity, first time, each side |
| `states` | Session, `since`, `until`, last time, packets, bytes, signs of TCP, ended, member and line in the native index, `decoded`, reason | Session and `since`. Last time for the current ones. `until` for the others. `since` for those that wait |

- A file adds its changed sessions in one transaction. All other sessions are not touched.
- Addresses are stored as bytes, so `10.0.0.10` comes after `10.0.0.9`. Today they are sorted as text.
- The newest page reads the current states by last time. An older snapshot also reads the states that ended after it. These are few, because states that no kept snapshot sees are removed
  with the next file.
- What is not in a column is read from the native index by member and line.

| 1,000 sessions that go on and 60 new ones in each file | 10 files | 100 files | 1,000 files |
| --- | --- | --- | --- |
| Sessions | 1,600 | 7,000 | 61,000 |
| Add one file | 21 ms (17 to 34) | 20 ms (15 to 40) | 25 ms (20 to 50) |
| Newest page of 100 | 0.1 ms (0.1 to 0.5) | 0.2 ms (0.2 to 0.6) | 0.2 ms (0.1 to 11) |
| The same for the snapshot before | 0.5 ms (0.5 to 0.9) | 0.8 ms (0.8 to 1.0) | 0.8 ms (0.6 to 1.1) |
| How many wait | 0.2 ms (0.2 to 0.3) | 1.1 ms (0.7 to 1.4) | 9 ms (7 to 10) |
| Size, with two snapshots | 0.6 MB | 2.0 MB | 17 MB |
| Size, with a snapshot of each file | 0.9 MB | 6.9 MB | 75 MB |
| Oldest snapshot then | 2.6 ms (2.3 to 2.7) | 94 ms (79 to 96) | 1.1 s (1.0 to 1.3) |
| Today: index in memory for one snapshot | 49 ms (43 to 53) | 213 ms (189 to 215) | 2.3 s (2.3 to 2.4) |

### 6. The state after each file

The native index saves all open connections after each file, to go on with the next one:

| Open connections | One state | One more file | All states of 1,440 files, a day | Kept as below |
| --- | --- | --- | --- | --- |
| 100 | 40 KB | 0.2 s | 57 MB | 1 MB |
| 1,000 | 388 KB | 0.3 s | 559 MB | 10 MB |
| 16,384 | 6.3 MB | 1.1 s | 9.1 GB | 170 MB |

A state has about 390 bytes for each open connection, however many files came before (measured up to 1,000), and also for one that is silent.

**Decision.** Four kinds of states stay: the two newest (one more in case the newest snapshot is discarded), that of each 64th member, the one that a group begins with, and the last one of a group.
Each other one is removed in a step of its own after the next file is published. Its SHA-256 stays in the receipt and in the cursor.

Who needs a state:

| Who | Needs | Then |
| --- | --- | --- |
| The next file | The newest | It is there |
| A search, a snapshot or a pin | None. Sessions and captures are enough | `resolve` and `resolve_with_ranges` must no longer read the state of the member that they open. They do today |
| `verify-chain` | None. It makes all of them again from the first file | It compares the SHA-256, also of those that are gone |
| A file that comes late as number `k` | The state after `k - 1` | Made again from the nearest one before, over at most 63 files, and compared with its SHA-256 |
| A program with another version of the index | None | It starts anew, as today |

A state that is removed is named in the step (`retired`), because a snapshot otherwise misses a file that an earlier step lists. If the captures are damaged, a removed state cannot be made again. But then the repair cannot be made either.

**Compared:**

| Way | 16,384 open connections, 1,440 files | What it costs |
| --- | --- | --- |
| All, as today | 9.1 GB | The space |
| All, compressed (zlib, level 1) | 0.8 GB | A compressor in the native programs, which have no dependencies |
| Every 64th whole, and the changes between | 0.7 GB if all connections have traffic, 0.2 GB if one of 100 has | A second format. One damaged change loses all after it. The changes were measured with `zstd --patch-from` |
| Only the newest | 6 MB | A late file makes the whole group again: up to 1,023 files, about 13 minutes |
| **Newest two, every 64th, first and last** | 170 MB | A late file makes up to 63 states again: about 47 seconds, or 10 with 1,000 connections |

The example is regular, so real states compress less well. The decision does not depend on it.

### 7. Storage groups

A group is one store with at most 1,024 files. The declaration of a group that goes on is `pcap-evidence.capture-chain.v2`. Its header has two more fields:

```json
{"capture_point": "...", "epoch": "...", "interfaces": [],
 "first_member": 1025,
 "predecessor": {"header_sha256": "...", "member": 1024, "receipt_sha256": "...", "checkpoint_sha256": "..."}}
```

- **Epoch, numbers of members and identities go on.** An identity has capture point, epoch, birth member, source, frame and scope. None of them names the group.
- The new store has its own copy of the last state (`ledger/start`). It is opened by the SHA-256 in the header. It is bound to the header of the group before, so the check of a state against its own header
  is not used for this one.
- The group before is closed with a last step, and takes no more files. One group has at most one successor.
- A group goes on only if the epoch and the interfaces are the same and the member before is there. A declared gap at the border works as in a group: the
  gap is a member. Another run of the recorder begins anew.
- A late file for a closed group is refused with `late_member_outside_horizon`, as one that is too late today. To change it, all later groups would have to be made again.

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
| `job_key`, `follow._group` | Members up to 1,024 in one input | A part names its members, and at most two groups |
| `pcap-session` | Opens one chain and one folder of captures | A second one, for a part that begins in the group before |

`MAX_MEMBERS` of the native index (16,384) counts the members of one group, and `u32` holds their numbers.

A snapshot names all groups of the recording that it has. A pin holds each group that has packets of what it cites. If the group before is gone, the sessions
that began there stay in the list with their counts, and say `expired` for what came before. Their first remaining part begins with "not known what waited", as after a gap. The header still names what it goes on from.

### 8. Budgets, removal, backup, versions

| Kind | Budget unless set | At the limit |
| --- | --- | --- |
| Captures and native index | The workspace less all others | The rule removes whole groups. Without a rule, the import stops and says so, as today |
| Catalog | 256 MiB | The import stops, and names the catalog |
| Rows | 1 GiB, as today. About 5.5 hours at 500 requests a second, today 27 minutes | The oldest closed files go |
| Plans, evidence that can be made again | As today | As today |

**A rule** has any of: at most so many days, bytes or files. The oldest groups go until all hold. Days count from the last packet of a group to the last one of the recording, so a wrong clock of this computer
removes nothing. The newest group, and one that a pin, case, hold or kept snapshot needs, stays. If a group stays, so do all after it.
`expire --preview` gives the list: groups, times, bytes, what holds the others. `expire` takes the SHA-256 of that preview and refuses if it no longer fits. A **hold** is a pin on a time range with a reason. Nobody but a person
removes it. The recorder's own files are never touched.

**What was removed** is a document like the record of [names](0006-rotation-store.md#one-name-one-content), and the manifest cites it by its SHA-256: recording, first and last member, first and last time, count of files and sessions, header, last receipt, the rule and when. It has 300 bytes
for each group. A search over such a time says `expired`, with the times. If only the rows are gone, it says that this time is not decoded any more, and offers to do it again.

Removing a group: the new manifest with the record is published. Then the catalog forgets its marks, states and results. Then its files of rows go, and then its store. A kill
between them leaves only files that nobody names.

**Backup** to a folder:

```
objects/<first two digits>/<SHA-256>   each file once
backups/<number>.json                  path, size and SHA-256 of each file, and the SHA-256 of the backup before
```

- Captures, native index, steps, closed files of rows, cases and records never change under their name. Only those that `objects` lacks are copied. The catalog is copied with the backup function of
  SQLite. The tail, plans and evidence that can be made again stay out.
- Each object is written under another name, compared with its SHA-256, synced and renamed. `backups/<number>.json` comes last. Without it there is no backup.
- `backup --check` reads all objects of one backup again. A backup skips an object that is there with the right size, so only this finds a disk that lost bytes.
- **Restoring** goes to a new folder. Each file is compared while it is copied. The folder gets its name when all are there, else it is removed. It never writes into a workspace.
- `backup --forget` removes a list, and then the objects that no list names.

**Versions.** Each file says its format and version. A program that does not know one names it, and changes nothing:

| Format | Today | Then | An earlier program |
| --- | --- | --- | --- |
| Rows | `search.v1` | `catalog.v1`, `rows/` | Makes its own `search.v1` again. Both can lie side by side |
| Step of a store | `rotation-step.v1` | `v2`, only for a step that removes states | Refuses the snapshot by name |
| Declaration, input | `capture-chain.v1` | `v2`, only for a group that goes on | The same |
| Manifest | Without `expired` | With it | The same |
| Page of a search | `search-result` of today | Next version: `evidence` instead of the single references, `through`, no total | A client that asks for the old one gets it until step 4 is done |
| Backup | A full copy | `backup.v1` | Does not read it. A restored workspace is a normal one |

## Invariants

| What always holds | Test that shows it |
| --- | --- |
| The same rows as from the documents, for every fixture and random connections, filters and orders | Both stores get the same results. All pages together equal the sorted list of today |
| All pages together have each row once, also if files come and results are replaced between the pages | A pinned snapshot is walked while a recorder goes on |
| No two results of a session that one mark sees have the same message | Random files, replies that come late, rounds that are left out, and older marks decoded afterwards |
| A snapshot says the same later, or says rows where it said "not decoded" | Ask each mark again after every later file, repair and removal |
| Groups and `words` leave out only what cannot match | The same search with and without them |
| A page never says "nothing" for a time that was not looked at, waits, failed or is expired | Time limit of one row. One failed, one waiting and one removed group |
| After a kill at each step, a start gives the state before or after it | Kill at each commit, rename, sync and unlink. Compare all answers with an undisturbed workspace |
| The catalog made again equals the one that grew | Delete it after each file |
| A state that was made again has the SHA-256 of its receipt | Remove each state and repair each member |
| Divided into groups at any file, or not at all: the same identities, rows and outcomes | All borders of a small rotation, with a request on one side and its reply on the other |
| Removal takes nothing that a pin, case, hold or kept snapshot needs | Random rules and pins. Open each of them afterwards |
| A restored workspace gives the same answers. A damaged object gives none | Flip a byte in each object |

## Order

Each step is a change of its own. The next one does not have to follow at once.

| Step | Done when | Way back | Existing workspaces, saved cases and pins |
| --- | --- | --- | --- |
| 1. Catalog of sessions | The list, its filters and pages are the same as today, also for older snapshots, with 200,000 sessions. A new file costs the same with 10 and with 1,000 files | Delete `catalog.v1`, set `sessions=memory` | Made from the native index at the first start. Nothing else changes |
| 2. Keep few states | `resolve` reads no state. The invariant on states holds | `restore-states` makes all of them again and publishes a step | Only new files are affected until `thin-states` is called. Cases and pins do not need states |
| 3. Typed rows beside the documents | Both are written, and each search in the tests compares them. Closing, tail and crashes are tested | Delete `rows/` | Rows of the newest snapshot are decoded once more in the background, or taken over from documents that are there |
| 4. Pages from rows | Pages, coverage and counts as above. The limits of 4,096, 16,384 and 65,536 are gone from a search. Then documents are no longer written | `rows=documents` for one release | A cursor of today ends with `restart_query`. Cases have their own copy of the evidence. Pins are opened through the evidence, as today. `search.v1` goes last, when the new rows have reached the newest snapshot |
| 5. Points of DNP3 and IEC 104 | The same for `points` | The same | The same |
| 6. Groups that go on | The invariant on groups holds. A recorder with two groups shows each connection once | `groups=separate` for new groups. Groups that are linked need this version | Groups that exist stay divided, and so do snapshots, cases and pins of them |
| 7. Budgets, rules, `expired` | The invariant on removal holds. A preview is equal to what goes | Off unless set. What was removed comes back only from a backup | A rule that counts files stays as it is. Cases and pins hold what they need |
| 8. Backup that adds | The invariant on backups holds. A second backup of an unchanged workspace copies only the catalog and records | The full copy of today stays | None |

Step 6 comes after silence no longer ends a connection ([ADR 0008](0008-what-is-certain.md#order)), and before a rule by days is useful for long connections.
Steps 1 and 2 do not depend on each other. If the format of the rows gets the new outcomes of ADR 0008 first, step 3 takes them over as further words in `kinds`.

**A migration can stop at any point.** Rows and sessions are built beside what is there, one round for each commit, and continue after a start. One word in the catalog
says which store answers. It changes only when the new one has reached the newest snapshot.

## What was measured

One computer with 32 logical processors, 62 GB of memory and an NVMe disk, Python 3.14.4, SQLite 3.46.1. **Other work ran on it all
the time** (load 28 to 93), so each value is the middle one, with the lowest and highest. The rows are copies of real ones from a small capture, with other numbers:
200 connections, 500 requests a second, reads of 10, 2, 1 and 1 registers, 2 % writes, some refused or without a reply, 600 requests in each result. The files are closed after a tenth of the requests, or at the next commit of 50 results.
"First" is a new process after the files were dropped from memory (5 tries), "again" the same question in the same process (25 tries). "Again" may use what is in memory by then: which results of each file can match. Documents were measured about an hour before the others, and at 1,000,000
requests only once first and once again, because each takes a minute. They have none of the limits of a real search here, which stops earlier and says that it is incomplete. All layouts had to give the same rows, and did.

| 1,000,000 requests | Documents, as today | One file, by time | One file, by result | **Files, by result** |
| --- | --- | --- | --- | --- |
| Write 1,000 requests | 63 ms (51 to 109 ms) | 37 ms (24 to 48 ms) | 21 ms (17 to 34 ms) | 25 ms (19 to 32 ms) |
| Bytes for a request | 793 | 154 | 106 | 108 |
| Remove the oldest tenth | 746 ms, gives back 0 % | 3.1 s, gives back 0 % | 427 ms, gives back 0 % | 33 ms, gives back 12 % |
| Most memory for a question | 78 MiB | 8 MiB | 15 MiB | 33 MiB |
| Newest 100 messages, again | 55 s | 1.2 ms (0.8 to 4.3 ms) | 3.4 ms (1.8 to 6.8 ms) | 2.2 ms (1.7 to 7.5 ms) |
| Newest 100 values, again | 64 s | 1.3 ms (1.0 to 3.4 ms) | 3.3 ms (1.9 to 5.7 ms) | 2.3 ms (1.5 to 3.3 ms) |
| A register that every fourth request reads, again | 61 s | 2.1 ms (1.4 to 2.8 ms) | 4.2 ms (2.6 to 8.0 ms) | 3.4 ms (2.8 to 10 ms) |
| One of 200 devices, again | 713 ms | 62 ms (50 to 72 ms) | 0.9 ms (0.6 to 3.1 ms) | 0.9 ms (0.8 to 4.2 ms) |
| Nothing matches, again | 617 ms | 0 ms (0 to 0.1 ms) | 0 ms (0 to 0.1 ms) | 0 ms (0 to 0.1 ms) |
| One value that is there once, again | 576 ms | 0 ms (0 to 0.2 ms) | 0.1 ms (0.1 to 1.6 ms) | 0.1 ms (0.1 to 0.3 ms) |
| One value that every file can have, again | 56 s | 102 ms (82 to 144 ms) | 95 ms (72 ms to 3.2 s) | 123 ms (112 to 216 ms) |
| A range of two such values, again | 44 s | 2.0 s (1.8 to 2.2 s) | 2.4 s (1.7 to 2.8 s) | 2.7 s (2.5 to 3.2 s) |
| Page 100 of all messages, again | 38 s | 1.5 ms (1.1 to 2.5 ms) | 5.0 ms (3.6 to 14 ms) | 4.8 ms (3.3 to 15 ms) |

| Files, by result | 10,000 | 100,000 | 1,000,000 | 5,000,000 | 1,000,000 in 50,000 results of 20 |
| --- | --- | --- | --- | --- | --- |
| Write 1,000 requests | 92 ms (79 to 122 ms) | 33 ms (28 to 37 ms) | 25 ms (19 to 32 ms) | 19 ms (13 to 27 ms) | 30 ms (17 to 261 ms) |
| Bytes for a request | 133 | 105 | 108 | 108 | 150 |
| Remove the oldest files | 22 ms, gives back 19 % | 22 ms, gives back 24 % | 33 ms, gives back 12 % | 58 ms, gives back 10 % | 65 ms, gives back 9 % |
| Most memory for a question | 6 MiB | 16 MiB | 33 MiB | 33 MiB | 54 MiB |
| Newest 100 messages, first | 31 ms (27 to 32 ms) | 233 ms (157 to 344 ms) | 78 ms (51 to 106 ms) | 264 ms (232 to 354 ms) | 137 ms (119 to 213 ms) |
| again | 1.8 ms (1.1 to 2.1 ms) | 1.8 ms (1.2 to 2.7 ms) | 2.2 ms (1.7 to 7.5 ms) | 2.0 ms (1.4 to 2.8 ms) | 9.9 ms (4.3 to 104 ms) |
| Newest 100 values, first | 25 ms (24 to 34 ms) | 259 ms (158 to 266 ms) | 84 ms (53 to 131 ms) | 280 ms (238 to 397 ms) | 153 ms (132 to 230 ms) |
| again | 0.8 ms (0.6 to 1.5 ms) | 2.0 ms (1.6 to 2.8 ms) | 2.3 ms (1.5 to 3.3 ms) | 2.0 ms (1.5 to 2.9 ms) | 8.6 ms (5.8 to 19 ms) |
| A register that every fourth request reads, first | 55 ms (41 to 58 ms) | 284 ms (105 to 316 ms) | 68 ms (60 to 107 ms) | 431 ms (261 to 484 ms) | 153 ms (144 to 180 ms) |
| again | 2.2 ms (1.8 to 3.5 ms) | 3.4 ms (2.0 to 5.3 ms) | 3.4 ms (2.8 to 10 ms) | 2.7 ms (2.0 to 4.2 ms) | 14 ms (5.7 to 63 ms) |
| One of 200 devices, first | 33 ms (28 to 38 ms) | 126 ms (35 to 128 ms) | 57 ms (28 to 63 ms) | 208 ms (182 to 238 ms) | 393 ms (378 to 538 ms) |
| again | 0.3 ms (0.2 to 0.5 ms) | 1.0 ms (0.7 to 1.3 ms) | 0.9 ms (0.8 to 4.2 ms) | 0.7 ms (0.6 to 1.4 ms) | 0.9 ms (0.7 to 16 ms) |
| Nothing matches, first | 20 ms (17 to 33 ms) | 18 ms (15 to 21 ms) | 31 ms (26 to 38 ms) | 56 ms (22 to 64 ms) | 29 ms (26 to 37 ms) |
| again | 0 ms (0 to 0.1 ms) | 0 ms (0 to 0.1 ms) | 0 ms (0 to 0.1 ms) | 0 ms (0 to 0.1 ms) | 0 ms (0 to 0.2 ms) |
| One value that is there once, first | 19 ms (18 to 24 ms) | 19 ms (17 to 30 ms) | 48 ms (27 to 62 ms) | 106 ms (57 to 216 ms) | 119 ms (107 to 136 ms) |
| again | 0.1 ms (0 to 0.1 ms) | 0.1 ms (0 to 0.2 ms) | 0.1 ms (0.1 to 0.3 ms) | 0.1 ms (0.1 to 0.4 ms) | 0.1 ms (0.1 to 0.3 ms) |
| One value that every file can have, first | 63 ms (50 to 290 ms) | 171 ms (147 to 176 ms) | 3.0 s (2.7 to 3.4 s) | 7.6 s (6.9 to 16 s) | 4.8 s (4.5 to 5.1 s) |
| again | 1.5 ms (1.1 to 2.1 ms) | 8.4 ms (6.9 to 11 ms) | 123 ms (112 to 216 ms) | 411 ms (371 to 600 ms) | 424 ms (376 to 605 ms) |
| A range of two such values, first | 76 ms (71 to 78 ms) | 462 ms (441 to 548 ms) | 7.6 s (6.4 to 9.2 s) | 15 s (14 to 16 s) | 9.3 s (8.0 to 10 s) |
| again | 18 ms (15 to 23 ms) | 183 ms (158 to 208 ms) | 2.7 s (2.5 to 3.2 s) | 6.4 s (5.9 to 8.0 s) | 3.0 s (2.4 to 5.9 s) |
| Page 100 of all messages, first | 3.4 ms (2.7 to 3.5 ms) | 5.6 ms (5.1 to 6.4 ms) | 9.3 ms (6.9 to 12 ms) | 8.2 ms (7.1 to 10 ms) | 29 ms (24 to 40 ms) |
| again | 1.0 ms (0.8 to 1.4 ms) | 2.2 ms (1.9 to 3.2 ms) | 4.8 ms (3.3 to 15 ms) | 3.3 ms (2.3 to 4.5 ms) | 9.2 ms (5.5 to 10 ms) |
| Count all messages | 9.6 ms (7.9 to 17 ms) | 44 ms (14 to 51 ms) | 144 ms (121 to 210 ms) | 1.1 s (984 ms to 1.2 s) | 3.2 s (3.0 to 3.9 s) |

**Against the targets:**

| Target | Result |
| --- | --- |
| First page of sessions at most 1 s | Met by the catalog: at most 11 ms in all tries, with 61,000 sessions. Only an old snapshot among 1,000 kept ones took 1.1 s |
| Evidence at most 2 s | Not changed by this decision. [STATUS](../STATUS.md) has the numbers |
| Repeated search at most 3 s | Met by all questions but one: a range of values that every result can have. It reads all messages with this register, about 80,000 to 190,000 in a second, and took 3 s for 1,000,000 requests and 6 s for 5,000,000. Asked first after a start, one single value of that kind also takes 3 to 8 s. That is why a page ends after one second and says how far it looked |
| A closed file searchable within one rotation, decoded within two | The catalog adds 25 ms, and rows a few seconds, to what import and decoding take today. The whole way was not measured |

**The last part of an open connection** is replaced after each file. With 200 connections and 60 new
requests of each in a file, that takes 113 ms for 1,000 new requests on average, until a part is full at 600. Rows that are written once take about 20 ms.
At 500 requests a second and one file a minute this is 3.4 s for each file.

## Limits that remain

| Limit | Number | What a person sees |
| --- | --- | --- |
| Rows of all recordings | 1 GiB unless set: about 10,000,000 requests of this mixture. Reads of 125 registers take about 350 bytes each (calculated), so 3,000,000 | "Not decoded any more" before a time, and a button to do it again |
| A page | 100 rows or one second | Fewer rows, "Looked back to 09:12" and "Go on" |
| Files and directories of a workspace | 262,144, with about 24 for each recorder file: about 10,000 files, a week with one a minute | The limit by name, as today. A rule by files keeps below it. This decision does not raise it. Closed groups could become one archive each |
| Sessions in the native index | 1.4 KB for each connection with traffic in a file: 2 GB a day for 1,000 connections and one file a minute, more than all states | It counts as native index in `storage`. The lines compress to a tenth, but `resolve` reads them |
| Groups in a workspace | 64, and a group also ends after 65,536 pairs of a connection and a file. With 1,000 busy connections and one file a minute that is about three days | The limit by name, as today. The second number can go when nothing reads all sessions of a group into memory any more |
| Topology, quality, baselines, timelines and exports of all sessions | 65,536 sessions, until each reads the catalog | The refusal of today, and only there |
| Catalog | 256 MiB: about 900,000 sessions with two snapshots (calculated). Each further kept snapshot adds the sessions that changed since | The import stops and names the catalog |
| Open connections | 16,384 silent ones after ADR 0008. A state may have 256 MiB | As in ADR 0008 |
| A file that comes late | Only within the newest group | It is imported by itself, and says why |
| A connection over several groups | A part reads two groups at most | Nothing: a part is shorter than a group |
| Times | 64 bits, the years 1677 to 2262 | Rows outside come first or last. The exact time is shown |

## What was not measured

- The sketch, not a product: one process, no HTTP, no rows of points, no register maps, and no reader beside the writer.
- Kill tests. The order of the commits above is a design, not a result.
- Real traffic. The values and the sequence numbers are regular, so compression looks better than it will be. The size of typed rows does not depend on it, because they are not compressed.
- A disk without the cache of the system. "Cold" is a new process, after the files were dropped from memory. An answer from a slow disk was not tried.
- DuckDB with Parquet. It is not installed on this computer, and nothing was installed for this. SQLite meets the targets, so it stays the
  other choice of ADR 0007 and is not needed now.
- Groups that go on, backup, removal by a rule, and the sums over `results`. Their cost is estimated from the parts.
- Files of rows of 1,000,000 messages each. The tests closed them at a tenth of all.
- 16,384 open connections over more than 10 files. The size of their state did not change from file to file.

## Alternatives

- **Larger limits for the documents.** A page would still go through all of them: 55 s for 1,000,000 requests.
- **One file for all rows.** Once it is in memory it is as fast. But to remove a tenth of 5,000,000 requests takes 1.0 s instead of 0.06 s, and gives no space back until the whole file is packed again. The first page after a start
  takes 0.8 s instead of 0.3 s, and 1.1 s instead of 0.1 s with many short connections, because the outlines of all results are read.
- **Rows in order of time.** A search through all values is a quarter faster, and a list without a filter by some milliseconds. But the rows of one device
  take 60 times as long, all rows need 45 % more space, and a replaced result is spread over the file. See [above](#2-rows).
- **A list of results for each snapshot**, as now. With one file a minute and 1,000 results that changes nothing for the reader but writes the whole list again each time.
- **Results replaced in the closed files.** Then no file would ever be final. The tail has all that can still change.
- **Rows with the references.** They would take six times the space, for digests that are only used once a row is opened.
- **Only the changes between states.** See [above](#6-the-state-after-each-file).
- **One group without an end.** What one index can be checked and removed in is a group.
