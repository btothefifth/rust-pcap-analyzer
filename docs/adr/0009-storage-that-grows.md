# ADR 0009 — Rows, sessions and states that grow with the recording

Proposed. Nothing of it is built. It says how to build step 5 of [ADR 0007](0007-long-recordings.md#order), and what is planned for
step 6 and for part 6 of [ADR 0008](0008-what-is-certain.md#6-groups-are-only-places-on-the-disk). Two independent reviews found faults in
earlier versions. This version has the corrections.

- **[Part one](#part-one-built-now)** is to be built now, in [small steps](#order).
- **[Part two](#part-two-designed-not-yet-decided)** is designed but not decided. Part one can be read and built without it, and [does not close the way to it](#what-part-one-keeps-ready).

The rules for who sees which rows are tried by a small model, `tools/tests/storage_model.py`, in random histories
(`tools/tests/test_storage_rules.py`). What is built later is compared with this model. The numbers come from `scripts/storage_benchmark.py`. See
[what was measured](#what-was-measured) and [what was not](#what-was-not-measured).

## Problem

| What | Now |
| --- | --- |
| Decoded rows | One compressed document for each part of a connection, about 800 bytes for a request. 1 GiB in all |
| A page of a search | Goes through all results again, in no order of time. Stops at 4,096 connections or parts and at 16,384 rows |
| What a snapshot sees | A list of all its results, written again for each view |
| Sessions | All in memory, and an index in memory for each snapshot: 2 s for 61,000. More than 65,536 are refused |
| State of the native index | All open connections again after each file, about 400 bytes for each |
| Opening a snapshot | Looks at each index file, for each page: 0.19 ms for a recorder file, so about 2 s for 10,000 (calculated) |

# Part one: built now

SQLite does all of this. There is no new program and no new dependency. The workspace must be on a local disk, because the journal of SQLite needs that.

### 1. What a snapshot sees

| Word | Meaning |
| --- | --- |
| **Step** | What one import adds to a [store](0006-rotation-store.md): a file, a gap for a missing file, or a missing file that came late. A **group** is one store. Today a new group begins after 1,024 files, and each connection is cut there. That stays so in part one |
| **Session** | A connection, or two addresses that send UDP to each other. Its **state** is what the native index says of it after a step |
| **Part** | A piece of a connection that is decoded at once. The **planner** makes the parts, and knows their times and packets before anything is decoded. What a part gives is a **result** |
| **Replay** | How a part was decoded. Its name is a digest of all that goes in |
| **Catalog** | A small database that says which sessions and planned parts there are. Each group has its own |
| **Mark** | A number that a catalog gives to each step. It counts up and is never used again, also if the step is given up |
| **Analysis** | The programs that make rows, the profile and the ports, named by the SHA-256 of all of them |

**A snapshot sees what its analysis has at its mark.** It names its steps already, one for each group. The catalog finds the mark by the SHA-256 of the step,
so nothing is written for a new snapshot. Two snapshots of the same step with other ports have the same mark and another analysis.

A state, and a planned part, counts from the mark `since` until before the mark `until`. "No end" is written as 2^62.

| What happens | What is written, in one commit |
| --- | --- |
| A step changes what the index says of a session: packets, a gap, a packet that is ambiguous, or an end | A new state. The earlier one ends at the new mark, and so do the parts of the session that are not settled, in all analyses |
| A missing file comes as member `k` | The same for each state and each settled part that was made with member `k` or a later one. This is also true for sessions that the file does not touch, because the names of all later replays change. A session that had only the gap gets a new state with its last line before it |
| A session is planned for a mark, the newest or an earlier one | A row for each part that is not there yet by its name. It counts from the `since` of the state at that mark. If it is not settled, it ends with that state. If it is settled, it ends at the first later mark that brought a missing file at or before the member that settled it. That mark may be there already |
| A part with that name is there | Its period grows if the two touch or overlap, but never over the mark of a file that came late. Else it gets a second period. It is not decoded again |
| The newest snapshots are given up, and the store goes back | Later marks, states, parts and work go. What ended there counts again. What was settled by a member that is gone is not settled any more |
| No kept snapshot sees a part, with its analysis | It goes, and so does a mark that no kept snapshot has. The newest states stay |

- **Settled** means that no later file changes the result: the packets that the planner looks at beyond the end of the part are there, and no request in it waits. The
  planner says so for each part, and names the member that settled it.
- **The name of a replay says everything that the rows say.** So what the planner tells a part about later packets must also say which requests still wait and which were left without a reply. Today
  it tells only which got one. Without this, most random histories in the model of the review had wrong rows. Register maps leave the name: they change how a value is shown and not what was decoded.
- **The store can go back without the catalog:** if the program is killed between the two, or if an earlier program, which knows no catalog, does it. So before a catalog lists or plans anything, it
  looks for its marks in the steps of the store. If one is not there, it goes back first, to the newest one that is. If none is there, it is made again.

**What waits** is kept in two places, because planning is quick and decoding is not:

| Not yet | Kept as | The page says |
| --- | --- | --- |
| Planned | `work`: for an analysis and a state the time from which on nothing is planned. The import writes the lowest time of the parts that it ended and of the new packets | "This connection waits since 09:12" |
| Decoded | The planned part, with its times, its packets and `waits` | "18 parts with 4,000 packets, from 08:00 to 09:10, wait" |

The other words for a planned part are `there`, `failed`, and `gone` if its rows went for space or were passed over because there was no room. Decoding goes from the newest part to the oldest. So one time
for a whole connection could not say what is missing.

**Example.** Connection `a` sends one request in file 1. File 2 is missing at first. File 3 has only another connection. Then file 2 comes, and also has nothing of `a`.
The test `test_the_example_of_the_decision` goes through this table:

| What happens | Mark | Parts of `a`: outcome and marks | What a snapshot says |
| --- | --- | --- | --- |
| File 1 comes and is decoded | 1 | `open` from 1 | At 1: `open` |
| File 2 is missing, so the reply may be in it. File 3 comes | 2, 3 | `open` 1 to 2 | At 2 and 3: `a` waits since its first message |
| File 2 comes. Mark 4 is decoded first | 4 | `open` 1 to 2, `open` from 4 | At 3 still: `a` waits. The name of the replay is the same as at 1, but between them it was wrong |
| Mark 3 is decoded late | | `open` 1 to 2, `unresolved` 2 to 4, `open` from 4 | At 2 and 3: `unresolved`. It was decoded for 3, but its state began at 2 |
| Snapshot 4 is given up | | `open` 1 to 2, `unresolved` from 2 | At 1, 2 and 3 as before |
| The next file comes | 5 | The same | The mark 4 is not used again |
| The file with the rows of `unresolved` is removed | | The same, but `gone` | At 2 and 3: one message of `a` is not here any more |

### 2. Rows

```
investigation/
  catalog.v1/<group>           the marks, sessions, planned parts and files of rows of one group
  rows/<group>/tail            results at the end of what is there
  rows/<group>/<number>        all others. The newest file is written, the others never change
```

A file of rows belongs to one group and one analysis. It is closed at 1,000,000 messages, 256 MiB, 65,536 kinds, after one day,
when its group ends, or when another analysis is used.

- **Tail and files.** A result goes to the newest file as soon as the packets beyond its end are there, also if a request in it still waits. If the reply comes later, the catalog ends the part, and the new one goes to
  the newest file. The closed file does not change. So the tail has the last one or two parts of each open connection.
- The files are divided by when results came, not by the times of the packets, because clocks jump. Each knows its lowest and highest time.
- **One message is one row, and lies whole in one result, and a result whole in one file.** If a request and its reply are in different parts, each has its own row (`answered_later`, `asked_earlier`), as today. So no search has to
  join files.

| Table in each file of rows | Columns | Key |
| --- | --- | --- |
| `meta` | Version of the format, group, SHA-256 of the analysis, `purged` | |
| `results` | Number, name of the replay (`analysis_key`), SHA-256 of the result, identity of the session, part, member that settled it, and a small compressed document: findings, gaps, what was not decoded | Number |
| `kinds` | Number, and as JSON all that many messages have in common | Number, and the JSON is unique |
| `ends` | Number, and as JSON flow, scope, client and server | The same |
| `groups` | Result, relation, kind, ends, count, first and last time, lowest and highest value | Result, relation, kind, ends |
| `exchanges` | The columns below, and `reply` | Result, untimed, time, member, frame, offset |
| `items` | The columns below, `request` and `words` | The same |
| `points` | The columns below, ordinal, point, last point, value, quality, command status, device time, sequence, details, `reply` | The same, and ordinal |
| `texts` | Result, place, field, and what does not fit a column | Result, place, field |

Tables with a key of several columns are `WITHOUT ROWID`, so the rows of a result follow each other on the disk in the order of time. A page of the file has 4,096 bytes. **Numbers of results** go up over the whole
workspace. At its start the program goes on above each number that a catalog or a file of rows has.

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
- **The references to parts of the evidence are not stored.** Today their SHA-256 are most of the bytes of a row. With them a
  request takes 588 bytes, and without them 93. A row says `evidence: {analysis_key, result_sha256, flow, transaction}`. The evidence is found by the name of the replay and must have that SHA-256.
- Register maps are applied when a row is shown. The evidence is made without a map first, which must give the stored digest, and then with it.

**The rows of a result lie together**, and not all rows in order of time. In order of time they need twice the space with an index for the connections, and 45 % more without it (earlier run). A device with
many short connections is slower to find, and a replaced result is spread over the file. A search through all values would be a little faster. [The numbers](#what-was-measured).

### 3. Publishing, reading and crashes

Catalogs and files of rows that are written use the write-ahead log of SQLite with `synchronous=FULL`. One process writes, as today. Readers do not
wait for it.

| Table in the catalog | Columns |
| --- | --- |
| `meta` | Version, a random number as identity, the group, its first member, and the header of its store |
| `analyses` | Number in this catalog, SHA-256, programs, profile, ports |
| `marks` | Mark, SHA-256 of the step, last member. For a file that came late, its member |
| `members` | Number, first and last time, whether it is there, missing or damaged, packets that belong to no session |
| `sessions`, `states`, `work` | See [sessions](#5-sessions) |
| `parts` | Number, analysis, session, first and last packet, name of the replay, `since`, `until`, settled by, lowest and highest time, count of packets, `waits`, `there`, `failed` or `gone` and why. Once it was decoded also: file, number and SHA-256 of the result, count of messages and of what was not decoded. A second period is a second row |
| `files` | Number, analysis, state (`tail`, `open`, `closed`), last result, `purged`, counts, bytes, lowest and highest time, SHA-256 |

**One commit is never spread over two files.** With this kind of log, SQLite can lose one half of such a commit in a crash. So marks, parts and files are in the
catalog of their group, and nothing is kept for all groups together. An analysis is named by its SHA-256 in each catalog and in each file of rows. A number alone could mean other ports after a loss.

| Step | Written | Seen by others |
| --- | --- | --- |
| 1 | The import publishes its step and the snapshot, as today | A snapshot whose step has no mark yet: "files after 1,024 are not listed yet" |
| 2 | One commit in the catalog: mark, member, new states, the end of states and parts, `work` | The list of sessions, and what waits |
| 3 | One commit in the catalog for some sessions: their planned parts, and `work` | How much waits |
| 4 | Results go to `tail` or to the open file, one commit in each | Nothing |
| 5 | One commit in the catalog: these parts are `there` | The rows |
| 6 | Parts that no kept snapshot sees are removed from the catalog, then from `tail` | Nothing |

**A reader** opens one read transaction in the catalog and keeps it for its page. It looks for the mark first. Without it, it does not use the mark before. Then it opens the files that the catalog names. A result that a file has and
the catalog does not is not there. Before the catalog forgets results of the tail, it counts `purged` up, and the tail gets the same number with the
deletion. If a reader finds a higher number in the tail than in its catalog, or a file is gone, it begins again once. If that does not help, it reports the file, and its results count as gone.

**A file is closed** in this order: `VACUUM INTO` a new file with a new number, sync it, take its SHA-256, sync the folder, and one commit in the catalog that names it. The open file goes afterwards, with its journal. The two never have the same name,
because a journal that was left over would be read into the wrong file. Closing a file in its place does not work: as soon as anybody has it open, SQLite says "database is locked". For a moment both are there, so 256 MiB must be free.

| Killed | What is left | Then |
| --- | --- | --- |
| After 1 | A step without a mark | The catalog reads the steps that it lacks from the native index |
| While snapshots are given up | A catalog with marks that the store does not have | The catalog goes back before it lists anything |
| After 4 | Results with numbers above `last result` of their file | They are deleted before the next round of decoding. Also if nothing was killed, but the disk was full and step 5 failed |
| After the catalog in 6 | Results in the tail that nobody sees | They are deleted |
| While a file is closed, or while old files go | A file that the catalog does not name | It is deleted. A file is never deleted if the catalog of its group is not there |

The catalog and the rows are never evidence. A lost or damaged catalog is made again: sessions from the native index, and the parts by planning. A part whose replay a file of rows has is `there` again, without decoding.
The new catalog need not equal the lost one, but each answer is the same or says that something waits. A damaged file of rows is deleted, and its parts wait to be decoded again.
`verify-workspace` compares each closed file with its SHA-256.

### 4. Pages, coverage and counts

**Order.** Newest first is: time, member, frame, offset, each from the highest, then the values of one message from the first. If two recordings have equal times, the name of the recording
decides. Oldest first is the reverse, but the values of a message keep their order. Messages without a time come last in both, by member, frame and offset.

**Walk.** One heap has files, results and rows. A file waits in it with its highest time, a result too, and a row with its own. The highest one is taken:

1. A file is opened. Its `groups` are compared with the filter by the rules for outlines (`predicate.compile_options`), with their ends. Results that this and the times of the filter leave go into the heap.
   The answer for a closed file is kept in memory for the next page.
2. A result gives its next rows by its key, first 4, then more. Rows whose bytes cannot match are left out by SQLite.
3. A row is decided by `predicate.compile_query`, the only judge, and goes to the page.

The walk ends with 100 rows, or after one second. Then it has fewer rows, and the page says how far it came. A page takes at least one thing from the heap, whatever the time, so that it never ends where it began.

**Cursor.** It names the version, the snapshot, the SHA-256 of the filter with maps and relation, and the order. It also has four things about the walk:

- The **place**: the highest key that is still in the heap, and not the last row that was shown. So a page that found nothing also comes further.
- The **highest number of a result** when the walk began.
- Whether **anything was missing** at the first page.
- The **identities of the catalogs**. If one was made again, the walk begins again.

Rows can arrive behind the place while a person goes from page to page. The last page says "complete" only if nothing was missing at the first page and at the last one, and no result of this snapshot has a higher
number than when the walk began. Otherwise it says how many came since, and offers to start again. For another question, the answer is `restart_query` as today.

#### When the answer is not all there

A page shows the rows that it has, and at their place in the order of time a line for what is not there. Each line comes from the catalog, and reads no rows:

| The page says | From | What a person can do |
| --- | --- | --- |
| Looked back to 09:12 | The second is over | Go on |
| 12 connections wait, the first since 09:12. 18 parts with 4,000 packets, from 08:00 to 09:10, wait | `work`, `parts` | Nothing, the background goes on. Or **Decode and search again** |
| 40,000 messages (or: packets) from 08:00 to 08:40 are not here any more | `parts` that are `gone` | **Decode and search again**, as today. It says how much this is, and refuses more than fits. The rows get a new number and lie in the newest file, so they are the last to go again |
| 2 parts could not be decoded | `failed`, with the reason | As today |
| This was decoded by another version of the program. What is there is shown, the rest needs a new view | `analyses` | Refresh. An earlier program cannot be run again |
| Files after 09:30 are not listed yet | No mark for this step | Nothing, it is short |
| Nothing was recorded from 09:02 to 09:05. File 17 is missing | `members` | Import the file, if there is one |
| 210 packets belong to no connection. 3 connections have no sign of this protocol. For 5 rows the filter has no answer | `members`, `sessions`, the walk | See the list, as today |

**The background never removes newer rows for older ones.** If the budget for rows is full, it marks what is older as `gone` without decoding it. Otherwise old and new rows would push each other out for ever.

If the filter names a device or a time, only what can match counts. An answer with any of these lines is not called complete.

**Counts** are an operation of their own, `count-transactions`. If the groups decide the filter, it adds up their numbers and is exact: 31 ms for 1,000,000 requests, and 117 ms for 100,000 in 5,000 results.
Until it ends, the page shows "100 shown, more exist". It never shows an estimate. Exact counts for other filters can come later.

### 5. Sessions

| Table | Columns | Indexes |
| --- | --- | --- |
| `sessions` | Number, identity, transport, address and port of both sides, scope, first time, application | Identity, first time, each side, application |
| `states` | Session, `since`, `until`, last time, packets, bytes, signs of TCP, ended, member and line in the native index, SHA-256 of that member's receipt | Session and `since`. Last time for the current ones. `until` for the others |
| `work` | Analysis, session, `since` of the state, time from which on nothing is planned | Analysis and that time |

- A file adds its changed sessions in one transaction. All other sessions are not touched.
- A line in the native index is only right for its own receipt. A reader compares the identity that it finds there.
- Addresses are stored as bytes, so `10.0.0.10` comes after `10.0.0.9`. Today they are sorted as text.
- The newest page reads the current states by last time. An older snapshot also reads the states that ended after it. These are few, because states that no kept snapshot sees are removed
  with the next file.
- The list can be sorted by 13 columns today. Those without an index read all sessions of the snapshot.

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

The size includes a row for a result and one in `work` for each session. The tables were those of the version before: rows for planned parts that have no result yet were not measured. A new file takes about twice as long with 1,000 files before it as with 10. Why was not looked into.

### 6. The state after each file

The native index saves all open connections after each file (`checkpoint.bin`), to go on with the next one. A state has about 390 bytes for each open connection, however many files came before, and also for one that is silent:

| Open connections | One state | One more file | All states of 1,440 files, a day | Kept as below |
| --- | --- | --- | --- | --- |
| 100 | 40 KB | 0.2 s | 57 MB | 1 MB |
| 1,000 | 388 KB | 0.3 s | 559 MB | 10 MB |
| 16,384 | 6.3 MB | 1.1 s | 9.1 GB | 170 MB, and 6 MB for each gap |

**These states stay:** the two newest, that of each 64th member, the first and the last one of a group, and the one before each gap. The others are removed after the next file is published.

**A state is no dependency of a snapshot any more.** It may be absent. If it is there, it must have the SHA-256 that the receipt of its member has. No step says that it was removed, because a snapshot reads only the steps up to its own and
would not find that. The format of the steps does not change. `verify-workspace` knows which states must be there.

| Who | Needs | What changes |
| --- | --- | --- |
| The next file | The newest | `rotation.extend` refuses today if any earlier one is gone |
| A file that comes late | The state before its gap. Only a gap that was declared can be filled | It is there |
| A search and the list of snapshots | None | `open_snapshot` and `rotation.leftovers` report `snapshot_dependency_missing` today |
| A pin and a case | None | `case_operations.dependencies` names each file of a dataset today |
| Opening a session | None | `resolve` and `resolve_with_ranges` read the state of the member that they open today |
| `verify-chain` | None. It makes all of them again from the first file | It compares the SHA-256, also of those that are gone |
| A program from before this change | All | It refuses the snapshot. `restore-states` makes them again, from the nearest one before, over at most 63 files: 47 seconds with 16,384 connections, 10 with 1,000 |

**A snapshot's files are looked at once for each process,** and not for each page. A new step looks only at the files that it adds. Opening evidence and `verify-workspace` look at the files that they read, as today. A file that goes missing while the program runs is found then.

### 7. Space and versions

| Kind | Budget unless set | At the limit |
| --- | --- | --- |
| Captures and native index | The workspace less all others | The import stops and says so, or whole groups go by the [rule of today](../product/RECORDER.md#give-up-old-files-by-a-rule) |
| Catalogs | 256 MiB in all | The one of the oldest group goes, and its times say "not listed. List again". If only the newest is left, it takes no more files, and later ones say the same |
| Rows, with the tails | 1 GiB, as today | The oldest closed files go. Their parts stay in the catalog and are `gone` |

**Only captures and their index can stop a recording.** What can be made again never does.

| Format | Today | Then | An earlier program |
| --- | --- | --- | --- |
| Rows | `search.v1` | `catalog.v1/`, `rows/` | Goes on with its own `search.v1`, or makes it again. Both can lie side by side |
| Native index | All states | Few | Refuses the snapshot until `restore-states` has run |
| Name of a replay | With maps | Without maps, with what waits | Makes its own names. Evidence that can be made again is made again |
| Page of a search | `search-result` | A new version: `evidence` instead of the single references, then what is not there, no total | |

**A new version of the program that decodes is a new analysis.** The owner should know what that costs:

- What fits into 1 GiB is decoded once more, about 11,000,000 requests. That takes about 45 minutes with four helpers, if nothing else runs (calculated from [STATUS](../STATUS.md)). The newest comes first, and a search says what waits.
- Earlier snapshots keep the rows that are there, but nothing more can be decoded for them.
- With part two, a connection that was open where a group is gone does not know any more what waited there. Its first replies may stay "not known" for long, because silence does not end a connection ([ADR 0008](0008-what-is-certain.md)).

## Invariants

| What always holds | Test that shows it |
| --- | --- |
| **A snapshot shows only rows that are true for it, each once, and gives a reason for each other one. No reason says more than is missing** | The model: 400 random histories in each run of the tests, 20,000 were tried once, with files, gaps, late files, other ports, snapshots that are given up, also halfway, late planning and decoding, removed rows and lost catalogs. Then the same histories against the product, compared with the model after each step |
| A walk that says "complete" showed every row, and one that did says so | The same. A page is read between any two events |
| Each rule of [part 1](#1-what-a-snapshot-sees) is needed | The model without it shows a wrong row, a row twice, or a row that is missing without a word |
| The same rows as from the documents, for every fixture and random connections, filters and orders | Both stores get the same results. All pages together equal the sorted list of today |
| `groups` and `words` leave out only what cannot match | The same search with and without them |
| After a kill at each step, a start gives the state before or after it | Kill at each commit, rename, sync and unlink, and fill the disk there. Compare all answers with an undisturbed workspace |
| A catalog made again gives the same answers, or says what waits | Delete it after each file |
| A state that was made again has the SHA-256 of its receipt | Remove each state. Fill each gap |

The model takes from the planner which parts there are and what is settled. It does not have: the tail, closing a file, the budgets, parts that failed, another version of the program, a crash between two commits other than an undo that is cut short, filters, a time limit for a page, and register maps. These have only the tests that are named here.

## Order

Each step is one change that can be reviewed at once. No step removes a store, a limit or a statement before the next one answers every question that it answered.

| Step | Done when | Way back, and what happens to workspaces, cases and pins |
| --- | --- | --- |
| 1. Few states | Each reader in [part 6](#6-the-state-after-each-file) works without the states that go: search, import, list of snapshots, pins, cases, sessions | `restore-states`. Only new files are affected until `thin-states` is called |
| 2. Look at files once | The second page of a snapshot with 10,000 files takes no longer than with 100. A new file looks only at its own | None |
| 3. Catalog of sessions, with marks | The list, its filters, 13 orders and pages are the same as today, also for older snapshots, with 200,000 sessions. A new file takes at most about twice as long after 1,000 files as after 10. Going back halfway is found | Delete `catalog.v1`. It is made from the native index at the first start |
| 4. **Native planner:** "settled by" and "still waits" | `pcap-session parts` says for each part which member settled it, and in `later` which requests wait and which were left without a reply. If a recording is cut after any file, two parts with the same name have the same rows. In the same change maps leave the name, so all names change only once | Replays are planned and decoded again, as after each change of the format. Cases and pins keep their own copy of the evidence |
| 5. Planned parts in the catalog | `parts` and `work` are written, and agree with what `search.v1` has. The histories of the model for one group run against them | Delete `catalog.v1` |
| 6. Rows name their evidence | Rows are still documents, but have `evidence` instead of each reference. Opening a row, cases and pins work as before | Rows are decoded again |
| 7. The typed format | Writer and reader for all relations: Modbus, the points of DNP3 and IEC 104, findings. The tests compare it with the documents. The product does not use it | Nothing to undo |
| 8. Publishing | Tail, closing, budgets, full disk and kills, in tests only | Nothing to undo |
| 9. The switch | Everything that [reads `search.v1`](#who-reads-searchv1-today) asks the typed rows by the same calls, with the same limits, and gives the same answers. **Decode and search again** brings back what is `gone` | An earlier program goes on with `search.v1`. It goes once each part of the newest snapshot is `there`, `failed` or `gone` |
| 10. Coverage | A search of today has [each line](#when-the-answer-is-not-all-there) of what is not there, from the catalog, and `count-transactions` | None |
| 11. Pages | Walk and cursor. Only now the limits of 4,096, 16,384 and 65,536 and the total go | A cursor of today ends with `restart_query` |

- Steps 1, 2 and 4 depend on nothing. Step 3 needs none of the others.
- Two stores are written at once only in tests. In the product, dense traffic leaves no time for it.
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

### What part one keeps ready

| Format | Has already |
| --- | --- |
| Catalog | Its own marks for each group, the first member and the header of its store. A catalog can always be made again, so part two may add tables |
| Files of rows | One group each. `member` is the number that the declaration gives. Today each group begins with 1 |
| Row | `answered_later` and `asked_earlier` for the two halves of a pair, and a name that needs no other group |
| Cursor | Recording, member, frame and offset, and the identities of all catalogs |
| Case and pin | `evidence` with the name of the replay, which names its group and members. So it can be told later which groups a case needs |
| Removed states | The last one of a group stays |

# Part two: designed, not yet decided

Each part here needs a decision or a measurement first. Nothing in part one waits for it.

| Part | Before it is decided |
| --- | --- |
| [Groups that go on](#groups-that-go-on) | Silence no longer ends a connection ([ADR 0008](0008-what-is-certain.md#order)). Measure how long the start of a group takes, and how large it is with 16,384 open connections. The owner decides if a late file for an earlier group may be refused |
| [Rules by time and bytes](#rules-by-time-and-bytes) | The owner says how much to keep. Tell reliably which groups the cases and pins of today cite |
| [Pack files](#pack-files) | Measure how fast a member is read from a pack, and how many files a week really has |
| [Backup that adds](#backup-that-adds) | Measure how long the first and a second backup take, and how long the lock may be held |
| DuckDB with Parquet instead of SQLite | It may be installed, and answers the same questions of the benchmark |

### 8. Storage groups

#### Groups that go on

The declaration of a group that goes on is `pcap-evidence.capture-chain.v2`. Its header has two more fields:

```json
{"capture_point": "...", "epoch": "...", "interfaces": [],
 "first_member": 1025,
 "predecessor": {"header_sha256": "...", "member": 1024, "receipt_sha256": "...", "checkpoint_sha256": "..."}}
```

- Epoch, numbers of members and identities go on. None of the identities names the group.
- A group goes on only if the epoch and the interfaces are the same and the member before is there. A declared gap at the border is a member as in a group. Another run of the recorder begins anew.
- The group before is closed with a last step. One group has at most one successor.

**A result belongs to the group of its packets, always.** Every border of groups is a border of parts, and a replay reads one group only. Without this a part has no limit in files, because parts end only by packets and bytes, and the
planner reads a connection from its first file to open any row, so nothing could be opened once the first group is gone.

**The start of a group** is in its store, in `ledger/start`:

| What | For |
| --- | --- |
| The last state of the group before, by the SHA-256 in the header | The native index |
| For each analysis and open connection: the next sequence numbers, the requests that wait, and the bytes of a message that has begun, each with its place. Or that this is not known | The planner |

- The planner's part depends on ports and programs, so each analysis has its own. It is made from the group before, by its own start and its packets.
- **A group plans nothing for an analysis before its start is written, and a start is never replaced.** Other ports need all starts from the first group on. That is about 2.5 minutes for a full group with 1,000 packets a second, and 25 minutes for a week (calculated).
- If the group before has gone without leaving it, the start says "not known what waited" for each connection that was open. This goes on into the later groups, until the connection ends or a gap comes. The model found that it must: a reply can also belong to a request two groups before.
- A message that crosses the border is a row of the group in which it ends.
- As long as the group before is there, `verify-workspace` makes the start again and compares it. Afterwards it is known only by its SHA-256, and the evidence says so.

**What became of a request over the border.** Its row stays in its group, and nothing is decoded twice. The next group plans it with its own parts and has a row in a further table:

| `outcomes` | Columns |
| --- | --- |
| | Analysis, name of the request, session, `open`, `answered_later`, `unanswered` or `unresolved`, place of the reply, `since`, `until`, settled by |

- Each request in the start gets such a row, also as long as it is `open`. Then the group after that has it in its own start, and says more. The rules for marks are those of [part 1](#1-what-a-snapshot-sees).
- The page joins the two by the name of the request, and the last group that knows of it counts. A filter for the outcome must do the same, so it cannot leave out a result with a request that is `open` at the end of its group.
- **Until the next group is listed and planned, the group before answers for it,** and for its open connections: "as of file 1,024". They never vanish from the list.
- Opening the row shows the evidence of the request. Opening the outcome shows that of the reply, from the other group.
- The filter `answered_later` of today stays a different word from `answered`, so that a row says which evidence it needs.

What assumes today that members begin at 1:

| Where | Today | Then |
| --- | --- | --- |
| `declaration.rs` | `sequence` is the place in the list plus one | Plus `first_member` |
| `chain/cursor.rs` | The first page begins at 1. A page has 64 members | At `first_member`. Pages keep their borders at multiples of 64 |
| `rotation.key`, `rotation.place` | Capture point and epoch | And `first_member` if it is not 1. Stores of today keep their names |
| `rotation.expand`, `snapshots._receipts` | Rows 1 to the count | From `first_member` |
| `snapshots.build` | One input for each capture point and epoch | One for each `first_member`. The ranges of one epoch must be linked and may not overlap |
| `basis._Chain` | Looks for the earlier states of a session in the same chain | Begins with the sessions of `ledger/start` |
| `recorder.epoch`, `follow._inputs` | The epoch is made from the first file of each group, and checked against it | It comes from the header. The first file is checked in the first group only |

**What is lost:** today a file that comes late for an earlier group is taken in. For a group that has a successor it is refused with `late_member_outside_horizon`, because all later groups would have to be made again. A person can import it as a capture of its own.

**Two limits change:** a group no longer ends after 65,536 pairs of a connection and a file, which 1,000 busy connections reach in about an hour. And a workspace may have more than 64 groups. Groups that are there stay divided. The steps are the native format, then the readers, then the recorder.

### 9. Removal, pack files, backup

#### Rules by time and bytes

- **A rule** has any of: at most so many days, bytes or files. The oldest groups go until all hold. Days count from the last packet of a group to the last one of the recording, so a wrong clock of this computer removes nothing. The newest group stays.
- **A case or a pin holds only the groups that have packets which it cites**, with the reply if that is in the next group. Today it holds its whole snapshot, so one old case would stop every rule and then the import. The snapshot still opens, and says `expired` for its other groups.
  If nobody can tell what a case or pin of today cites, it holds all groups, as now. A **hold** is a pin on a time range with a reason. Only a person removes it.
- `expire --preview` gives the list: groups, times, bytes, what holds the others. `expire` takes the SHA-256 of that preview and refuses if it no longer fits. The recorder's own files are never touched.
- **What was removed** is a document that the manifest cites by its SHA-256: recording, first and last member and time, count of files and sessions, header, last receipt, the rule and when. The next group must have a start for each analysis that a kept snapshot has, before anything goes. Then the catalog goes, then the files of rows, then the store.
- A page says "everything before Monday 10:00 was removed by a rule". Only a backup brings it back.

#### Pack files

A workspace may have 262,144 files and directories, and a recorder file takes 19 to 24: about 10,000 of them, a week with one a minute. So 64 closed members are put together in one file with an index. Then a recorder file
takes about 1.4, and the limit is near four months (calculated). All native programs that open a member must read both forms. In the same step the lines of a session after its first leave out what does not change
(addresses, scope), about 40 % of them (calculated from one line).

#### Backup that adds

```
objects/<first two digits>/<SHA-256>   each file once
backups/<number>.json                  path, size and SHA-256 of each file, and the SHA-256 of the backup before
```

- It holds the lock of the workspace, as today. Only what `objects` lacks is copied. Catalogs are copied with the backup function of SQLite. The tail, the open file of rows, plans and evidence that can be made again stay out.
- Each object is written under another name, compared with its SHA-256, synced and renamed. `current` is read last. `backups/<number>.json` comes after all others. Without it there is no backup. `backup --check` reads all objects again.
- **Restoring** goes to a new folder and compares each file. The parts in files of rows that are not there become `waits` in the catalogs. `current` comes last, and the folder gets its name when all is there.

# Numbers

## What was measured

One computer with 32 logical processors, 62 GB of memory and an NVMe disk, Python 3.14.4, SQLite 3.46.1. **Other work ran on it all
the time** (load 28 to 42, in the earlier run up to 93). So each value is the middle one, with the lowest and highest where it matters. The rows are copies of real ones from a small capture, with other numbers:
200 connections, 500 requests a second, reads of 10, 2, 1 and 1 registers, 2 % writes, some refused or without a reply, 600 requests in each result. The files are closed after a tenth of the requests, or at the next commit of 50 results.
"First" is a new process after the files were dropped from memory (3 tries), "again" the same question in the same process (9 tries). "Again" may use what is in memory by then: which results of each file can match.
The documents are those of today without the limits of a real search, which stops earlier and says that it is incomplete. The typed layouts do not have the small document of each result, and the documents have no findings. All layouts had to give the same rows, and did.

| 100,000 requests | Documents, as today | One file, by time | One file, by result | **Files, by result** | The same, a tenth replaced |
| --- | --- | --- | --- | --- | --- |
| Write 1,000 requests | 80 ms (78 to 91) | 29 ms (26 to 31) | 19 ms (16 to 25) | 29 ms (29 to 34) | 25 ms (23 to 27) |
| Bytes for a request | 795 | 185 | 93 | 93 | 107 |
| Remove the oldest tenth | 82 ms, gives back 0 % | 282 ms, gives back 0 % | 86 ms, gives back 0 % | 31 ms, gives back 24 % | 35 ms, gives back 23 % |
| Newest 100 messages, again | 4.6 s (4.0 to 5.3) | 1.0 ms (0.8 to 1.4) | 2.2 ms (2.0 to 4.1) | 2.1 ms (1.8 to 2.9) | 1.9 ms (1.7 to 2.3) |
| One of 200 devices, again | 52 ms (48 to 62) | 0.7 ms (0.6 to 1.0) | 1.0 ms (0.9 to 1.2) | 1.1 ms (0.8 to 1.2) | 1.0 ms (0.7 to 1.1) |
| One value that every file can have, again | 3.8 s (2.8 to 5.1) | 5.4 ms (4.9 to 7.9) | 11 ms (8.7 to 13) | 10 ms (6.8 to 11) | 7.8 ms (6.7 to 11) |
| A range of two such values, again | 4.0 s (3.0 to 4.6) | 141 ms (124 to 148) | 226 ms (194 to 302) | 205 ms (192 to 230) | 175 ms (167 to 194) |
| Page 100 of all messages, again | 4.1 s (3.5 to 4.8) | 1.1 ms (0.8 to 1.3) | 4.4 ms (3.4 to 7.3) | 3.6 ms (2.4 to 4.0) | 2.5 ms (2.0 to 3.7) |

In the last column every tenth result has an end, and a later mark sees another one in its place, in a file that is still written while others read it. This costs a page nothing that can be seen.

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
| First page of sessions at most 1 s | Met by the catalog in every order that was tried: at most 10 ms with 61,000 sessions. Only an old snapshot among 1,000 kept ones took 1.1 s. Today's page also looks at all files of the snapshot. Without step 2, this alone passes a second at about 5,000 files (calculated) |
| Evidence at most 2 s | Not changed by this decision. [STATUS](../STATUS.md) has the numbers |
| Repeated search at most 3 s | Met by all questions but one: a range of values that every result can have. It reads all messages with this register, and took 2.0 s for 1,000,000 requests, and in an earlier run 6 s for 5,000,000. For reads of 125 registers it already takes 2.4 s for 100,000. Asked first after a start it takes 2.9 s for 1,000,000. That is why a page ends after one second and says how far it looked |
| A closed file searchable within one rotation, decoded within two | The catalog adds less than 0.2 s, and rows a few seconds, to what import and decoding take today. The whole way was not measured |

**The last part of an open connection** is replaced after each file. With 200 connections and 60 new
requests of each in a file, writing takes 114 ms for 1,000 new requests on average, until a part is full at 600. At 500 requests a second and one file a minute this is 3.4 s for each file, and decoding takes about 22 s (calculated).

## Limits that remain

| Limit | Number | What a person sees |
| --- | --- | --- |
| Rows of all recordings | 1 GiB unless set. About 11,000,000 requests of this mixture, 6 hours at 500 a second. The documents of the same rows would be 45 minutes. Reads of 125 registers: 2,900,000 | "Not here any more", and a button to decode a time again |
| Decoding of many slow connections | With 1,000 connections and 500 requests a second about 80 s for each minute (calculated), because each last part is decoded again | How much waits, and since when. It grows |
| Catalogs | 256 MiB: about 500,000 sessions with one part each and two snapshots (calculated). Each further kept snapshot adds the sessions that changed since | "Not listed" for the oldest times. The recording goes on |
| Files and directories of a workspace | 262,144: a week with one file a minute | The limit by name, as today. A rule by files keeps below it |
| Groups | Each cuts all open connections, and there are at most 64, until part two | As today |
| Sessions in the native index | 1.4 KB for each connection with traffic in a file: 2 GB a day for 1,000 connections and one file a minute. For slow polling that is up to 8 times the captures | It counts as native index in `storage`, and goes with its group |
| Topology, quality, baselines, timelines and exports of all sessions | 65,536 sessions, until each reads the catalog | The refusal of today, and only there |
| Times | 64 bits, the years 1677 to 2262 | Rows outside come first or last. The exact time is shown |

## What was not measured

- The sketch is not a product: one process, no HTTP, no rows of points, no register maps, no planned parts, and no writer beside the reader.
- Kill tests and a full disk. Only single facts were tried: that a file cannot be closed in its place while it is open elsewhere, and that `VACUUM INTO` can.
- The model shows that the rules fit together. It does not show that a program follows them, or how fast it is.
- Real traffic. The values and the sequence numbers are regular, so compression looks better than it will be. Typed rows are not compressed.
- A slow disk. "First" is a new process, after the files were dropped from memory.
- **DuckDB with Parquet, the other choice of ADR 0007.** It is not installed here, it would be a new dependency, and nothing may be downloaded for this. So SQLite is enough for what was measured, but the comparison is open.
- 5,000,000 requests, and the states of [part 6](#6-the-state-after-each-file), were not measured again for this version. 16,384 connections were tried over 10 files only.
- All of part two. Its numbers are estimated or calculated. Only its rules for requests over a border are in the model.

## Alternatives

- **Larger limits for the documents.** A page would still go through all of them: 4.6 s for 100,000 requests, and in an earlier run 55 s for 1,000,000.
- **One file for all rows.** Once it is in memory it is as fast. But removing the oldest tenth of 1,000,000 requests takes 122 ms instead of 16 ms, and gives no space back until the whole file is packed again.
- **Rows in order of time.** See [above](#2-rows).
- **A list of results for each snapshot**, as now. It gives the reader the same, but the whole list is written again with each file.
- **One catalog for all groups.** Then data that can be made again would stop the recording at its limit, and one damaged file would be the loss of all.
- **One time for each connection, before which all rows are there.** Decoding begins with the newest part, so this time would hardly move, and a long connection would wait for ever.
- **Removed rows wait to be decoded again.** Then the background would bring back the oldest rows, and push out newer ones for them.
- **Rows with the references.** They would take six times the space, for digests that are only used once a row is opened.
- **States compressed, or only the changes between them.** 0.8 GB and 0.2 to 0.7 GB for a day with 16,384 open connections, instead of 170 MB. It needs a compressor in the native programs, or a second format in which one damaged change loses all after it.
- **Only the newest state.** Then a late file makes the whole group again, about 13 minutes.
- **A group that decodes again what was open in the one before.** The rows of one request would then move from group to group, and need the captures of all of them.
- **One group without an end.** What one index can be checked and removed in is a group.
