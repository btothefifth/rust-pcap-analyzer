# ADR 0007 — Decode a long recording once, and keep what was found small

Proposed. The first four steps are built and a part of the sixth, see [the order](#order).
[ADR 0009](0009-storage-that-grows.md) says how to build the rest. This extends
[ADR 0005](0005-query-storage.md) and [ADR 0006](0006-rotation-store.md) and keeps both.

## Problem

ADR 0006 made the captures and their index grow with the traffic. Everything after that
still does not. Measured on one computer with 16 cores:

| What | Now |
| --- | --- |
| Decode 480 polls of 4 registers | 1.9 s, and 2 ms of it is decoding. The rest writes 27 MB of evidence, reads it again and checks it |
| Dense traffic, 500 polls a second | Falls behind with four helper programs |
| A connection that goes on for days | The planner reads all of its packets again after each new file |
| Workspace for 71 MB of dense traffic | 3.5 GB, most of it evidence that can be made again |
| Decoded rows | One database of at most 1 GiB. The oldest go when it is full |
| Old captures | Nobody removes them |
| Protocols that can be searched | Modbus |

Larger limits would only move these walls. The causes are four: the program makes the full
evidence of every message to find a few of them, it starts at the beginning again, rows are
stored as documents, and nothing says how long each kind of data is kept.

## Decision

### 1. One name for each thing that was seen

| Thing | Name | Stays the same when |
| --- | --- | --- |
| File | Object name and SHA-256 ([ADR 0006](0006-rotation-store.md#one-name-one-content)) | Always |
| Packet | Number of the file in its rotation, and of the packet in the file | Later files come |
| Connection | Capture point, first packet and address scope | It goes on |
| Message | Its connection, and the packet and offset of its first byte | It is decoded in other parts, by another program, or for a later snapshot |
| Value | Its message and its place in it | As for the message |
| Pair of a request and its reply | The request, or the reply if there is no request | As for the message. How sure the pair is can change when missing files come |

- A file that was missing can come later than the ones after it. What was two connections because of
  the hole is then one, so the connection after it, its messages and their pairs get other names.
  Earlier snapshots keep theirs. Nothing else changes a name.
- A row names what was seen and not the run that found it. The run is a property of the row.
- Each message has exactly one row in a snapshot. If its partner lies in another part, the row says so
  and does not say that there is none.
- A snapshot pins its files, programs and maps. A later snapshot can say more about the same message,
  and the earlier one still says what it said.

### 2. The index and the evidence are two things

One native program reads the packets of a part and makes the rows in memory. It also makes the
evidence in memory, to compute its SHA-256, and throws it away. The row store keeps the rows with
that digest.

The evidence of a message is made when somebody opens it, saves it in a case or asks a question
about it. That is the way of today: two native programs write it, and Python code that shares nothing
with them checks it against the packets. It must have the digest that the index named. If not, the row
is refused with `reproduction_mismatch`.

| | Index | Evidence |
| --- | --- | --- |
| Made | For all traffic, soon after a file comes | For what somebody looks at |
| By | One native program | Two native programs, and an independent check |
| Kept | As long as the policy says | A small cache |
| May a claim rest on it | No | Yes |

What this gives up: until now every row had been checked by a second program before anybody saw it. Then
a list can show a row whose check comes when it is opened. Three things make up for it. The tests
compare the rows of both ways for every fixture and for random connections. `verify-workspace` makes the
evidence of a sample again. And no case, and no message that an answer cites, rests on a row alone. An alert
does until somebody opens what it cites, because a run over a long time would otherwise make the evidence
of every alert. (Replaced by [ADR 0008](0008-what-is-certain.md#5-a-claim-rests-on-evidence-that-was-made-again): an
alert whose evidence was not made again is a candidate.)

### 3. Go on instead of starting again

Every part already declares what the packets before it say: where its first message begins and which
requests wait. That is all a decoder needs to go on. The planner that finds this out needs more: the
packets of the part that is still open, and what it knows of both directions. So it keeps a **checkpoint**
after the last packet of a file, with all of that. A run that goes on from there is the same as one that
never stopped, so no rule of the planner has to know about files.

- A checkpoint belongs to the exact files before it, by the SHA-256 of their receipts, and to the
  program and the size of parts. With anything else it does not fit and is not used.
- It is never evidence. Without one, the planner reads from the start. Both ways must give the same
  parts, and a test compares them for every place where a file can end. Whoever opens a message or saves
  it gets parts that the open workspace has read from the first packet itself.
- After a lost packet the next checkpoint says so. Nothing after it is certain, and the reason
  is kept.
- A rotation is divided into inputs of limited length. A connection that crosses from one to the next is
  two connections today. A checkpoint may cross only if the next input declares that it follows the
  first without a gap. Until that is built, the first message after the change says why it is
  uncertain.

### 4. Rows with the same columns for every protocol

Two kinds of rows, which Modbus, DNP3 and IEC 104 fill in:

- **Exchange:** who asked whom, when, for what, with which outcome, and how sure the pair is. A
  message that needs no request, such as an unsolicited report, is an exchange of its own kind and not
  a reply without a request.
- **Value:** which point of which device, its type, the value, its quality, the time that the device
  gives and the time of the packet.

A point has an address of its protocol: unit, space and number for Modbus, outstation, group and
index for DNP3, common address and object address for IEC 104. Each keeps its own columns, and a
query names the protocol. Rules of one protocol for pairs are never used for another.

### 5. Typed columns in files that end

Rows move from compressed documents to columns with types, in one database file for each stretch of
time. The file of the present is written. When its time is over it is closed, and never changes again.

- A search reads the summary of each file first, as it does with [outlines](../search/TRANSACTIONS.md) now,
  and then only the files and the columns it needs.
- It reads page by page with the last key as the place to go on. It never holds a list of all
  connections. The limits of 65,536 sessions go where the list goes, not by a larger number.
- To remove old rows, a whole file is deleted. Nothing has to be packed again.
- SQLite is the first choice, since it is there and works offline. Parquet with DuckDB stays the other
  one. The same questions on the same rows decide, by time, space, memory and what an installation needs.

### 6. Each kind of data has its own budget

| Kind | Can be made again from | Goes when |
| --- | --- | --- |
| The recorder's own files | Nothing. They are not ours | Never by this program |
| Our copy of a capture | The recorder, if it still has it | By the policy, and only if no pin, case or kept snapshot needs it |
| Native index and ledger | The captures | With its captures |
| Session catalog | The index | With its index |
| Rows and their summaries | The captures | By age, as whole files |
| Evidence cache | The captures | First, when room is needed |
| Manifests, pins, cases, names | Nothing | Only by a person |
| Journals and scratch | Nothing needs them | At the end of the step |
| Backup | It is outside | By its owner |

- [`storage`](../product/INVESTIGATOR.md#see-what-takes-the-space) shows the bytes and files of each
  kind, as the disk counts them, and the highest total. The evidence cache goes first when room is needed,
  then plans, then rows. Rows and plans have a largest size of their own. So the evidence cannot push
  out rows, and rows cannot stop an import. The files of a recorder leave room to search and to save a
  case.
- A policy says how many days or bytes of captures to keep. A **dry run** lists what would go and what
  holds on to the rest. What was removed is on record, so a search says that the time is `expired` and
  not that nothing happened.
- Removing the oldest files of a rotation needs a new first step in its store, which stands for all before
  it. Snapshots that need the old files hold them.

### 7. What does not change

A rotation is stored once and shared. A replay is named by the files that it reads. The outlines of rows
stay, and leave out only what cannot match. A pin or a case keeps what it needs. Every program works
under limits, and says when it reached one.

## Order

Each step is a change of its own, with a way back.

| Step | Done when | Way back |
| --- | --- | --- |
| 1. One row for each message, named by its place | Whole and divided connections have the same messages and the same names, with late replies, copies and losses | Rows are made again |
| 2. Rows by one native program | Its rows and digests are the same, byte by byte, as those of the present way for all fixtures and random connections. Dense traffic is decoded faster than it comes | Switch it off. The present way stays as the check |
| 3. Checkpoints | Every division of a rotation into files gives the same parts. The work for one more file does not grow with the files before | Delete them |
| 4. A report for each kind, and room for the others | Their sum is what the disk says. Filling one kind does not stop another | Report only |
| 5. Typed row files, for Modbus and then DNP3 and IEC 104 | The same answers as before, more than 65,536 connections, and measured times | Rows are made again |
| 6. Removing old captures by a policy | Nothing that a pin, case or snapshot needs is ever removed, also after a kill at every step | Off by default |

**Step 6 so far.** A recorder's description can say [how many files to keep](../product/RECORDER.md#give-up-old-files-by-a-rule).
Whole inputs go, so the store has the same format as before. It counts files and not days, because a clock can jump. The status shows
beforehand what will go, and afterwards what is still held and by what. Not built: a rule for single files
of an input, for bytes, or for rows apart from captures, and a search that says `expired` for a time that is gone.

**Moving over.** Steps 1, 2, 3 and 5 change only what can be made again. A workspace of today is opened as it
is, and its rows are made again when they are first needed. Step 6 changes the store. It gets a new
version of its format, and an earlier program refuses it by name. A backup from before the step
is the way back.

**Limits stay in force.** Work for a step is refused if its peak could pass the disk budget. The program
says which kind of data needs the room.

## Consequences

- Time and space for one more file depend on that file, not on the history.
- A search can answer from rows whose evidence is not there, and opening one takes one to two seconds
  while it is made.
- The native decoder becomes more important, because a mistake in it is seen only when a row is
  opened or sampled. That is why the independent check stays and stays independent.
- Old rows disappear before old captures do. A search in such a time says that it was not decoded and
  offers to do it.

## Alternatives

- **Make the present way faster.** The check in Python takes 1.4 of the 1.9 seconds, and it
  reads 27 MB for 480 polls. Twice as fast would not be enough for the traffic of one busy plant.
- **Keep no evidence digest in the index.** It would be faster still, by about a tenth of a second for
  each part. But then nothing would tie a row to the evidence that is made later.
- **A server database.** It would need a service on each computer and does not remove any of the four
  causes. It stays a choice for a shared installation.
- **Larger limits.** They cost memory and time, and the wall is still there.
