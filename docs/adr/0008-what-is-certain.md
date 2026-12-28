# ADR 0008 — What a connection is, what a missing reply means, and what may be claimed

Accepted as the plan. Each part says whether it is built. This extends [ADR 0001](0001-evidence-policy.md)
and [ADR 0007](0007-long-recordings.md). It replaces one sentence of ADR 0007: an alert may no longer rest
on a row alone, see [claims](#5-a-claim-rests-on-evidence-that-was-made-again).

## Problem

Limits of the program decide facts about conversations:

- A pause of two minutes ends a connection. A control computer can be silent for longer and go on.
- A new storage group ends every connection, because 1,024 files are enough for one group.
- A part of a long connection, or the end of the recording, turns "no reply so far" into "nobody
  answered".
- One word carries several statements. A row says `rejected` although the refusal can belong to another
  request, and an answer calls a write `verified` although it does not say which part of it is.

## Decision

### 1. Names belong to what was seen

| Thing | Name | Never part of the name |
| --- | --- | --- |
| Recording | Capture point and the name that its description gives this run of the recorder | Storage group, workspace |
| File | Number in the recording, object name, SHA-256 | Its place in a group |
| Packet | File, number in the file, offset | Session, part |
| Connection | Capture point, address scope, first packet | Group, the time when it was imported |
| Message | Connection, first byte in the capture, side | Part, decoder run, version of the row format |
| Value | Message and place in it | The request that it is thought to answer |
| Pair | The request, and which reply. It can change with later files | A message |

A copy that the network sent again is a second packet of one message. The same packet seen at two capture
points stays two observations.

### 2. Silence does not end a TCP connection

| What comes after a long silence | What it is |
| --- | --- |
| A packet whose byte numbers go on where both sides were | The same connection |
| A packet that goes on after a hole | The same connection, with a gap. Nothing after the gap is certain |
| A first packet (SYN) with new numbers, accepted by the other side | A new connection |
| A packet that fits nowhere | A new connection whose beginning is not known |

The time without packets only decides **which state goes first when room is needed**. A connection that both sides
closed, or of which the recording has neither data nor the first packets of both sides, goes after two minutes. An open one
stays, and goes only if there is no room for it, the one that was silent longest first. The next connection on the same
addresses then names it as its predecessor, and says that what lies between is not known.

"Goes on where both sides were" means that both byte numbers of the packet are at most the largest span (4 MiB) away
from the last ones of the connection. Two unrelated connections meet this by chance about four times in a million,
and only if the first packets of the second one are missing. If only one side is known, that is one time in 500.
That holds for numbers that begin at random, as they should. A device that begins with the same ones after each start can
seem to go on with its old connection, and nothing in the packets shows the difference.

There is room for 16,384 connections that were silent for more than two minutes, and for 262,144 sessions in all. Each
one that stays costs about 350 bytes in the state saved after every file.

UDP and the other transports have no byte numbers. They keep the time as their limit, and the name of that
limit is `idle_time`.

### 3. What became of a request

One word, and it says no more than the capture shows:

| Outcome | Meaning |
| --- | --- |
| `answered` | The reply is there, and it can belong to no other request |
| `exception`, `rejected` | The same, and the reply refuses the request |
| `candidate` | A reply is there that can be the one. What it says stands beside it, as a statement about the reply |
| `ambiguous` | Several requests or replies fit, and nobody can tell which |
| `open` | No reply up to the end of what is recorded, nothing is missing, and the connection has not ended |
| `unanswered` | No reply, nothing is missing, and the connection ended after the request |
| `no_response_expected` | The request asks for none |
| `unresolved` | Something is missing or cannot be read, and it could have the reply. A time in which the recorder is known to have stood still counts like a missing file |
| `answered_later`, `asked_earlier`, `no_request` | Where the other half is, or that there is none |

- `open` says until when: the last packet of the recording that was looked at. A search for requests without a reply finds
  both `open` and `unanswered`, and shows how long nothing came.
- A later snapshot can turn `open` into anything else. The earlier snapshot keeps saying `open`.
- The end of a file, a part or a group is never the end of a connection.
- `unanswered` is a statement about the capture. It does not say that the device got the request.

### 4. Six statements that are kept apart

1. The bytes are those that were imported, and are still there.
2. The message begins and ends here, and says this.
3. This side asks and that side answers.
4. This reply belongs to this request and to no other.
5. A second program made the evidence again from the packets and found the same.
6. All traffic that the question is about was looked at.

A search, a case, an answer and an alert name each of them where it matters, and never one word for all. A value
in a reply is certain by 1 and 2 even if 4 is not. Which register it is, is not.

**Only a proof makes a pair certain.** No number of good polls does, and no short time between a request and a
reply. After a loss a pair is certain again only if no other history fits the packets:

| Protocol | What proves it |
| --- | --- |
| All | A new connection from its first packet on |
| All | A place where the sender had confirmed every byte of the other side, no request can wait, and the last requests with all identifiers in use have their own replies |
| Modbus | As above. The number of a request alone proves nothing, because clients use it again |
| DNP3 | As above for the four-bit sequence number, for each station and each direction |
| IEC 104 | The send and receive numbers of both sides agree again, and no command waits for its confirmation or its end |

Time orders the possibilities for a person to look at. It decides nothing.

### 5. A claim rests on evidence that was made again

A row in a list is an index: useful to find something, and marked as not checked. Before a program says that
something **is so**, in a case, an answer, a finding of a baseline or an alert, the independent check has made its evidence
again and the rule was applied to that evidence. If there are too many, the program says how many were checked
and calls the others candidates. This replaces the exception for alerts in ADR 0007.

An alert says that something is new or more than before. So its evidence is every connection that can have a message
with its key, in the baseline and in its own time, and not only the messages that it names. The check reads
up to 256 of them for each run.

### 6. Groups are only places on the disk

A new group of the same recording names the last file of the group before it. If nothing is missing between
them and the interfaces are the same, it goes on with the state of the connections, and they keep their names.
A new run of the recorder, other interfaces or a clock that was set back begin anew. If a file between them is missing,
each open connection is marked until it is seen again, not only in the first file after the gap.
If the older group was removed by a rule, its connections say `expired` for what came before.

### 7. Two cables are one line only if somebody says so

ADR 0001 keeps equal addresses on different interfaces apart. That stays. The description of a recorder may declare that
two interfaces, or two recordings, are the two directions of one line. The program may point out that they
look like that. It never joins them by itself.

## Order

| Part | State |
| --- | --- |
| 2. Silence | Built, also for one direction only and after a clock that was set back between two files |
| 3. Outcomes | Built, in version 2 of the rows. What only the whole recording tells, a search adds: known stops of the recorder, missing files of other groups, files in the wrong order. A timeline does not have that yet. The random test in `crates/bundle/tests/it/truth/points.rs` compares them with what was said |
| 4. Statements | Built for rows, answers, exports, the timeline and the pages |
| 5. Claims | Built for answers, cases and alerts. What a device sent outside of every connection, and what the quality view counts, still come from one program |
| 6. Groups | The mark of a missing file stays until a connection is seen again. In another group the outcomes of a search count such a file, and a request that the next group can answer is `unresolved`. The mark in the sessions and exports of another group, and that a group goes on with the connections of the last one, are planned |
| 4. Proof after a loss | Planned after 3 and 6 |
| 7. Two cables | Planned |

**Moving over.** What was imported stays divided as it was, and earlier snapshots keep their names and
their words. Rows and plans are made again, under a new version of their format. The names of messages do not contain that
version. An earlier program refuses rows that it does not know.

## Alternatives

- **A longer limit than two minutes.** It moves the fault to the next slower device.
- **Certain again after some good polls.** A device that is one reply behind gives good polls for ever.
- **`unanswered` after ten seconds.** Slow devices and radio links exist. The time that passed is shown instead.
- **One group without a limit.** A group is what one index can be read and checked in, and what the disk gives back.
