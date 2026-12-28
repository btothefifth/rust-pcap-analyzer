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
| A packet that goes on after a hole | The same connection, with a gap. What comes after it is certain only [by proof](#after-a-loss) |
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
| `open` | No reply in what was recorded of the connection, nothing is missing, and no end of it was recorded |
| `unanswered` | No reply, nothing is missing, and the connection ended after the request |
| `no_response_expected` | The request asks for none |
| `unresolved` | Something is missing or cannot be read, and it could have the reply |
| `answered_later`, `asked_earlier`, `no_request` | Where the other half is, or that there is none |

- `open` says until when: the last packet of the recording that was looked at. A search for requests without a reply finds
  both `open` and `unanswered`, and shows how long nothing came. It calls that the end of the recording only if the
  snapshot has no later files of it.
- Whatever shows that a reply can be missing makes the request `unresolved`: the number of any packet of either side, also
  of one without data, and a message whose length is wrong, because it can cover the reply.
- A reset ends a connection only with the number where its sender had come to. The other side ignores one with an old
  number (RFC 9293, 3.5.3), and nobody follows the connection after it. So nothing before such a reset is `unanswered` or `open`.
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
reply. After a loss a pair is certain again only if no other history fits the packets. Time orders the
possibilities for a person to look at. It decides nothing.

#### After a loss

A request that the capture lacks can still wait. Then any later reply with its number can be the one to it, and a
device that is one reply behind gives good pairs for as long as it likes. The first draft of this decision wanted the
last requests with all identifiers to have their own replies. That is not a proof either, for the same reason.

What proves something is to **count what the missing bytes can hold**. The numbers of TCP say how many are
missing in each direction. The reader keeps what it knew before the loss, reads on behind the missing bytes with the same
rules, and is certain again from the place where all of this holds:

| What has to be known | How |
| --- | --- |
| Where the missing bytes end | At a message. A value inside a message can look like the beginning of one, so that message has to belong to one of the other side. DNP3 has checksums, and in IEC 104 both numbers of the message have to fit |
| Which requests are missing | A reply without a known request is to a missing one, and says how long that is: 12 bytes for a read. Once these fill the missing bytes of the client, there is no other one. In IEC 104 the numbers of the messages say how many are missing |
| Which requests got their reply in the missing bytes | All requests are known by then. If the longest replies to all but the one with the shortest cannot fill the missing bytes of the device, each of them has its reply there. If they can, all of these go on waiting |
| That nothing else is missing | Each side went on where the last known byte ended |

- A **waiting request** makes only its own number uncertain. A client that counts its requests has certain pairs
  again although one of them got no reply. For one that gives each request the same number, nothing is certain
  until that is explained, and maybe never.
- **DNP3 and IEC 104 stations also report without being asked.** So missing bytes of a station never prove that a
  request was answered in there. Those requests wait on.
- A **side that has not asked anything yet** can have begun to in its missing bytes, and nobody would ever know.
  All its later requests are doubted.

One reader decides this ([`Continuity`](../../crates/protocols/src/continuity/proof.rs)). The planner of long
connections begins a new part at that place and gives it a [start](../export/CONTRACT.md#parts-of-a-long-session), as for
any other part. The decoder and the second program need no new rule. A part that shows the loss keeps its candidates.

**What this assumes.** The first two are assumed without a loss as well, and there is no other one about the device. The last two
are about the bytes that nobody has:

1. A device sends at most one reply to a request, and none without a request or before it. A second reply to one request
   can take the place of the reply to a missing one.
2. A device answers only what it has got. A reply says up to which byte that is.
3. The bytes that are missing hold whole messages of the protocol. If the capture shows a message of the device that nobody can read,
   it can cover the reply to any request. Then nothing is proven about missing replies any more.
4. The numbers of TCP go on. A hole of more than 16 MiB is no explanation. One that is longer by a multiple of 4 GiB looks
   the same as the short one.

**What chance is left.** The first message behind the missing bytes can be a value that looks like one:

| Protocol | What a wrong place has to match by chance | About |
| --- | --- | --- |
| Modbus | The number, two zero bytes, the length, the unit, the function and the size of a request that waits, where a segment begins | 1 in 2<sup>64</sup> for each such request, if values have no pattern |
| DNP3 | The two first bytes, and the checksums of the head and of the data | 1 in 2<sup>48</sup> |
| IEC 104 | The first byte, the length up to the next message, and two numbers that fit the last ones | 1 in 2<sup>36</sup> |

These are estimates and were not measured. A segment has to begin at that value as well, which happens only if a message is
larger than a segment or a program sends it in pieces. Registers do have patterns. So a device that stores copies of
Modbus messages in its registers, and sends them in pieces, can deceive the reader.

**What stays uncertain.**

- A connection whose beginning was not captured. A request from before can wait, and there is nothing to count. The rest
  of a connection after a missing file is one of these.
- Two or more polls that are missing with both the requests and the replies, one after the other. Other requests of
  other lengths fill the same bytes.
- About 64 packets of a side after a loss. The missing packet can still come late, and only then is it called lost.
- Connections of up to 96 packets. They are decoded in one piece.

`continuity/proof.rs` tests this with connections made at random, in which the capture lacks packets of one side or both, and compares
each statement with what was sent. In 60,000 connections, 48,406 of them with a loss, none was wrong. 34,096 (70 %)
became certain again. Before, none did.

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
| 2. Silence | Planned first |
| 3. Outcomes | Built, in version 2 of the rows. The random test in `crates/bundle/tests/it/truth/points.rs` compares them with what was said |
| 4. Statements | Built for rows, answers, exports, the timeline and the pages |
| 5. Claims | Built for answers, cases and alerts. What a device sent outside of every connection, and what the quality view counts, still come from one program |
| 6. Groups | Planned after 2 |
| 4. Proof after a loss | Built. `crates/protocols/src/continuity/proof.rs`, `tools/tests/test_certain_again.py`. It does not depend on 6, which was planned before it |
| 7. Two cables | Planned |

**Moving over.** What was imported stays divided as it was, and earlier snapshots keep their names and
their words. Rows and plans are made again, under a new version of their format. The names of messages do not contain that
version. An earlier program refuses rows that it does not know.

## Alternatives

- **A longer limit than two minutes.** It moves the fault to the next slower device.
- **Certain again after some good polls.** A device that is one reply behind gives good polls for ever.
- **Certain again when a client has used all its numbers once.** The same device answers each of them, one later.
- **To let the decoder find the place.** It sees only the packets of one part, and there would be two programs that decide.
- **`unanswered` after ten seconds.** Slow devices and radio links exist. The time that passed is shown instead.
- **One group without a limit.** A group is what one index can be read and checked in, and what the disk gives back.
