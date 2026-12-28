# Sessions across rotated captures

Use a chain when one capture point produces a sequence of sealed files. An
isolated [build](CONTRACT.md) still treats each file as its own epoch. The
index never infers rotations from names, timestamps or matching endpoints.

## Declaring a rotation

Write a [declaration](../schemas/capture-chain.v1.schema.json) in UTF-8 JSON.
The reader accepts optional header and member digests and checks any supplied.
The [example](../../crates/index/tests/fixtures/schema_samples/capture-chain.json)
shows the canonical projection. Use a new 32-byte epoch identifier when
capture restarts or a committed mapping changes. The Rust API can also seal
the declaration with `Declaration::write_new`.

- Give the capture point's logical interfaces in increasing ID order. Include
  each link type and the name when known.
- Give consecutive members starting at one. Declare even a missing member.
  Each has a distinct object version, an optional expected SHA-256 (null when
  unknown) and mappings in local section and interface order. In classic PCAP
  the local pair is (0, 0).
- A file must account for its mappings and agree on link types and recorded
  names. Two interfaces in a section cannot share a logical ID. Session scope
  uses section zero and the logical ID. Physical ordinals and byte offsets
  remain available from that member's range index.

The file limit is 8 MiB, with up to 4,096 logical interfaces, 16,384 members
and 65,536 mappings in total. The declaration may grow by appending entries.
Every checkpoint binds the header and the whole declaration prefix through
its member. Changing an earlier mapping invalidates resume, even when the
latest entry still matches.

## Local ingestion

Place sealed captures in `sources/1.pcap`, `sources/2.pcap` and so on. The
reader detects classic PCAP or PCAPNG by content. These commands illustrate
a missing second capture that arrives later.

```sh
pcap-index chain chain.json index sources
pcap-index chain-gap chain.json index 2 60 60
pcap-index chain chain.json index sources
# Once sources/2.pcap is available
pcap-index repair-chain chain.json index sources 2
pcap-index verify-chain chain.json index sources
```

`chain` starts at the next uncommitted member and stops at the first absent
file. An out-of-order notification can wake it without changing that order.
`chain-gap` records an explicit boundary only when the supplied elapsed wait
meets the supplied threshold, in the same units. The caller measures the wait.
A repair builds a replacement suffix while readers use the old revision.
See [cursor history and retention](CURSOR.md) for the switch, the three
repair budgets, pin decisions and caller duties after contention. Outside
the horizon the CLI reports `late_member_outside_horizon` with a standalone
receipt, leaving the chain unchanged.

## Session and frame coordinates

Identity uses the [single-file encoding](CONTRACT.md) with the declared
capture point, epoch, birth member, SHA-256 of the birth source, birth
frame within it and logical scope. A reused tuple can start a new generation.
A predecessor link indicates possible continuity across a cut, never shared
ownership of the new frames.

A [segment](../schemas/session-segment.v1.schema.json) is the session state
through this member. Counts and first and last frames are cumulative. To
translate a member-local ordinal to a chain frame, add `frame_base`. The
`frames` slice names **only this member's local ordinals**. Use its object,
source digest and sealed range index to check the original records. Never
sum cumulative counts across segments. An open session emits a segment when
it receives frames or participates in ambiguity in this member. A closing
segment can contain zero local frames. A gap instead writes
[closure rows](../schemas/session-closure.v1.schema.json).

A forward TCP sequence gap at rotation marks the affected segment. A
[clock that was set back](#a-clock-that-was-set-back) ends all carried sessions but the
TCP connections that show that they go on. If a previous time
exists and the next file starts with an untimed packet, ingestion refuses
with `chain_untimed_start`. A committed gap resets the time comparison.
Fragment sets end at each rotation. An unfinished set is accounted for in
that member's unassigned frames and cannot acquire later contributors.

## Resume and audit

The [member index](../schemas/member-index.v1.schema.json) uses the ordinary
output layout with segment rows. Its run key includes the cumulative
declaration, profile, format revision, producer revision, gap flag and
preceding checkpoint. The [chain receipt](../schemas/chain-receipt.v1.schema.json)
also covers the checkpoint and the hashes of the files present, including
the member index for a capture. A gap has only closures and its checkpoint.
The receipt counts forgotten predecessor links, including those evicted by
the gap itself.

The [checkpoint context](../schemas/chain-checkpoint.v1.schema.json) binds
the source, member and preceding state. The ledger keeps session counters,
birth coordinates, TCP handshake and sequence state, idle and eviction order,
bounded predecessor links and at most an undecided probe prefix per direction.
Decided probes retain their verdict only. Streams, fragment payloads and
application decoder state do not cross a rotation. To decode across files,
a reader needs the original records. The profile includes all settings
that can change assignments, including the ledger policy and maximum open
sessions. Under [tracker mode](CONTRACT.md#tcp-policy), each TCP direction
with payload or a FIN and no SYN carries two additional little-endian
`u32` sequence positions after the generation state, in direction order.
These range endpoints allow a first SYN in a later member to check the
earlier assignments. A declared gap at a member boundary still closes the prior
identity. After the predecessor links a checkpoint can have one more part: which numbers the
unseen side of a TCP connection [had come to](CONTRACT.md#silence-of-a-tcp-connection), and which
connections wait for their next packet after the clock was set back. A checkpoint with this part
has version 2, and all others keep version 1. This program goes on with both. One that knows only
version 1 refuses version 2 with `checkpoint_seal`, and nothing is lost by that: the newer program
can still go on. This program refuses versions it does not know with `unsupported_version` and
`checkpoint_version`. Completion budgets such as sort memory can change on retry.
A checkpoint body is limited to 256 MiB and a receipt to 256 KiB. Each
member has a separate work budget. Total retained output grows with members,
revisions and interrupted work.

### A clock that was set back

The clock was set back before a member if each of its first 64 packets that have a time is more
than a second earlier than the last one of the earlier members. Less is no other clock, because a
recorder can write packets a little out of order, single packets can have a wrong time, and each
interface can have a clock of its own. If the last packet of a member is more than `--idle-ns`
later than the one before it, that one counts. Files in the wrong order look the same. So the
receipt says `time_reversal`, and no time tells any more what belongs together:

- A TCP connection that could go on after a silence waits for its next packet, also over several
  members. It goes on if that packet is no SYN, starts exactly at the end of what its side had sent
  and acknowledges exactly what the other side had sent. The index must have seen the end of both.
  Which packet came first is then told by these numbers.
- With any other packet, a retransmission or a keep-alive included, the connection ends with
  `end.reason: chain_boundary` in the member of that packet, and the packet begins another session with
  a `possible_predecessor`. The connection can be the same, but nobody can show it.
- All other sessions end there. So do all TCP sessions in tracker mode.

A file in the wrong place has the numbers of an earlier or later time, so most often nothing goes on with it. It
can happen if the connection had no data in between, or if a device begins each connection with the same numbers and both
files have it at the same place. The index then calls two connections one. A reply that has an earlier time than its
request is therefore [never certain](../search/TRANSACTIONS.md#how-sure-a-reply-is). The times in a segment stay those of the packets.
`first_timestamp_ns` and `last_timestamp_ns` of a session that went on are the earliest and the
latest of both clocks, so they do not say how long it was. Its `tcp.anomalies` have
`capture_clock_reversal`.

Use a trusted, immutable local store on one filesystem supporting hard links.
Workers stage under `work/`, bind the object version, sync files and publish
under `prepared/<receipt digest>/`. An immutable `ready/` marker permits
retry after preparation. Retry checks the source hash and all artifacts
before reuse. Only a successful cursor swap publishes the result to readers, and before it the
new checkpoint is read back. If a prepared member has a ledger that nobody can go on from
(`checkpoint_ledger`), it was never committed, and a retry makes it again.
A process exit can leave scratch files or unreachable prepared objects.
There is no automatic garbage collection. Keep the binding and cursor
directories intact.

Normal resume trusts the committed checkpoint and needs no earlier capture.
`Chain::resolve` takes an explicit revision and member and checks the named
artifacts. `verify-chain` reads the current revision's sources in order,
regenerates the outputs and checkpoints in scratch, and compares the sealed
digests without creating source bindings or publishing cursor changes.
A divergence during replay reports the member in the error offset. A chain
diverges without any damage if an earlier program of the same format revision
made it and that program [ended a session differently](CONTRACT.md#known-limits):
it cut sessions with packet times after `--idle-frames` packets of others, ended open TCP
connections after `--idle-ns` without a packet, left out the packets of a connection whose numbers
were near those of the one before, cut where a file began a little earlier than the one before
ended, or ended every connection where the clock was set back.

The older checkpoints also lack the part of version 2, so a chain diverges at the first member
where this program writes one. That is a member at whose end the ledger has a TCP session with a
direction that has no payload and no FIN so far, whose other side acknowledged more than the first
number that the index knows of it, or acknowledged anything if it knows none. An ordinary example is
a connection from before the recording whose request is in the first file and whose reply is in the
second. A chain without such a member, and without one of the differences above, does not diverge.

Hashes detect changes relative to trusted inputs. They cannot establish capture
completeness or the identity of the party that supplied the files.
