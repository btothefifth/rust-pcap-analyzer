# Session index contract

For a declared rotation, see [sessions across files](CHAIN.md) and the
[cursor contract](CURSOR.md). The single-file format remains independent.


`pcap-index build` reads one sealed capture once and publishes compact session
records for it: one record per TCP generation, UDP, ICMP or SCTP session, the
frames of each, the frames that belong to none, and a range index that lets a
byte-range read of any record be verified on its own. The code is
`crates/index`; the binary layouts are in [FORMAT](../FORMAT.md#run-directory-v1-pcap-index).

The index decodes no application protocol and reassembles no stream. It walks
the layers with `core::pipeline` (link, VLAN, tunnels, IP, fragments, transport
header) and runs advisory probes after transport assignment.

`pcap-index survey` reads a capture once without indexing it, and prints a
[`capture-survey.v1`](../schemas/capture-survey.v1.schema.json): its SHA-256, its first and
last time, the packets that were cut by the snapshot length, and its interfaces with
their names, packets and the drop counts of the last PCAPNG statistics block. A program
that [follows a recorder](../product/RECORDER.md) reads a file this way before it
declares it.

## Inputs

- **A versioned object.** `--object-store`, `--object-key` and
  `--object-version` name the exact bytes read. The index never fetches
  anything; the caller gives it a local path to those bytes.
- **Uncompressed PCAP or PCAPNG.** A gzip, zstd, lz4, bzip2 or xz file is
  refused by its magic (`bad_magic`, field `compressed_capture`). Supporting a
  compressed original is a separate decision.
- **Explicit budgets.** Every budget has a default and a flag; the defaults are
  in `pcap-index --help` and `IndexConfig::new`. A source longer than
  `--source-bytes` is refused before it is read.

## Memory

What a run holds at once, each bounded by a setting:

| Held | Bound |
| --- | --- |
| open sessions (fixed-size counts, endpoints, scope, and for TCP the header-only generation state with its deduplicated anomaly names) | `--max-sessions` |
| undecided TCP probe prefixes | at most `--probe-bytes` per direction of each open session, default 292, allowed range 1–292 |
| distinct FIN positions a TCP generation records before its SYN | `--tcp-provisional-fins` per generation; one more fails the run with `index_tcp_provisional_fins` |
| predecessor links kept after a ledger cut | `--max-sessions`; an older link is forgotten and counted in the receipt |
| IP fragment payload the core holds for reassembly | `--fragment-bytes` across all contexts (each of the `--tunnel-contexts` gets an equal share), with the core's set and per-set limits |
| the frame number and time of each fragment held, one map entry each | the same fragment limits: a held fragment carries at least one payload byte |
| sort items while they are pushed (session frames, unassigned frames, ended sessions) | `--sort-memory`, a third to each of the three sorts. A share is charged every payload byte and 48 bytes per allocated slot, used or not, plus room for one more item as large as any so far (the one being pushed when the buffer spills); the buffer grows only within that and is released when it spills a run to disk |
| sort merges | the same share: each run a merge reads is charged a read buffer (512 bytes to 8 KiB), the largest item sorted and a 256-byte slot, and the merge two more largest items (the one in flight while the next is read, and the one being pushed or last returned), so a merge takes as many runs as the share allows, at most 64. Runs of one level are merged into one run of the next as soon as there are that many, so the runs held at once grow with the logarithm of the items. A sort that spills without room to merge two runs fails with `index_sort_memory` |
| the frame-partition check | two thirds of `--sort-memory` for a sort of the assigned frames, which runs after the session sorts are done, and one frame from each of three streams |
| metadata entries of the range index | `--metadata-records` |

The session-frame and partition sorts hold 16-byte keys. They still charge
48 bytes per slot to preserve the spill threshold. Other sort buffers store
a key and a boxed byte slice (32 bytes together on x86-64) under the same
48-byte slot charge. A merge divides up to 64 KiB of read buffers among
its runs within its memory budget, with at most 8 KiB each.
The session ledger includes
24 bytes per open session on x86-64 for tracking provisional starts. Tracker
checkpoints use up to 16 more bytes per still-provisional TCP session.

Beyond these, a run holds fixed buffers: 64 KiB for each file it reads in
sequence and the standard 8 KiB for each file it writes, a sort's run files
included, and 24 bytes for each sort run on disk. An item larger than every
earlier item of its sort can exceed the share once, by the difference. Live
allocations were measured outside the test suite with a counting allocator
(the workspace forbids `unsafe`, which one needs): with 64 KiB items, tiny
items and mixed ones, a sort's peak stayed within its share plus about
8.5 KiB, the writer's buffer and the run list. Disk is bounded by
`--work-bytes`, which counts sort runs (the partition check's included, 20
bytes per assigned frame when it spills) and every output file together. There
is no single byte budget for memory: the session bound is a count, and a
session's size depends on its scope (VLAN tags and tunnel hops). The fragment
payload is the largest bound by default (8 MiB) after the sorts (64 MiB).

## What a run publishes

Under the root given on the command line:

| Path | What |
| --- | --- |
| `runs/<run>/range-index.bin` | every record by offset, length and SHA-256, sealed |
| `runs/<run>/sessions.ndjson` | `pcap-evidence.session-record.v1`, one line per session, by birth frame |
| `runs/<run>/session-frames.bin` | every session's frames, as little-endian `u64`s |
| `runs/<run>/unassigned-frames.ndjson` | `pcap-evidence.unassigned-frame.v1`, one line per frame in no session |
| `runs/<run>/receipt.json` | `pcap-evidence.ingest-receipt.v1`: every output's length and SHA-256, the source, the profile |
| `versions/<object>` | the source length and SHA-256 first indexed for the object version |
| `work/` | each run's scratch space, removed when the run ends |

`<run>` is a SHA-256 over the format revision, the object identity and the
profile: every setting that can change an output byte. It is known before the
source is read. The format revision (`FORMAT_REVISION`, also in the receipt)
moves with any change to what a field means or how the outputs are written, so a
build never reuses a run an incompatible revision wrote; a test pins a fixed
corpus's outputs to it. A rule that divides packets into sessions differently, but
writes them in the same form, may leave it, so that a workspace goes on after an
update. Then a build that finds a run of an earlier program keeps what that program
made. The [known limits](#known-limits) name each such change. The `implementation` the receipt names is the build
that wrote the run, for provenance, and is not part of the key.

- **Every packet frame appears exactly once**, in one session's frames or as an
  unassigned frame. Before it publishes, the run merges three ascending
  streams: the packet frames of the range index, the assigned frames sorted by
  frame, and the unassigned frames as they are written. A frame assigned
  twice, both assigned and unassigned, missing, or not a packet frame fails
  the run with `frame_partition`, whatever the counts say.
- **All or nothing.** The run writes its outputs into its own work directory
  and renames that directory to `runs/<run>` only after the source was read to
  the end and every output was written and synced. A run that fails at any
  point (a malformed record, a budget, an I/O error) publishes nothing and
  removes its work directory.
- **Idempotent, and verified when reused.** When `runs/<run>` already exists,
  the run verifies it and prints its receipt. The directory must hold exactly
  its five regular files. The receipt must be exactly as the encoder writes it
  and name this run, format revision, object version, capture point, profile
  and limitations. The source's length and SHA-256 must match the version
  binding, the sealed range index (its seal recomputed) and the receipt. Each
  output's length and SHA-256 must match the receipt, and the receipt's counts
  of assigned frames, unassigned frames and session records must match the
  outputs. The receipt's `sessions` must hold exactly its five counts, each a
  decimal string. A run that fails any of these is refused with
  `invalid_index` and left as it is, never rebuilt or replaced. Two runs that
  race publish once: the second rename fails, and the loser verifies the
  winner's directory the same way. One exception: the rename replaces an
  empty directory, so an empty directory that something other than a build
  creates at `runs/<run>` after the run looked for it is replaced by the
  complete run rather than refused. A rename that refuses to replace needs a
  platform call the index cannot make without `unsafe` code, which the
  workspace forbids. The receipt is deterministic; it holds no time or run id.
- **What verification trusts.** It finds a run that was damaged, truncated,
  partly deleted or mixed with another run's files. It trusts the receipt:
  whoever can rewrite the receipt together with every output it names is not
  detected, and members no output restates (the build's `implementation`,
  `peak_open`, `ledger_cuts`, `predecessor_links_forgotten`,
  `tcp_late_syn_after_data`) are taken as written.
- **One object version, one set of bytes.** The first run of an object version
  links `versions/<object>`; a later run, with any profile, whose bytes differ
  fails with `source_mismatch`, field `object_version`, and publishes nothing.
  The binding is durable before any run of the version is published, so a
  published run whose binding is missing is refused with
  `object_version_binding`, and so is a binding that is not a source length
  and SHA-256: a damaged binding says nothing about the source, so only a
  well-formed binding to other bytes is `source_mismatch`. Nor is a version whose binding is missing bound
  again: before it binds a version, a build reads every published run's
  receipt and refuses with `object_version_binding` when one indexes that
  version, or when one has no readable receipt and so might. Two first builds
  of one version race on the link itself: one binds, and the other is checked
  against it.

## Reading a range index

A run's range index is read by reuse, by `pcap-index inspect` and by any
consumer that verifies a byte-range read of a record. Its seal shows only that
the file is the one its writer sealed, so a reader holds the index to the same
limits the writer did. `RangeIndex::open` holds at most `--metadata-records`
metadata entries and checks every packet entry in the pass that recomputes the
seal: frames are the packet ordinals in order, records and metadata blocks lie
within the source and do not overlap, and each record names a block that can
interpret it, in PCAPNG from the record's own section.
[FORMAT](../FORMAT.md#range-indexbin-range-indexv1) lists each refusal by field.
The open index exposes its metadata and counts through read-only accessors.
Both `interpreting_blocks` and `verify_record` take a mutable borrow to look up
the frame and check the complete supplied entry against its stored row. A valid
record relabeled as another frame fails with `invalid_index` before any capture
read.

`RangeIndex::verify_record` hashes each block as it reads
it through a fixed buffer, and tells apart a source that cannot be read
(`io`), a source that ends before a block the index names (`truncated`) and
bytes that differ (`source_mismatch`). `inspect` prints at most
`--packet-entries` packet entries (default 65,536) and refuses a larger range
with `range_index_packet_entries`.

## Recovery

A build makes durable changes in this order. A process killed between any two
leaves one of these states, and the next build of the same source recovers
from each; tests kill a child process at every step and rerun.

| Killed after | What is on disk | The next build |
| --- | --- | --- |
| the capture reaches EOF, before finalizing the source digest | scratch runs with provisional keys only | builds the run again |
| the outputs are written | a stale `work/<id>` | builds the run again |
| the binding is linked | the binding, possibly not yet durable, and a stale `work/<id>` | checks the binding and syncs it, then builds the run again |
| the binding is synced | the binding and a stale `work/<id>` | checks the binding, then builds the run again |
| the outputs and their directory are synced | the same | the same |
| the rename into `runs/` | the run, possibly not yet durable, and a stale `work/<id>` | verifies the run, syncs `runs/` and `versions/`, and reuses it |
| the rename is synced | the run and a stale `work/<id>` | verifies the run and reuses it |

A build that fails with an error, rather than being killed, removes its own
`work/<id>`. A stale `work/<id>` is never read: it can be removed whenever no
build is running under the root, and removing it changes nothing. A run that
was renamed but not synced may be lost on power failure; the binding then
remains, and the next build of the same bytes builds the run again. A rename
that succeeds but whose sync fails reports the error; the next build verifies
the run it finds. Every reuse syncs `runs/` and `versions/` before it returns,
and a build syncs the parent of every directory it creates (the root, `runs/`,
`versions/`, `work/`), so what a reuse reports is durable whichever build
stopped before its sync. A process exit loses nothing the kernel already
holds, so the tests show recovery from each step; durability across power
loss follows from the syncs and is not simulated.

## TCP policy

Select a policy with `--tcp-policy frontier` (the default) or
`--tcp-policy tracker`. In Rust, use `IndexConfig::new` and set
`tcp_policy` to `TcpPolicy::Tracker` when requested. Callers using a
struct literal must add `tcp_policy: TcpPolicy::Frontier` to retain the
prior behavior.

Use the default for long connections and bounded idle retirement. Use
`tracker` to compare frame ownership with the reconstruction tracker on
the same packet stream, with matching scope, checksum, span and idle
settings. Tracker mode makes three changes.

1. TCP plausibility uses the fixed sequence anchor. A segment beyond the
   span can become unassigned even if it follows the previous payload.
2. TCP generations stay in the ledger until an explicit chain boundary or
   the end. The shared classifier checks the idle duration for each new
   segment. An intervening timestamp spike or gap in frame numbers cannot
   remove an otherwise eligible generation. Other protocols still expire.
   Every retained generation counts against `--max-sessions`. Tracker mode
   requires `--ledger-full fail`.
3. A first SYN in a direction checks the earliest and latest starts of
   provisional payloads and FINs in wrapping sequence order. If even one
   falls outside the inclusive span from the SYN origin, reconstruction
   would withdraw its frame assignment. The index cannot retract rows
   already written, so it stops with `index_tcp_late_syn_displacement`
   and publishes no run or new member. The earlier chain head stays valid.
   A keep-alive of a side whose SYN-ACK is captured after it stops the run too: its one
   byte lies before the first one of the stream.

The receipt identifies tracker mode by `tcp_tracker_fixed_span` in
`limitations`. Its profile digest uses the domain
`pcap-evidence.index-profile.tracker.v1`. The default profile, receipt
and checkpoint encodings are unchanged. Pass the same policy to readers
opening a declared chain. Neither policy reconstructs a TCP stream.

## Sessions

- **TCP.** A tuple's sessions are its generations, decided by
  `core::tcp::decide` over header-only `GenerationState`s: the same rules the
  stream and history engines use, including repeated and simultaneous opens,
  midstream starts, and ambiguity. A segment the rules would not assign is an
  unassigned frame with their reason. Tests compare the index's sessions with
  the tracker's flows packet by packet.
- **Long connections.** The tracker measures sequence plausibility from each
  generation's anchor, because it bounds what it can reconstruct. The default
  frontier policy measures from each direction's extent: everything
  from its anchor (its SYN origin, or its first data sequence) to its
  frontier, the furthest stream end seen, which advances with the connection
  (`SequenceWindow::Frontier`). A connection moves any number of bytes, across
  sequence wraparound, and stays one session, and a retransmission of
  anything it carried, however long ago, stays plausible for it.
  `--stream-span` bounds only how far a segment may sit outside the extent:
  one further than that is unassigned as `sequence_outside_known_generations`.
  Only the first SYN of a direction sets its origin; a repeated SYN keeps the
  distance already covered. A SYN captured after the SYN-ACK that answered it
  belongs to the same session. A reused tuple can have sequence numbers near those of an
  earlier generation. Then [its numbers tell](#two-connections-with-near-numbers) which of
  the two a segment is of. Nothing of a closed generation comes after its FIN.
  One byte at the number of the SYN is a keep-alive of a side that has not sent anything
  yet. It belongs to the session and is no byte of the stream.
- **Ambiguity.** A segment more than one generation could own, and whose numbers do not
  tell which, is unassigned
  as `ambiguous_tcp_generation`, and its record names every candidate in
  `candidate_sessions`. Each candidate's session record counts such frames in
  `ambiguous_frames` and gives the earliest in `ambiguous_first_frame`, so a
  consumer that starts from a session can find them: scan the unassigned
  frames from `ambiguous_first_frame` for records naming its identity, until
  `ambiguous_frames` are found. That frame can precede the session's own
  `first_frame`, when the ambiguous unit is a datagram whose first fragment
  arrived earlier. They are never in any session's frames.
- **UDP, ICMP, ICMPv6 and SCTP.** One session per tuple at a time, keyed by
  ports. ICMP is keyed by the ports Community ID hashes it as: a message type
  and its counterpart's type, so an echo request and its reply are one
  session; a type without a counterpart is keyed by type and code, one way.
- **Scope.** The section, interface, SLL2 link interface, VLANs and tunnel path
  are part of the key. The same five-tuple on two VLANs or two interfaces is two
  sessions with the same Community ID and different identities.
- **Counts.** Packets and payload bytes per direction (TCP and UDP payload; the
  whole ICMP or SCTP message), the earliest and latest exact timestamps and the
  first and last frames of every packet the session owns, and the packets
  without an exact timestamp (absent, as in a Simple Packet Block, or not a
  whole number of nanoseconds).
- **Fragments.** The core reassembles them per tunnel path in any order. A
  completed datagram assigns every contributing fragment, and each fragment's
  own frame and timestamp count toward the session's bounds: `first_frame`
  and `first_timestamp_ns` can precede `birth_frame`, the frame whose
  completed unit started the session, and a capture clock that runs backwards
  between fragments still gives the true earliest and latest. A set the core
  retires (incomplete, evicted, conflicting) leaves its fragments unassigned
  with the diagnostic as the reason and the fragment code as the detail; a set
  still open at the end of the capture leaves them unassigned as
  `fragment_set_open_at_member_end`.

## Identity

A session's identity is a SHA-256 over, in the index's canonical encoding
(little-endian integers, `u32`-length-prefixed byte strings):

1. the text `pcap-evidence.session-identity.v1`;
2. the capture point: `--capture-point` when given, else the object identity;
3. the epoch: the source SHA-256 (a lone capture is its own epoch);
4. the birth: member `0`, the member's source SHA-256, and the birth frame;
5. the scope key: transport protocol, section, interface, link interface,
   VLANs, tunnel hops (as `TunnelHop::encode` writes them) and the endpoint pair.
   One-way ICMP keeps the sender first. Other pairs sort by endpoint.

Two sessions cannot share a birth frame, so an identity is unique within its
capture point and stable across re-runs over the same bytes. It needs the
source SHA-256, so no identity exists before the end of the capture: sessions
are named by birth frame during the pass and given identities when the outputs
are written. A Community ID is stored for correlation and is never part of an
identity; settings that only change it (the seed) leave identities unchanged.

## What ends a session

| Cutoff | Record | What may be claimed |
| --- | --- | --- |
| Idle by packet time (`--idle-ns`), both times exact, except a TCP connection that is [still open](#silence-of-a-tcp-connection) | `end.reason: idle_time` | the next packet of the tuple starts a new session |
| Idle by frames (`--idle-frames`), only if no packet that completed a unit of the tuple has an exact time | `end.reason: idle_frames` | the same, also with the exception for TCP |
| End of the capture | `end.reason: capture_end` | only that the capture ended: the connection was not seen to complete, and may continue in a later capture |
| No room for a TCP connection that was silent for long | it ends with `end.reason: ledger_cut` and the frame that needed room; a later session of the tuple names it as `possible_predecessor` | coverage of both is partial; the link is a possibility, not a claim |
| More than 64 TCP connections of the same addresses and ports, not in tracker mode | the oldest attempt that nobody answered, or else the oldest one, ends with `end.reason: ledger_cut` and the frame that needed room | later packets of it look like those of another connection; the later sessions do not name it |
| Ledger full, default `--ledger-full fail` | none | the run fails with `index_sessions` and publishes nothing |
| Ledger full, `--ledger-full cut` | the least recently seen tuple ends with `end.reason: ledger_cut` and the frame that needed room; a later session of the tuple names it as `possible_predecessor` | coverage of both is partial; the link is a possibility, not a claim |
| Work bytes, sort memory, metadata records, source bytes, provisional FIN positions | none | the run fails with the budget's field and publishes nothing |

The idle cutoffs apply to all tuples except TCP in tracker mode. The time of a
tuple is that of its own packets. Those of others end it only if the last 64 of
its interface are all that much later, because some can have a wrong time, and
each interface can have a clock of its own. At the end of a file the later half of
fewer packets is enough, but never one alone. So a tuple on an interface without any
more packets stays open. If the ledger is full, the last 64 packets of all interfaces
end such tuples too. A tuple
ends as a whole, except that a TCP generation that was silent for `--idle-ns` ends when a later one goes on. A ledger cut keeps at most
`--max-sessions` predecessor links; an older cut is forgotten, and the receipt
counts those in `sessions.predecessor_links_forgotten`: a later session on
such a tuple names no `possible_predecessor` though a cut ended one. A TCP
generation closed by FIN or reset stays in the ledger until then.
`tcp.closed` records the close itself.

### Two connections with near numbers

A device that connects again from the same port can start near the numbers of the connection before, also while that one was
never closed. Whoever opens a connection has given up the one before on the same ports. A number of a segment is *exact* for a
generation if it lies between the SYN and the last byte of its side that the index has seen. The latest generation here is the last
one that was not a refused attempt. A segment that several generations can own goes to the first of these that applies:

| Generation | Condition |
| --- | --- |
| The only one that did not begin later | One of its numbers lies before the first byte of all others, as their SYN tells it. It gets the segment only if it is open. After 1 GiB from one side its numbers no longer count here, because they begin again after 4 GiB |
| The one it answers | It is a SYN-ACK, or it refuses an attempt, and acknowledges the SYN of this one and of no other that is open |
| The latest one | More of its numbers are exact there than in any earlier one |
| The latest one | As many are exact there as in an earlier one, and it starts exactly at the end of what its side had sent |
| The latest one | No earlier one has both numbers where they can be, both are near where the latest one was, and it is no FIN or RST |
| The only earlier open one | Both are exact, it starts exactly at that end, and the recording has the opening of no other connection: what looks like one are the first packets of this connection, which was recorded from its middle on. |

Any other is ambiguous. The recording can have lost packets of the latest connection, and what is left can then look exactly like
more of the one before. So a late packet of the old connection is in neither, and so is one of the new connection behind a loss
that lies where the old one had been. A search over them says `incomplete`.

One late packet of the old connection is taken for one of the new: the one that starts exactly where the new one waits for its next
byte, and acknowledges what the new one has sent. The computer that receives it takes it as well, because TCP has nothing else
to tell them apart. So what a search says is what that computer was told, and not what the sender meant.

An opening SYN with the number of an open connection is a copy of its SYN if that connection has no data yet, or began at most a
second before. Without packet times nobody can tell the second. Later it can also begin a new connection, of a device that always starts with the same number. Such a SYN is
ambiguous, and as after every ambiguous packet nothing later in that connection is certain. A SYN-ACK that acknowledges another
SYN than that of the open connection, or has another number than the one before, begins a new connection. So does a SYN or a
SYN-ACK whose number lies behind data that the index has seen from the same side: nobody sends data before the SYN.
A SYN-ACK whose SYN is not there can be a late copy, or the beginning of a new connection. Nothing in the packets after it tells
which one, so those that fit both are ambiguous.

At most 64 connections of the same addresses and ports are followed at a time, except in tracker mode. If there are more, the oldest attempt that nobody
answered ends with `ledger_cut`, or else the oldest connection.

### Silence of a TCP connection

TCP sets no limit for a pause. A control computer can ask every five minutes, or say nothing for a day and go on. So
`--idle-ns` does not end a TCP connection that is open and of which the index has data or the SYNs of both sides, unless a
later one on the tuple had data or ended. After such a silence the next packet decides:

| Packet | Session |
| --- | --- |
| Its sequence number and its acknowledgment number are both at most `--stream-span` away from where the two sides were, and neither lies after the FIN of its side | The same. If bytes are missing between, they are a gap |
| A SYN, whatever its number | A new one. The old one ends with `idle_time` as soon as the new one has data, or both SYNs and an end. Until then the SYN can be a copy of an old one, or one that is refused |
| Any other | A new one without a known start. If it has data, the old one ends with `idle_time` |

A closed connection, one of which only the first packet is known, and one without any data end after `--idle-ns` as
other tuples do. Without packet times, `--idle-frames` packets of others count as the silence. Tracker mode decides in the
same way, except that a packet more than `--stream-span` from the first byte of its side is never of the same generation. It
keeps its generations.

If the capture has no data of a side, the last number that the other side acknowledged says where it was. So a capture of one
direction only notices a new connection by either number. It can still divide a connection at a silence, if the unseen side sent more
than `--stream-span` in it.

If the clock was set back, no time says how long the silence was. In a chain only
[the very next packet](CHAIN.md#a-clock-that-was-set-back) then goes on.

At most 16,384 connections that were silent for longer than `--idle-ns` stay open. If there are more, or if the ledger
is full, the one that was silent longest ends with `ledger_cut`, also under `--ledger-full fail`. Each one that stays adds
about 350 bytes to the checkpoint of every member of a chain. Each one that ended for lack of room, and whose addresses did
not come back, adds about 100 bytes, for `--max-sessions` of them at most.

## Known limits

The default receipt lists these under `limitations`. Tracker mode replaces
the five TCP entries with `tcp_tracker_fixed_span`,
`tcp_generations_retained_until_boundary` and
`tcp_late_syn_displacement_refuses_run` as described above.

- `tcp_late_syn_after_data_not_rechecked`: when a SYN arrives after data in its
  direction, the tracker re-checks that data against the SYN; the index keeps
  no data and cannot. The session records `tcp.late_syn_after_data: true` and
  the receipt counts them.
- `tcp_segments_beyond_the_span_of_the_extent_unassigned`: a segment more
  than `--stream-span` outside its direction's extent, such as one from before
  the first byte the index saw, is unassigned rather than placed.
- `tcp_reuse_within_an_extent_ambiguous`: a packet whose numbers two connections of a tuple
  have had is ambiguous (see [above](#two-connections-with-near-numbers)). After a direction has
  carried nearly 2^32 bytes, its extent covers every number, so more packets are. Earlier programs
  left out all packets of a reused tuple whose numbers were within `--stream-span` of an earlier
  connection. A build that finds such a run published keeps it as it is.
- `tcp_clock_reversal_not_reconciled`: a tuple that ended idle by time, such as a closed
  connection, is gone; if packet time then runs backwards, the tracker could still find the
  old generation active, and the index starts a new one.
- Earlier programs did not compare what one direction acknowledged of the other after a silence. So a run of
  theirs over a capture with one direction can have one session where there were two, or two where there
  was one. In a chain they ended every session where the clock was set back. A build that finds such a run
  published keeps it as it is.
- `tcp_tuples_also_end_after_idle_frames`: the tracker has no frame idle rule. It
  concerns only tuples of which no unit was completed by a packet with an exact
  time. Earlier programs applied it to all tuples, so a run of theirs can have such
  an end where the packets have times. They also ended tuples by a single time of any
  interface. A build that finds such a run published keeps it as it is.
- `--max-sessions` counts the sessions of the last `--idle-ns` of packet time, since those that
  were silent for longer make room. More
  than 262,144 different ones within two minutes, as a fast scan of a network
  makes them, stop a build with `index_sessions` unless the number is higher or
  the ledger may be cut (`--ledger-full cut`).
- `ip_protocols_without_ports_unassigned`: IP protocols other than TCP, UDP,
  ICMP, ICMPv6 and SCTP are unassigned with `transport_rejected`; Community ID
  supports them, the walk does not deliver them as units.
- `application_probe_is_advisory`: a prefix match can help select sessions for replay.
  It cannot establish the application protocol or change a session's identity,
  ownership or coverage.

## Application hints

Each session's `application_probe` gives a status, reason and candidate list.
The registry probes DNP3, Modbus and IEC 104. It checks the first UDP datagram
in each direction separately. In TCP it starts at that direction's SYN and
extends a contiguous prefix in capture order. Identical retransmissions add
no bytes. A gap or conflicting overlap ends a pending probe. After a decision
the index discards the prefix and later packets cannot revise that decision.
No payload bytes appear in the hint.

A single distinct match across the two directions gives `candidate`. Multiple
matches give `ambiguous`. With no matches, a short prefix, a missing SYN,
a discontinuity or an exhausted probe budget can leave the probe `undecided`.
An unsupported transport or a definite nonmatch gives `unsupported`.
A session with one positive direction and one undecided direction still
reports the positive candidate. A complete match also survives when a second
probe still needs bytes at EOF or at the prefix limit. Replay must validate the original bytes.

Session records are capture-derived observations. They do not establish what
an endpoint did, and a session that ends at the end of a capture says nothing
about what followed.
