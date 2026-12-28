# Export and replay a session

`pcap-session` reads a published [index](../index/CONTRACT.md) or a pinned
[rotation](../index/CHAIN.md). It needs the uncompressed original objects, or
byte-identical copies, to export packets. Replay needs only the committed export.
This is an offline tool. It does no remote reads.

For a pinned rotation, selection checks the receipt digest of each range
index during its seal and structure check. Both digests see the same bytes.
At 1 MiB and above an optional worker hashes the file, with a 512 KiB stack
request and up to three extra 64 KiB chunks in flight. Smaller indexes and
hosts unable to start a worker use the serial path. Retrieval first reads
through the index file that was checked. A rotation keeps its first 64 indexes
open for this. It opens and checks any other index again.

## Try the split Modbus request

Run from the repository root with an empty scratch directory. The capture has
one session. Frame 4 ends with the high byte of the read address and frame 5
starts with the low byte.

```sh
cargo build --locked --offline --bin pcap-index --bin pcap-session
root=$(mktemp -d)
src=fixtures/semantics/modbus_fc23_split.pcap
target/debug/pcap-index build "$src" "$root" --object-key fixture --object-version v1
run=$(find "$root/runs" -mindepth 1 -maxdepth 1 -type d)
id=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["identity"])' < "$run/sessions.ndjson")
target/debug/pcap-session plan "$run" "$src" "$id"
mkdir "$root/export"
target/debug/pcap-session export-session "$run" "$src" "$root/export" "$id"
target/debug/pcap-session replay-session "$root/export"
target/debug/pcap-session audit-source "$run" "$src"
```

For a rotation, replace the run directory with the chain root and the source
with the directory containing `1.pcap`, `2.pcap` and so on. Add
`--chain DECLARATION --revision N` and the profile options used at ingest.
Add `--cursor-sequence N` to resolve a particular committed prefix. Without it,
the reader pins the current prefix of the named active revision. To reproduce an
older result, retain the pinned receipts, artifacts and cursor history.

The manifest pins only the files that the export follows from (`pins.receipts`): from the
file where the session starts, with a missing file directly before it, to the last file
with its packets or with the break that ended it. A selected predecessor adds its files.
A part needs only the files with its packets and with 128 more on either side. A file
that joins the rotation later changes nothing in the export unless the session goes on
there. `--members FIRST-LAST` reads only these files. It gives the same export if they
include all that it follows from. If the export needs an earlier one, it fails with
`export_members`. A later file that is left out cannot be noticed, so take the range from
a manifest.

Repeat `--session ID` for additional sessions in the same run or chain.
`--with-predecessors` follows possible predecessor links through ledger cuts
and gaps. It never asserts that two sessions are one connection.
`--snapshot SHA256` records the enclosing investigation snapshot, if supplied.
Replay requires the same value, including absence, or returns `snapshot_mismatch`.

`--modbus-port N[,N...]`, `--dnp3-port` and `--iec104-port` say where the devices of a network
listen, if that is not port 502, 20000 or 2404. They replace the usual port. `parts` and `export-session` need the
same ones. The manifest has all three lists in `ports`, in ascending order, and leaves the member out for the
usual ones. The replay and the bundles take the ports from the manifest.

## What is verified

The trusted inputs are the protected receipt and version-binding storage,
the chain cursor history, and the committed export manifest. Hashes cannot
authenticate an author or detect replacement of both evidence and its trust
anchor. Keep that storage immutable. Access control belongs to the deployment.

The [plan](../schemas/packet-retrieval-plan.v1.schema.json) gives half-open
ranges, a version and validator per current location, and the total bytes
requested. Adjacent ranges merge. `--coalesce-bytes N` allows a gap of at
most N bytes between consecutive ranges. The plan reports the sum of those
gaps in `overread_bytes`. Gap bytes have no evidentiary role.

- Indexing binds the entire source digest to its object version. Selection
  checks artifact hashes and uses the session frame lists. It scans session
  records and pins each inspected member receipt, including intervening gaps.
- Export checks the reported version, validator, range and length before
  decoding. It verifies the hash of each complete selected record including
  its header, and the file header or section and interface blocks it uses.
  A successful manifest says `record_verified`. Other records can change
  without affecting this check.
- `audit-source` reads a whole standalone version in bounded chunks and compares
  its digest. The library also exposes `source::audit` for a resolved member.

A failed read, wrong version, validator mismatch or shifted or short response
returns `source_read_failed` with its cause. Retry is safe. A confirmed
length contradiction (`source_length_mismatch`) or changed record, metadata
or audited source (`source_mismatch`) quarantines the exact version that was
read under `ROOT/quarantine/`. Subsequent exports fail with
`source_quarantined`. Audit does not clear the marker.

A migrated copy is quarantined under its own identity, so a damaged copy says
nothing about the original. [Migrate](../search/CONTRACT.md) to another
verified copy to resume. If the original itself is the damaged version, an
operator must resolve the discrepancy, audit the restored file and decide
whether to remove the marker.

Rust callers can use `source::Local::register` for a migrated copy. The local
validator is a caller-supplied opaque label. The adapter relies on immutable
files and verifies the records read. Other implementations of `source::Store`
must enforce conditional reads and report actual response metadata.

## Files and coordinates

Create an empty destination directory. Publication stages `session.pcapng`
(or `session.pcap`) and [manifest.json](../schemas/session-export-manifest.v1.schema.json)
without overwriting existing names. The manifest is linked last. A capture on
its own is uncommitted. Replay checks the capture digest, size, packet count
and physical interface assignments against the manifest.

Packets appear once in member and record order, including original encapsulation
and fragments. Each member-local section and interface gets its own physical
PCAPNG interface with the original clock. `--format pcap-us` and `pcap-ns`
require one link type and exact timestamp conversion. An absent timestamp
returns `timestamp_absent` with the affected member and frame numbers.

In the [replay](../schemas/session-replay.v1.schema.json), apply the following
formula to a field span to read the byte range from its original object.

```text
first = record_offset + data_offset + packet_start
past_last = first + (end - start)
```

Member zero denotes a standalone run. Chain members start at one. Packet
references name the original member-local frame, object version, source digest,
section, interface and record hash. The packet metadata describes the new
container. Replay projections carry `projected_from` because their extended
packet references differ from ordinary snapshot references.

## Parts of a long session

A session can be longer than one export or replay may be. `parts` divides it,
and `--part FIRST-LAST` exports or plans one of them.

```sh
target/debug/pcap-session parts "$run" "$src" "$id" --part-packets 4
mkdir "$root/part"
target/debug/pcap-session export-session "$run" "$src" "$root/part" "$id" --part 1-3
```

- `parts` reads and verifies every packet of the session, in batches that keep
  to the limits. Its [report](../schemas/session-parts.v1.schema.json) lists the
  packets each part owns, counted from 1 within the session, their TCP payload
  bytes and the times they span. `first_timestamp_ns` and `last_timestamp_ns` are those of
  everything that an export of the part shows, also of the packets around it. Those with `own_` are of its own packets only. Whatever a tunnel or a fragment carries counts
  whole. A part has at most 4,096 packets and 14,000 payload bytes unless the
  options say otherwise, so that one replay can hold it. A byte of DNP3 can have eight
  values, so messages with many small values count like more bytes. A part ends up to a quarter of
  its packets earlier, and at most 256, if nothing is under way there in either
  direction. If it would end inside a message, for example between the fragments of a DNP3 answer,
  it goes on to the end of that message, up to three times its size. If packets are missing, a part ends early where the ones
  after them [prove](../adr/0008-what-is-certain.md#after-a-loss) that everything is known again, so that the next one has a `start`.
  The same session and sizes always give the same parts. Repeat
  `--session ID` to divide more sessions of the same run. Each gets one line, in
  the order asked. Together they are much quicker than one call each.
- **A session that goes on in more files** need not be read from its start each time. With
  `--checkpoint DIR`, `parts` of a rotation also writes one file for each session, named by its ID. A later
  run with `--resume DIR` goes on from there, and `--members` can then begin with the first new file. Its
  report and its own checkpoint are the same, byte by byte, as those of a run that reads all files.
  - A checkpoint is a shortcut and no evidence. It holds what the reader knew after the last packet:
    the open part, the requests that wait, a line for each earlier part, and of each direction up to
    64 KiB of bytes and up to 64 segments that wait for a lost one. Usually that is a few hundred KB.
    Without it the packets are read again.
  - `--resume` needs a file for each session (`io` if one is missing). Divide the others in a run without it.
  - `parts` refuses one of another session, of other sizes, of a file that is not in the range, or with
    files missing in between (`planner_state`). It cannot see that the earlier files are other ones by
    now. The caller has to compare their receipts.
  - Its form can change with each version of the program. A state above 16 MiB is not written, and
    neither is one after the first 32 MiB of a run. A request without a reply takes about 19 bytes, so a
    capture that shows only one direction reaches that after about 800,000 requests. From then on its
    packets are read from the start again.
- An export of a part also shows the packets around it: at least 32 on either
  side, and up to 96 to end where nothing is under way. If there is no such place 32 to 96 packets
  before a part, it begins at the nearest one closer to it. The times in the report
  include them. The manifest member `part` names the owned packets, both within the
  session and as frames of the export. It also names the last frame that the part
  before shows (`previous_last_frame`) and the first that the next one shows
  (`next_first_frame`), or 0 without such a part. `continues` says whether the session has
  packets after the ones shown. `coverage` is `partial`.
- `part.protocols` names what the first bytes of the whole session look like, if the
  run holds them. A replay of a part decodes it as that protocol when there is exactly
  one, because the bytes in the middle of a connection can look like several.
- `start` says what the packets before a part show, if it is a connection of Modbus, DNP3 or
  IEC 104: the name `dnp3` or `iec104`, and nothing for Modbus, then the sequence
  number in each direction where its first message begins, and then the
  [identifiers](../streaming/CONTRACT.md#transactions) of each request that has no response yet
  and whose identifiers come again. It also has the identifiers of messages that nobody can put together any more, for
  example because a response did not fit its request, or came twice. Give it back with `--start` next to `--part`, and the replay of the
  part is as certain as that of the whole session. After a loss it is more certain. The manifest keeps it as `part.start`, and the
  analysis marks such a stream with `anchored_by_declared_start`.
  - Nothing in the export shows that a start is right, because the packets before are not in it.
    Only `parts`, which reads the whole session, can tell. The workspace runs it again for each
    part that a request names, and refuses a start that is another one (`snapshot_mismatch`).
    Whoever gets a [case](../cases/PACKAGES.md) of one part relies on its sender for this.
  - `start` is null for a part that shows the first packet. It is also null if nothing is certain
    there, and then `start_unverified` has the reason: for example `missing_capture_bytes` after a
    loss, as long as a missing request can wait, `start_not_captured`, `not_modbus`, `not_dnp3` or `not_iec104` after bytes that are no such message, `bytes_out_of_order` where the capture has packets in
    another order than they were sent, `inside_a_message` where only a part of a message came
    before, `connection_cut` after a place where the [replay starts again](#how-replay-treats-missing-observations), or
    `too_many_open_requests` above 256.
  - These are the forms of an identifier. A direction is 0 or 1, as in the order of the sequence numbers.

    | Form | Requests |
    | --- | --- |
    | `transaction:unit:function` | Modbus. `:ITEM:COUNT` after it says which registers or bits the request reads. It is there only if the part shows the response but not the request, nothing is missing between them, and no other request can have that response |
    | `dCENTER:STATION:NUMBER` | DNP3, with the application sequence number |
    | `cDIRECTION:STATION:TYPE:ORIGINATOR:OBJECT` | An IEC 104 command, `s` instead of `c` for one that ends a command, and `o` for a message to a station that is neither, but could be refused. The object is the first one that the command names. It is left out if the command names none. |
    | `uKIND:DIRECTION` | An IEC 104 frame that starts (0) or stops (1) the transfer, or tests the link (2) |
  - In IEC 104 nothing shows where a message begins except the one before it. So a part without a
    `start` that begins inside a message cannot be read in that direction.
- `later` says what the packets after a part show about its requests: the sequence number
  of the first byte of each one that got a response after everything the part shows, or `none`. With
  `?` before it nobody can tell, because packets are missing, also where the session ends, or several
  requests with the same identifiers wait. Before all of them stands `closed` or `reset` if the connection
  ended so while a request of the part still waited, as in `closed,1042,?1200`. Give it back with `--later`.
  The manifest keeps it as `part.later`, and nothing in
  the replay depends on it. It is for whoever lists the requests of the part: without it a
  request with a late response looks open. The workspace checks it as it checks `start`.
  - `later` is null if nothing is known, and then `later_unverified` has the reason:
    `role_unknown`, `request_not_readable`, or `too_many_open_requests` above 256.
- A replay treats the two edges as cuts by the exporter. A message cut off there
  is not a lost one. Every other rule for missing observations still applies.
- Two parts can both show a message. A [transaction bundle](../bundle/CONTRACT.md)
  of a part lists in `reported` the messages that belong to this part. A request
  belongs to the part that owns its first packet. A response goes to the part of its
  request if that part shows it whole. Its request is the last one with the same
  identifier that it acknowledges. Any other message belongs to the first part that
  shows it whole. So all parts together report every message once. The last points
  below have the exceptions.
- In a part without the first packet, a packet with SYN is one of the handshake that the network
  delivered once more, or that the capture has late. It begins no connection, and counts like any other old packet that
  comes again. Without data, and before every other packet of its sender in the part, it is left out, and the packet map calls it `handshake_copy`.
- These things can differ from a replay of the whole session:
  - A response that comes after everything that the part of its request shows is
    not paired there, and `later` names its request. The next part reports the
    response, and pairs it if it shows the request too.
  - Without a `start`, all pairs in a part that does not show the first packet say that the
    boundary is unverified. With one, so do pairs whose identifiers it names.
  - An unassigned fragment that may belong to the session cuts it only in the parts that show it.
  - Lost bytes leave the pairs after them unverified in every part that shows them, and in the later ones until one
    begins where the packets prove that no missing request waits. Bytes that the other side
    [acknowledged](../streaming/CONTRACT.md#transactions) and the capture does not hold
    are lost.
  - A merged capture can hold one side much later than the other. If more than 32
    packets lie between a response and its request, some requests appear twice: with
    their response in one part, and without it in the next. The reason there is
    `response_may_lie_in_transport_loss`, or `response_not_observed` if that part has no `start`.
    Exchanges that share an identifier are then ambiguous in every part.
  - Exchanges that share an identifier are judged in each part alone. A later part can
    pair messages by order where the whole session is ambiguous, because a
    contradiction lies in another part.
  - If no place is at rest, a part can begin or end inside a message. It then reports
    bytes without a message.
  - A segment repeated more than 32 packets later can put its message into a second
    part, without a match.
  - A DNP3 message that is larger than three parts can appear twice: without its
    last fragments in one part, and without its first ones or whole in the next. Its values are then in no pair,
    and a [point search](../search/POINTS.md#coverage) says `application_fragments_missing`.
- A part takes one session, without predecessors or ambiguous packets.

## Packets of a session

`packets` lists some packets of one session. It needs no export, and a session can have any number of them.

```sh
target/debug/pcap-session packets "$run" "$src" "$id" --from 2 --count 3 --data-bytes 16
```

- The page begins with the packet at place `--from N` in the session, counted from 1, or with the first one at
  `--from-ns TIME` or later, in nanoseconds since 1970. Without either it begins with the first. Packets are in the
  order of the capture. If the clock was set back, later ones can have an earlier time. One without
  a time, or with one that is not a whole number of nanoseconds, is never the first of a page that begins with a time.
- `--count N` is the most packets that it lists, 100 without it. `next` in the
  [report](../schemas/session-packets.v1.schema.json) is the place where the next page begins, and null at the end.
- Each packet has its member and frame, its time, its length in the capture and on the wire, both ends, and what TCP or
  UDP says about it. A `fragment` of a larger IP packet has no ports. The lengths of TCP and UDP are those of the data that they carry. SCTP has only its ports. If tunnels are around it,
  the ends are those of the innermost packet, unless the outer packet was sent in fragments. `data_hex` has its first `--data-bytes N` bytes, and is empty without it.
- Every record of the page is compared with its digest. No other packet is read, except on the way to a time: those before it, in
  blocks of up to 4,096, so that some after the page can be among them. A damaged record among those that are read ends
  the command. The
  files of a rotation before the page can be left out with `--members`. If the page begins in one of them, the
  command fails with `export_members`. Without a file after the page, `next` can be null too early.
- The report cannot be larger than `--document-bytes`. A page that would be fails with `report_bytes`.

## How replay treats missing observations

Replay assigns logical interfaces before IP reassembly and TCP tracking.
VLANs, link interfaces and tunnel paths remain part of packet scope. A fresh
internal section number isolates each reconstruction cut. Look up the
logical and original section in the packet map.

| Boundary | Effect within the packet scope |
| --- | --- |
| `member_boundary`, `sequence_gap` | Report the position. The TCP engine still determines actual missing sequence ranges. |
| `midstream_start` | Allow reconstruction to continue. Separate requests and responses by the position of their last contributing packet. |
| `chain_gap`, `time_reversal`, `session_link`, `cut_by_budget`, `fragment_unassigned`, `ambiguous_excluded` | Restart reconstruction and pairing. The missing length is unknown even if sequence numbers look contiguous. |

A request without a response before such a restart is `incomplete`, for the reason
`response_may_lie_in_another_flow`. A response without a request after it has
`request_may_lie_in_another_flow`. A flow with its own handshake has nothing before it, and
a closed one has nothing after it. The [parts](#parts-of-a-long-session) of a long session do not ask whether it was closed. A
connection that was already open when the capture first has it gets the boundary of a missing file before it, or
of a clock that was set back there. This counts only directly before the first file that has the connection.

Unassigned fragment candidates inside the session frame span are verified
and compared with the known packet scope, addresses and IP protocol.
An undecidable match conservatively interrupts reconstruction. Candidate
fragments are never silently added as owned packets. Ambiguous ownership
normally leaves a boundary. With `--include-ambiguous` each included
`candidate_only` packet makes dependent fields, messages and transactions
conditional. Their `conditional_on` lists name the original records.

`analysis_scope` is `session_replay`. Replay uses the snapshot engine with its
default profile. The report binds the manifest, engine version, format revision,
profile, scope map, boundary list and candidate list. A selected replay can
differ from a full run. Other traffic can evict a streaming window, advance a
frame-based idle timeout or contribute competing observations. The golden
checks exercise a window eviction between the two halves of the address.

## Limits

The defaults in `crates/export/src/lib.rs` allow 65,536 packet records,
65,536 ranges, 1,024 candidate fragments and 65,536 metadata records per
range index. Each of the fetched bytes, encoded capture and individual JSON
documents has a 64 MiB default ceiling. The read budget includes metadata,
candidate records and coalesced gaps across all selected members.
These are logical limits. The export and replay paths hold multiple bounded
representations in memory. They have no measured production throughput or
resident-memory guarantee. Compressed sources require a separate ingest
design with explicit original and derivative coordinates.
