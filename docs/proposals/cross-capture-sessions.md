# Proposal: carry sessions across rotated capture files

Design note for the draft pull request of the same name, which holds the
objectives and acceptance criteria. It builds on the sealed-capture session
index proposal and uses its identity rule unchanged. When the feature lands,
its contract moves into the product docs and this file is deleted.

## What exists today

- **The stream engine discards reconstruction history at a window boundary.**
  The next window is a new evidence scope, and "raising input limits does not
  eliminate this tradeoff" ([streaming contract](../streaming/CONTRACT.md)). A
  file boundary is at least as hard a cut as a window boundary.
- **The history engine** keeps TCP generations and sequence epochs across
  in-memory evictions, but a generation identifier is derived from the source
  identity, so every identity is local to one capture
  ([history contract](../history/CONTRACT.md)).
- **Generation decisions** live in `core::tcp::ownership`, shared by the stream
  and history engines; the index driver implements the same policy trait.
- **Interface identity is per file.** PCAPNG interface ordinals are numbered
  within a section, so a rotated file restarts them. Packet IDs are the capture
  digest, the 1-based ordinal and the raw record offset, and identical tuples on
  different observation interfaces never merge
  ([ADR 0001](../adr/0001-evidence-policy.md) decision 3).
- **Sealed blobs** (`core::sealed`) give a framed, domain-separated SHA-256 seal:
  tamper evidence and source identity, not a signature.
- **Verification by regeneration** is the project's audit pattern:
  `pcap-history verify` rebuilds the journal and indexes and compares exact
  identities.

## Scope: stitching headers, not bytes

This proposal carries only index-path state across a file boundary: the
session ledger, generation handshake state, per-direction sequence frontiers,
counts and times, and any probe prefix still undecided (bounded by
`max_probe_bytes` per direction). It carries no out-of-order payload and no
partial application unit.

Decoding a field whose bytes straddle two members is the replay path's job: the
session export proposal reads the session's original records from every member,
in chain order, and runs the existing engines over them as one input. That keeps
the index cheap and makes the deep analysis exactly the engines already
qualified.

## Design sketch

**Chain declaration.** A capture chain is declared, never inferred: a capture
point identity, an epoch, and an ordered list of members (sequence number,
object identity with version, expected source SHA-256 when known, and a mapping
from each member's section and interface to the capture point's interface).
Stitching happens only inside one declared chain. Before stitching, each mapped
interface's link type is checked, and its name when the file records one. A
capture service restart, or a re-declared chain, starts a new epoch.

**Checkpoint.** At the end of member N, the index driver writes a sealed
checkpoint of the carried state. It binds:

- the capture point and epoch;
- member N's sequence number, object version and source SHA-256;
- the predecessor checkpoint's digest;
- the analyzer profile digest and engine version.

**Chain cursor.** One authoritative record per (capture point, epoch): the next
member sequence to index, the last committed member and its checkpoint digest,
the committed gaps, and the current chain revision. It is updated only by a
conditional write (compare-and-swap on its version). The cursor, not message
order, schedules work: a notification only wakes the scheduler, which indexes
the member the cursor names when that member's object exists.

**Commit.** Indexing member N stages its outputs and checkpoint, writes the
receipt (the commit point), then advances the cursor. A crash after the receipt
and before the cursor update is repaired by the next scheduler pass, which finds
a receipt whose predecessor digest matches the cursor and advances it. A crash
before the receipt leaves staged files that are discarded. A second worker for
the same member loses the cursor update and publishes nothing new; its outputs,
if complete, must be byte-identical to the winner's.

**Resume and audit.** Normal resume trusts the committed checkpoint the cursor
names, after checking its seal and every bound field. It never re-reads member
N. Regeneration from the members is reserved for audit (`verify-chain`) and
recovery after a refused checkpoint; it reads the members and reports the first
differing checkpoint.

## Gaps, late members and revisions

- **Waiting.** If member N is not present, the scheduler waits up to a bounded
  horizon. On expiry it commits a gap for N. Sessions open at the gap end with
  `coverage: chain_gap`; packets of the same connections in member N+1 start new
  identities at midstream births, each with a `possible_predecessor` link. They
  are not merged, since the tuple may have been reused inside the missing
  member.
- **A late member inside the repair horizon.** Results are versioned by chain
  revision. A late member N opens revision R+1, which re-indexes from member N
  forward. Every later checkpoint changes because its predecessor changed. When
  R+1 reaches the cursor's head, one cursor update makes R+1 current. Until then
  readers see R, never a mixture. R stays readable by explicit revision, so an
  export made from R reproduces byte for byte.
- **A late member outside the horizon** is indexed as a standalone epoch with
  the reason `late_member_outside_horizon` and is not stitched. R is unchanged.

## Boundaries that must stay explicit

- A missing member, or one whose first timestamp precedes the previous member's
  last, makes a chain boundary with a reason. Members are never reordered
  silently.
- A sequence gap at the rotation is a gap in the session's coverage. The index
  records it; the replay path reports the affected unit as undecoded.
- When carried state exceeds its budget, the sessions it cannot carry end at the
  member boundary with `coverage: cut_by_budget`, following the cutoff table in
  the session index proposal; the receipt counts them.

## What the external sources add

- **Arrival order is not chain order.** S3 event notifications arrive at least
  once and unordered
  ([S3 event notifications](https://docs.aws.amazon.com/AmazonS3/latest/userguide/notification-how-to-event-types-and-destinations.html)),
  so a member can be announced before its predecessor, or twice. An SQS FIFO
  queue (reachable from S3 only through EventBridge) preserves the order
  messages were enqueued, which is still notification order
  ([SQS queue types](https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-queue-types.html)).
  That is why the cursor schedules and the queue only wakes.
- **A member exists only when complete.** An object written by multipart upload
  cannot be downloaded until the upload completes
  ([Arkime S3](https://arkime.com/s3)), so indexing lag includes the whole
  rotation period. A time bound on rotation keeps lag bounded; Arkime's default
  rotation is by size only.
- **Arkime splits instead of stitching.** Arkime saves a long connection as
  linked segments (`maxPackets` default 10000, `tcpSaveTimeout` default 480)
  ([settings](https://arkime.com/settings)), and its PCAP export returns them
  together with `segments` set ([API](https://arkime.com/apiv3)). This feature
  keeps one session across files; the parity comparison has to join Arkime's
  segments.
