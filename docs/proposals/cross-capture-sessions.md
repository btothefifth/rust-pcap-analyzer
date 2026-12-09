# Proposal: carry sessions across rotated capture files

Design note for the draft pull request of the same name, which holds the
objectives and acceptance criteria. It builds on the sealed-capture session
index proposal. When the feature lands, its contract moves into the product
docs and this file is deleted.

## What exists today

- **The stream engine discards reconstruction history at a window boundary.**
  The next window is a new evidence scope, and "raising input limits does not
  eliminate this tradeoff" ([streaming contract](../streaming/CONTRACT.md)). A
  file boundary is at least as hard a cut as a window boundary.
- **The history engine** keeps TCP generations and sequence epochs across
  in-memory evictions, but a generation identifier is derived from the source
  identity, so every identity is local to one capture
  ([history contract](../history/CONTRACT.md)). `pcap-evidence-history-app`
  already carries application state across pages of one sealed range, which is
  the closest existing pattern to carrying state across files.
- **Application continuation** exists per protocol: `protocols::depth::continuation`
  and `protocols::dnp3::continuation` hold partial units between feeds.
- **Interface identity is per file.** PCAPNG interface ordinals are numbered
  within a section, so a rotated file restarts them. Packet IDs are the capture
  digest, the 1-based ordinal and the raw record offset, and identical tuples on
  different observation interfaces never merge
  ([ADR 0001](../adr/0001-evidence-policy.md) decision 3).
- **Sealed blobs** (`core::sealed`) give a framed, domain-separated SHA-256 seal:
  tamper evidence and source identity, not a signature.
- **Verification by regeneration** is the project's pattern: `pcap-history
  verify` rebuilds the journal and indexes and compares exact identities, and
  caches never become imported authority.

## Design sketch

A **capture chain** is declared, never inferred: a capture point identity and an
ordered list of members (sequence number, object identity, expected source
SHA-256 when known, and a mapping from each member's section and interface to the
capture point's interface). Stitching happens only inside one declared chain.
Before stitching, each mapped interface's link type is checked, and its name
when the file records one.

At the end of member N, the index driver writes a **carried-state checkpoint**
as a sealed blob bound to member N's source SHA-256, its predecessor checkpoint
and the configuration digest. It holds:

- the connection ledger;
- per-direction sequence frontiers;
- out-of-order segments pending inside a byte budget;
- each protocol's partial application unit from its continuation parser;
- the evidence spans of the bytes it holds.

Member N+1's run takes the checkpoint as input, so indexing it never re-reads
member N.

A checkpoint is reproducible: regenerating it from member N and member N's own
predecessor checkpoint must give identical bytes. That is how a checkpoint is
verified, in keeping with "restart by replay" elsewhere in the project. A unit
reassembled from bytes in two members keeps spans that name each member's
object identity and record offset.

Session identity is deterministic, mirroring the history engine's generation
identifier. It is derived from the capture point identity, the first member's
source SHA-256, the key, the birth frame and the generation ordinal.

## Boundaries that must stay explicit

- A missing member (sequence number skipped), or one whose first timestamp
  precedes the previous member's last, makes a chain boundary with a reason.
  Members are never reordered silently.
- A sequence gap at the rotation is a gap. The unit that spans it is incomplete
  and is not decoded from partial bytes ([ADR 0001](../adr/0001-evidence-policy.md)
  decision 6).
- When carried state exceeds its budget, the affected sessions end at an explicit
  boundary with a reason; the run states how many.

## What the external sources add

- **Arrival order is not chain order.** S3 event notifications arrive at least
  once and unordered
  ([S3 event notifications](https://docs.aws.amazon.com/AmazonS3/latest/userguide/notification-how-to-event-types-and-destinations.html)),
  so a member can be announced before its predecessor, or twice. The chain is
  ordered by declared sequence numbers: member N+1 waits for member N's
  checkpoint, and a duplicate is a no-op. S3 cannot notify an SQS FIFO queue
  directly (EventBridge can), and FIFO order holds within a message group, so one
  group per capture point gives per-chain order
  ([SQS queue types](https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-queue-types.html)).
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
