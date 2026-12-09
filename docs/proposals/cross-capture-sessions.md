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

**Chain declaration.** A capture chain is declared, never inferred. It has two
parts, each sealed and named by its digest:

- **The header:** the capture point identity, the epoch, and the capture
  point's logical interfaces (each with its link type, and its name when
  known).
- **One entry per member:** the sequence number, the object identity with
  version, the expected source SHA-256 when known, and the mapping from each of
  the member's (section, interface) pairs to a logical interface.

Stitching happens only inside one declared chain. Before stitching, each mapped
interface's link type is checked, and its name when the file records one. The
mapping is applied before any session is keyed, so a member-local interface
ordinal never reaches the scope key; #6's identity takes the logical interface.

The declaration is bound, not just checked by its parts. The epoch's first
cursor record holds the header digest, and every receipt and checkpoint binds
both the header digest and its own member entry's digest. Entries are
append-only. A changed header, or a changed entry for a member already
committed, is a new declaration: it starts a new epoch, and resume refuses any
checkpoint bound to another header or entry digest
(`checkpoint_declaration_mismatch`). Epoch, predecessor, source and profile
checks alone do not prove that the same mapping was used, so a declaration
change can never reuse an old checkpoint. A capture service restart starts a
new epoch too.

**Checkpoint.** At the end of member N, the index driver writes a sealed
checkpoint of the carried state. It binds:

- the capture point and epoch;
- the declaration header digest and member N's entry digest;
- member N's sequence number, object version and source SHA-256;
- the predecessor checkpoint's digest;
- the analyzer profile digest and #6's format revision.

The profile digest covers #6's profile, every setting that can change an
output byte, including the ledger policy and `--max-sessions`, so a checkpoint
carries the policy it was made under. Budgets that only decide whether a run
completes are not in it (see the last boundary below).

**Chain cursor.** One authoritative record per (capture point, epoch). It is
small and bounded; long-lived history lives in immutable pages it references.
The cursor holds:

- `cursor_sequence`, which grows by exactly one on every accepted update;
- the declaration header digest;
- the current revision, and a pending revision with its head when a repair is
  running;
- the next member sequence to index;
- the head: the last committed member, its receipt or gap digest and its
  checkpoint digest;
- the history tail: at most P − 1 entries not yet in a sealed page;
- the last sealed page's number and digest.

**History pages.** A committed entry is (member sequence, `committed` or
`gap` with its reason, receipt or gap-record digest, checkpoint digest). Once
the tail holds P entries, they move to a sealed page that names the previous
page's digest. The page is written create-only under a key derived from
(capture point, epoch, revision, page number) before the cursor update that
empties the tail; an identical second write is a no-op, and different bytes are
a conflict that stops the update. A revision R+1 writes its own pages from the
page holding its first re-indexed member. An immutable revision record, written
create-only when the repair starts, names its base revision R, the base's
revision record digest and the first page R+1 wrote; earlier pages are R's. The
cursor's encoded size is therefore bounded by P, however long the chain runs,
and a reader finds a member's entry by page number, following base revisions
only for pages the revision did not rewrite, never by scanning the history.

**Order and compare-and-swap are separate.** The cursor is updated only by a
conditional write on the store's version token: an ETag on S3, a generation in
the native filesystem backend. The token is opaque and only compared for
equality, never ordered. Logical order is `cursor_sequence`, the revision and
the member sequence, all fields inside the record. The cursor, not message
order, schedules work: a notification only wakes the scheduler, which indexes
the member the cursor names when that member's object exists.

**Prepared, committed and searchable.** Three states, and one decision
between the first two:

- **Prepared.** A worker writes member N's sealed artifacts and its **receipt**
  as create-only, content-addressed objects. The receipt binds its context: the
  capture point, epoch and revision, the declaration header and member entry
  digests, the member sequence, the version binding, the predecessor
  checkpoint digest it was built on, the analyzer profile and its own
  checkpoint digest. Two workers preparing the same context write
  byte-identical receipts, so the second write is a verified no-op. Nothing
  prepared is visible to any reader.
- **Committed.** The single authoritative commit decision is a compare-and-swap
  on the chain cursor from the version token the worker read. It makes (member,
  receipt digest) the head, adds the previous head to the history tail (moving
  a full tail to a sealed page first), and increments `cursor_sequence`. The
  swap is accepted only if the receipt's revision and
  predecessor digest equal the cursor's current head for that revision. A
  stale worker, one that built on an older head or revision, fails the swap,
  and its prepared objects stay unreferenced. Readers and exports resolve only
  receipts the cursor references.
- **Searchable.** Search visibility is derived from the committed cursor by
  the object-store adapter's visibility protocol, never decided by a worker.
  A crash between the cursor swap and the alias update leaves the member
  committed but not yet searchable; the next visibility pass catches up.

A crash before the swap leaves only prepared objects, which a later run
reuses or a sweep removes. A crash after the swap is complete as far as
commitment is concerned.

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
  revision. A late member N opens revision R+1 in the cursor as a pending
  revision, which re-indexes from member N forward. Every later checkpoint
  changes because its predecessor changed. Normal ingestion keeps committing
  new members to R meanwhile. The repair catches up behind a fence and then
  one cursor swap makes R+1 current (below). Until then readers see R, never a
  mixture. R's receipts, pages and artifacts stay resolvable by explicit
  revision, so an export made from R reproduces byte for byte.
- **Repair always finishes.** Chasing R's moving head can go on forever when
  ingestion is as fast as repair, and R+1 then never reaches the head, so a
  bound on switch attempts alone is never reached either. So the repair fixes
  its target when it starts: R's head at that moment, H0, recorded in the
  pending revision. The work before the fence is members N through H0. The
  repair sets `switch_pending` in the cursor when R+1 reaches H0, or earlier
  once R+1 is within `--repair-drain-members` of R's current head; it indexes
  nothing more until the flag is set or refused. Setting the flag is a
  compare-and-swap that races ingestion's commits, and each failed swap is an
  attempt: at most `--repair-switch-attempts` (one default next to its
  struct). When the attempts are used up, the repair records `repair_failed`
  with the reason `fence_contention` and leaves R current; no flag was set,
  so none is cleared. While the flag is set, ingestion still prepares members
  but commits none to R. The swap that sets the flag records the lag at that
  moment, L: the members R holds beyond R+1's head. The repair indexes those L
  members and switches, so ingestion waits for at most L member indexings.
  The members prepared meanwhile then fail the predecessor check, as stale
  workers do, and are prepared again on R+1's head. The whole repair indexes
  at most (H0 − N + 1) + L members. The cursor records the outcome:
  `switched`, with the members indexed before the flag, L and the failed
  swaps, or `repair_failed` with a named reason. Before the flag the reason
  is `fence_contention`; after it, the late member's object is gone or
  indexing a member fails, and the flag is cleared. Either way R stays
  current. No other outcome exists.
- **A superseded revision stands without the cursor.** Before the swap that
  makes R+1 current, the repair seals R's history tail, R's head included
  (neither changes once the flag is set), into a final page, possibly
  partial, written create-only like any page. It
  then writes, create-only, R's end record, which names that page's number
  and digest. R stays resolvable by explicit revision from its end record and
  pages, without the cursor. Removing a superseded revision's pages, records
  or artifacts checks #19's retention pins first: a pinned item is kept, and
  the remover records `retained_pinned_by_case` with the pin's holder, a case
  revision or a user-pinned snapshot (#19).
- **A late member outside the horizon** is indexed as a standalone epoch with
  the reason `late_member_outside_horizon` and is not stitched. R is unchanged.

## Boundaries that must stay explicit

- A missing member, or one whose first timestamp precedes the previous member's
  last, makes a chain boundary with a reason. Members are never reordered
  silently. Open sessions end at a chain boundary as they do at a gap, and the
  next member's packets start new identities with `possible_predecessor` links.
- A sequence gap at the rotation is a gap in the session's coverage. The index
  records it; the replay path reports the affected unit as undecoded.
- An IP fragment set open at the rotation is not carried. Claims stay within
  what each member retained: member 1's open sets are unassigned with
  `fragment_set_open_at_member_end` and counted in member 1's receipt. Member 2
  has no association state from member 1, so it cannot tell that its
  fragments continue those sets. It reports its own unresolved fragments
  independently, with whatever the core reports for them there (an incomplete
  or evicted set, or a set open at member 2's end), counted in member 2's
  receipt. Neither record names the other member's fragments.
- Carried state follows #6's ledger policy, which the profile selects and the
  checkpoint binds. Under the default, `--ledger-full fail`, a member whose
  carried and new sessions exceed `--max-sessions` fails with #6's
  `index_sessions`: nothing is prepared, the cursor does not move, and the
  member is retried only by an explicit operator decision. Under `cut`, chosen
  explicitly, the sessions end as #6 ends them (`end.reason: ledger_cut`), and
  the receipt counts them. The carried state then includes #6's
  predecessor-link table: at most `--max-sessions` links, the oldest
  forgotten first and counted in `predecessor_links_forgotten` in the receipt
  of the member whose cut forgot it. A later session of a cut tuple, in the
  same member or a later one, names a `possible_predecessor` only while the
  table still holds the link; a link forgotten before the tuple returns is
  counted, not named.
- A member is never indexed under another profile than its predecessor's
  checkpoint: that is a profile mismatch, refused at resume. #6's profile
  holds every setting that can change an output byte: the capture point,
  `--max-sessions`, the ledger policy, the idle rules, the stream span, the
  tunnel depth, the fragment limits, the checksum policy, the Community ID
  seed and the parse mode. Changing any of them means re-indexing the chain
  from its first member under the new profile. The budgets that only decide
  whether a run completes (sort memory, work bytes, source bytes, metadata
  records, provisional FIN positions) are not in the profile: a member that
  failed on one may be retried with a larger one, and nothing already
  committed is re-indexed.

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
