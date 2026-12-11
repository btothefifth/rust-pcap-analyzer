# Capture chain cursor

A store is scoped to one capture point and epoch. The current cursor selects
the only committed history. A notification wakes the scheduler. The scheduler
reads the cursor to find the next member. Member numbers, revisions and page
numbers start at 1. The empty view has cursor sequence 0.

## Committing a member

A worker reads a snapshot and prepares a sealed receipt or a gap record and
its checkpoint. The chain driver verifies their bindings before passing a
`Prepared` value to `Snapshot::commit`. The cursor checks the header, revision,
scheduled member and predecessor checkpoint. A gap means the member was
missing at the wait deadline. Its receipt field identifies the gap record.

The worker conditionally replaces the cursor with the exact opaque version
token it read. A successful change advances `cursor_sequence` by one, even
when only repair progress changed. A lost race returns false. Reload the
cursor before retrying. A stale worker cannot overwrite a newer head, and an
unreferenced prepared directory has no reader visibility. Search visibility
is a separate concern for a downstream adapter.

## Bounded history

Each branch has one head, up to 63 earlier entries in its tail, and a link to
its last sealed page. Committing member 65, for example, first seals members
1 through 64 in page 1. A page binds its header, revision, number, previous
page digest and entries. Each entry records its producer revision, sequence,
status and both digests. The cursor holds at most two branches. The binary
cursor, any page and each revision or end record individually fit within
16 KiB. Store implementations must enforce that bound on read. This bounds
one record. Total retained storage grows with history and, in the local
backend, with immutable cursor generations.

Records use the index's little-endian codec and a terminal SHA-256 over
`pcap-evidence.chain.cursor.v1`, a NUL, and all preceding bytes, including a
record kind. A seal detects corruption and gives no proof of authorship.
Immutable creates accept identical bytes and reject conflicting bytes. A
crash after page creation and before CAS therefore leaves a reusable page.

To find member N, select page `ceil(N / 64)`. A revision record is keyed by revision and digest so a losing repair cannot reserve the next revision. It names the
first page it owns and its base revision and base record digest, if any.
Follow base records only while the requested page precedes the first owned
page. An inherited entry keeps its original receipt and checkpoint even in a
rewritten page. A lookup checks the requested page's seal and key and, for
the last page, the cursor or end record's digest. It does not walk the whole
digest chain. Regeneration from the original members is a separate audit.

## Late members

A repair starts only at a gap. The default repair horizon covers the last
1,024 positions. An older arrival returns `late_member_outside_horizon` for
standalone indexing, leaving the current cursor unchanged.

1. A pending revision copies the prefix of the page containing the gap. It
   records the current head H0 as its fixed target. Ingestion can keep
   committing to the old revision. Readers see only that revision.
2. When the pending head reaches H0 or is within the drain distance (default
   8), the cursor remembers that a fence is due. Racing ingestion cannot
   cancel this decision. Repair stops indexing and attempts to set
   `switch_pending` by CAS, up to four attempts by default. The winning CAS
   records lag L and the number of failed swaps. If all attempts lose, a
   separate CAS records `repair_failed` with reason `fence_contention`.
   If this outcome write also races, the API reports
   `repair_failure_contention`. Retry only the failure record with
   `Snapshot::fail`. A store that refuses every update cannot persist an
   outcome. Failed fence attempts are counted within one fence invocation.
3. Under the fence, ingestion may prepare work and cannot commit. Repair
   processes exactly the L outstanding positions. For a repair beginning at
   N, the number of positions advanced is at most `H0 - N + 1 + L`. Lost
   worker races or crashes can require preparing the same position again.
   If a source disappears or indexing fails, recording the failure releases
   the fence and preserves the old revision. Failed attempts consume their
   revision numbers to keep their immutable objects isolated.
4. Once caught up, only finalization remains. Seal the old tail and head in
   a final page, write its end record, then conditionally switch revisions.
   A retry can reuse both immutable objects. The cursor records `switched`,
   the count indexed before the fence, L and the failed swaps.

`Snapshot::json` projects the committed head, progress and last outcome as
[chain-cursor.v1](../schemas/chain-cursor.v1.schema.json). The projection
omits pending receipt identities.

## Historical reads and removal

`Snapshot::lookup` resolves a committed revision explicitly. Once a revision
has been superseded, `historical` can resolve it from its end record without a
live cursor. Existing exports should retain the revision they used.

The retention adapter must hold an exclusive transaction over pins and
references throughout `cursor::remove`. A pin on an item or containing
revision records `retained_pinned_by_case` with its case revision or
user-pinned snapshot. A shared page, revision record or artifact still in
use is retained even without a pin. No automatic sweep or case registry is
provided by the cursor.
