# Proposal: index one sealed capture into compact session records

Design note for the draft pull request of the same name, which holds the
objectives and acceptance criteria. When the feature lands, its contract moves
into the product docs and this file is deleted.

**Status.** The single-capture index is implemented in `crates/index`; its
contract is [docs/index/CONTRACT.md](../index/CONTRACT.md). It differs from this
sketch in three ways: publication renames a whole run directory instead of
staging files with `Staged` (so concurrent runs of one version publish once);
rows carry only (session, frame), because the range index already holds each
record's offset, length and digest; and the application protocol probe is not
built. Still open here: the probe and the object store adapter.

## What exists today

- **Flows are per window, not per connection.** `flow.start` carries a
  `window_id` and `cross_window_history_retained: false`, and an event's
  `session` is an analysis-window ID, documented as "NOT a claim that this is a
  unique TCP connection" (`crates/stream/src/events.rs`). A window closes after
  2,048 packets, 256 KiB of payload or 100,000 idle frames by default
  (`crates/stream/src/config.rs`), so one long connection becomes several flows
  inside a single capture. Session search needs one record per connection.
- **Generation decisions are already shared.** `core::tcp::ownership` decides
  which TCP generation of a tuple owns a segment: a repeated opening SYN, a
  simultaneous open, a new generation, or a midstream start. The stream's
  `TcpTracker` and the history engine each implement its `OwnershipPolicy`
  (`crates/core/src/tcp/generation.rs`, `crates/history/src/state.rs`). An index
  must reuse it, not restate the rules.
- **Packet identity is provisional until EOF.** A stream run's packet IDs carry a
  run namespace; `capture.complete` binds the run to the source SHA-256 and byte
  count ([streaming contract](../streaming/CONTRACT.md)).
- **The history engine** keeps TCP generations across in-memory evictions and
  separates reused tuples, but it binds one capture per workspace, reads the
  source twice, and journals the raw TCP bytes, so its disk use grows with the
  capture ([history contract](../history/CONTRACT.md)). That is too heavy to run
  on every capture just to build a search index.
- **The packet index** (`PCIDX001`, [FORMAT](../FORMAT.md),
  `crates/snapshot/src/index.rs`) maps frames to record offsets for one capture.
  It holds one whole-source SHA-256 and no per-record hash, and
  `VerifiedIndex::load` re-reads and re-parses the whole source. It cannot
  verify a byte-range read on its own.
- **Absent timestamps exist.** A PCAPNG Simple Packet Block parses to a packet
  with `timestamp: None` (`crates/core/src/capture.rs`), and neither writer can
  emit a packet without a timestamp (`crates/core/src/writer.rs`).
- **Drivers plug into one pipeline.** `core::pipeline` walks the layers; a driver
  supplies a `PacketObserver` and an `EvictionPolicy` and parses no headers itself
  ([ARCHITECTURE](../../ARCHITECTURE.md)).
- **Cost.** `pcap-stream analyze` with full output runs at 1.3 to 1.4 MiB/s on one
  core; traffic the engine only reassembles runs at 5 to 6 MiB/s
  ([STATUS](../STATUS.md#measured)). An index that reassembles and decodes every
  field inherits those rates.
- **Budgets.** Source size defaults to at most 1 GiB; a larger sealed capture
  needs an explicit flag ([ADR 0003](../adr/0003-budgets.md)).

## Two paths, kept apart

The index path and the analysis path have different costs and different
claims, and are built and measured separately.

| | Index path (this proposal) | Replay path (session export proposal) |
|---|---|---|
| Reads | every packet header of every capture | only one selected session's records |
| Holds | fixed-size state per session, plus a bounded probe prefix | whatever the existing engines hold, within their budgets |
| Produces | session identity, counts, times, flags, packet rows | messages, fields, transactions, field evidence |
| Never does | TCP reassembly, application decoding, payload retention past the probe | run over captures nobody selected |

The index path decides *which packets belong to which session*. The replay path
takes that session's original records, in capture order, and runs the existing
engines over them.

## Session identity

One rule, used by this proposal and extended unchanged by the cross-capture one:

- **Scope.** A session lives in one capture point and one chain epoch. A lone
  capture is indexed as a one-member chain: its capture point is the declared
  object identity and its epoch is that object's source SHA-256.
- **Birth.** The packet that started the session: the segment for which
  `core::tcp::ownership` returns a new generation (an opening SYN or a midstream
  start), or the first packet of a UDP or other flow under the idle rule. The
  birth is recorded as (member sequence, member source SHA-256, frame).
- **Identity.** A domain-separated SHA-256 over the capture point, the epoch,
  the birth (member sequence, member source SHA-256, frame) and the scope key
  (section and interface mapped to the capture point, SLL2 link interface,
  VLANs, tunnel path, transport, endpoints). Two sessions cannot share a birth
  packet, so the identity is unique within the scope and stable across re-runs.
- **Community ID** is computed and stored as a correlation field. It leaves out
  interfaces, VLANs and tunnels, and it repeats when a tuple is reused, so it is
  never part of the identity.

### Finalizing identities in one pass

The source SHA-256 is known only at EOF, and rows are streamed long before
that. The pass therefore never needs the final identity:

- During the pass a session is named by its **local key**: (member sequence,
  birth frame). The birth frame is a unique packet of the member, so the key is
  unique within the chain, and it is all a row records.
- Session records are written as sessions close, also under the local key, with
  their scope key and counts. Nothing is held back for EOF.
- At EOF the member's SHA-256 is bound (as the stream engine binds its
  provisional run). Finalization then streams the closed-session file and the
  row file through the bounded external sort, keyed by local key, and computes
  each identity on the way: it is a pure function of constants, the bound
  SHA-256, the birth frame and the scope key, all of which the session record
  carries. A merge join attaches the identity to each row as the sorted output
  is written.
- Memory stays at the sort budget. Nothing is rewritten in place, and an aborted
  run publishes neither the local keys nor the identities.

Sessions born in an earlier member already have final identities: that
member's SHA-256 was bound when it committed, and the checkpoint carries them.

## Fragments

Non-initial IP fragments carry no ports, so they cannot be attributed by tuple.
The index reuses the core's fragment reassembly instead of keeping its own:

- `core::pipeline` reassembles fragments per tunnel path, within the core's
  fragment limits (sets, fragments per set, frame lifetime, contexts), and in
  any arrival order. A completed datagram reaches the observer as an `Arrival`
  whose `packets` lists every contributing fragment. The index assigns all of
  them to the datagram's session at that moment, including fragments that
  arrived before the first.
- A fragment's row is written when its fate is known: at completion (assigned)
  or when the core reports the set incomplete, evicted or reset (unassigned,
  with that diagnostic as the reason). Pending rows are bounded by the core's
  fragment limits, which already hold those fragments' bytes.
- Encapsulation scope and identifier reuse are the core's: contexts are per
  tunnel path, and a reused fragment identifier starts a new set once the old
  one completes or expires.
- A set still open at the end of a member is reported incomplete there. The
  index carries no fragment bytes across a rotation, so its fragments stay
  unassigned with the reason `fragment_set_open_at_member_end`, counted in
  that member's receipt. The next member holds no association state from it,
  so it cannot tell that later fragments continue the set: it reports them on
  its own terms (an incomplete, evicted or reset set, or one open at its own
  end) and counts them in its own receipt. Neither names the other's.

## Design sketch

A fourth driver next to snapshot, stream and history: an index driver whose
`PacketObserver` keeps per-session metadata and whose `EvictionPolicy` keeps no
payload beyond the probe prefix (at most `max_probe_bytes` per direction,
released once the probe decides).

**Ledger.** Per open session: the identity, a `Handshake` state per generation
(as `core::tcp::ownership` reads it), per-direction sequence frontiers, SYN, FIN
and RST observations, first and last raw timestamps, packet and byte counts per
direction, and the probe's selection and status. This is fixed-size state, so
it outlives window cuts without retaining payload. The driver implements
`OwnershipPolicy` over the ledger, so generation decisions follow the same code
as the stream and history engines.

**Packet rows, streamed.** Each packet's row is appended to a per-capture row
file as the packet is seen: frame, record offset, record length, record SHA-256,
section, interface, timestamp presence, and the assigned session identity or an
unassigned reason. Nothing accumulates per session in memory, however long the
session. A bounded external sort by (session identity, frame), with explicit
memory and disk budgets, then produces the per-session lookup. Exceeding either
budget fails the run; a packet list is never truncated.

**Sealed range index** (`range-index.v1`). The artifact export relies on,
sealed with `core::sealed` and named by the receipt. It binds:

- the object identity (store, key, version ID), the source SHA-256 and length,
  and the container format;
- the metadata needed to interpret each record: the classic global header, or
  each PCAPNG section header and interface description block, by offset, length
  and SHA-256, with the parsed link type, snap length, timestamp resolution and
  offset;
- every record's full bytes (record header and packet bytes), by offset, length
  and SHA-256, with its section, interface and data offset.

A seal is not validation: a reader refuses a correctly sealed index whose
frames are out of order or repeated, whose records or metadata blocks lie
outside the source or overlap, or whose records name a block that cannot
interpret them, such as an interface of another section.
Verification streams each digest through a fixed buffer, and an unreadable
source, a source shorter than the index says, and different bytes are three
distinct outcomes: only the last is evidence that the bytes changed.

Hashing the whole record means a change to a timestamp, a length or the packet
bytes all fail verification. Hashing the interface blocks means a changed
timestamp resolution or link type fails too, even when no packet record
changed. `PCIDX001` stays as it is for local files.

**Publication.** Output is staged and published only after `capture.complete`,
through `core::publish::Staged`, with the receipt staged last as the commit
marker. An aborted run publishes nothing. The receipt key is the declared object
identity, the source SHA-256, the analyzer profile digest (every setting that
changes output bytes, as the history engine's `ReplayProfile` does) and the
engine version. The object store adapter adds a separate version binding so
that one version ID can never have two digests.

**Input contract.** Versioned, uncompressed PCAP or PCAPNG originals. A
compressed original is refused with a named error. Supporting one is a separate
decision: either a qualified block-aware reader, or a decoded derivative bound to
the exact original version. Original offsets and decoded offsets are then
separate coordinates, never mixed.

## What a cutoff does

Every cutoff is reported. None silently changes an identity.

| Cutoff | Identity | Coverage | What downstream may claim |
|---|---|---|---|
| Ledger full (active sessions), default policy `fail` | none created | run fails, nothing published | nothing |
| Ledger full, opt-in policy `cut` | the oldest idle session ends; a later packet of the same connection starts a new identity at a midstream birth, with a `possible_predecessor` link | both records say `coverage: cut_by_budget` with the frame | search shows both; export and replay say coverage is partial; parity counts a budget split, not a defect |
| Probe prefix budget, or the probe cannot decide | unchanged | unchanged | protocol is `undecided` with the reason; a protocol filter does not match it unless asked; replay can still decode |
| Capability: a link type, encapsulation or record the index cannot attribute | none | the packet's row says `unassigned` with the reason; counts per member in the receipt | no session export includes it; the coverage statement lists the counts |
| Fragment set incomplete, evicted, reset, or open at a member boundary | none for those fragments | rows `unassigned` with the core's diagnostic or `fragment_set_open_at_member_end`; counted per member | no session export includes them; the coverage statement lists the counts |
| Row file or sort budget | none | run fails, nothing published | nothing |
| Source budget | none | refused before reading | nothing |

## Risks

- A capture that starts mid-connection gives the probe no prefix. Record the
  probe status as it is (`candidate`, `ambiguous`, `unsupported`).
- UDP sessions have no close. Their boundary is the existing idle rule in frames;
  a missing timestamp never creates a time expiry.
- The sort step adds disk traffic proportional to the packet count. Its cost is
  measured with the index path, not hidden in it.

## What the external sources add

- **File sizes.** Arkime's capture rotates at `maxFileSizeG`, default 12 (GB),
  and by size only unless `maxFileTimeM` is set
  ([Arkime settings](https://arkime.com/settings)). The index's source budget
  defaults to 1 GiB, so files of that size need an explicit `--source-bytes`; the
  budget rule itself stays ([ADR 0003](../adr/0003-budgets.md)).
- **Compressed objects.** Arkime's S3 writer compresses PCAP with zstd by default
  before upload ([Arkime S3](https://arkime.com/s3)), and Security Onion's
  Suricata PCAP can be lz4-compressed
  ([full packet capture](https://docs.securityonion.net/en/3/main/full-packet-capture/)).
  The analyzer reads only uncompressed PCAP and PCAPNG and has no third-party
  dependencies, so a compressed pilot feed needs one of the two paths in the
  input contract above.
- **Join key.** Malcolm links Zeek and Arkime records by Community ID
  (`network.community_id`) ([Malcolm and Arkime](https://cisagov.github.io/Malcolm/docs/arkime.html)),
  and Corelight appends it to `conn.log` to pivot to packets
  ([Smart PCAP](https://corelight.com/platform/smart-pcap)). A session record
  carries it for correlation only.
- **Duplicate triggers.** S3 event notifications arrive at least once, can be
  duplicated and are not ordered
  ([S3 event notifications](https://docs.aws.amazon.com/AmazonS3/latest/userguide/notification-how-to-event-types-and-destinations.html)).
  The receipt key makes a duplicate run a verified no-op, including when two
  runs for the same key start together.
- **Closest analogue.** Arkime can "index only the session metadata (SPI data)
  and skip saving PCAP" ([Arkime](https://arkime.com/index)). This index does
  that, with every packet reference bound to a record hash.
