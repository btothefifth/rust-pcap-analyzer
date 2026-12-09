# Proposal: export exactly one session's packets, and replay them

Design note for the draft pull request of the same name, which holds the
objectives and acceptance criteria. When the feature lands, its contract moves
into the product docs and this file is deleted.

## What exists today

- **Writers.** `core::writer` has a classic `PcapWriter` (one link type,
  microsecond or nanosecond magic) and a `PcapNgWriter` whose interfaces declare
  their own timestamp resolution and offset; a packet whose clock does not match
  its interface is refused. Classic writing rejects sub-microsecond loss in the
  microsecond format ([FORMAT](../FORMAT.md)). Both writers require a timestamp
  for every packet. `copy_exact` copies a whole validated capture; nothing
  exports a chosen set of packets.
- **Absent timestamps.** A PCAPNG Simple Packet Block parses to a packet with no
  timestamp (`crates/core/src/capture.rs`).
- **One packet at a time.** `pcap-evidence packet --index … --frame N` returns
  one packet through a verified `PCIDX001` sidecar.
- **`PCIDX001` cannot verify a range read.** It records one whole-source
  SHA-256 and no per-record hash, and `VerifiedIndex::load` re-reads and
  re-parses the whole source. That is the right check for a local file and the
  wrong one for an object read by range.
- **Set publication.** `core::publish::Staged` publishes several files into one
  directory; the last file staged is the commit marker.
- **An independent reader exists.** `tools/evidence/containers.py` parses PCAP
  and PCAPNG without the Rust code, and `tools/evidence/differential.py` already
  uses it as the exact-packet comparison.
- **Reconstruction keys on the physical interface.** `core::pipeline` builds
  each packet's `Scope` from the record's section and interface
  (`crates/core/src/pipeline.rs`), and flows, reassembly and pairing are keyed
  by it. Two output interfaces are two scopes, so a field whose bytes arrive on
  both is never reassembled, whatever is translated afterwards.

## Trust basis for a range read

The index run reads the whole object once and writes the sealed range index
(`range-index.v1`, defined in the session index proposal). It binds every
record's full bytes (header and packet) and the section and interface blocks
that interpret them. An export then:

1. resolves the session through the receipt and its sealed artifacts, not
   through search documents, which are a projection;
2. reads the listed records and the blocks that interpret them (for PCAPNG,
   the section header and interface blocks of each record's section; for
   classic PCAP, the file header) by byte range, naming the version ID of the
   location read (see range reads below);
3. checks the response before using any byte: the returned version ID equals
   the requested one, the returned range equals the requested range, and the
   length matches;
4. hashes each metadata block and each full record against the range index.

## Three kinds of verification

They answer different questions and are never reported as one another:

| Kind | What it establishes | What it does not |
|---|---|---|
| **Record verification** (every export and link resolution) | the bytes actually read: the section header and interface blocks and each exported record match the hashes in the range index, from the named version and range | anything about bytes outside the ranges read |
| **Source-version binding** (once, at index time) | the whole object version hashed to the bound SHA-256 when it was indexed, and the receipt, range index and version binding agree | that the stored bytes are still intact today |
| **Full-source audit** (an explicit command) | re-reading the whole version today reproduces the bound SHA-256 | nothing more; it costs a full read |

A wrong version or a short or shifted range fails the response check before
any byte is hashed. A changed timestamp with unchanged payload, a changed
interface resolution and a changed section header, inside the records and
blocks read, each fail record verification; a changed section header fails it
only for the records of that section. A change elsewhere in the object does
not: an export that never reads those bytes succeeds, and only an audit finds
the change.

**Read failures and quarantine.** Verifying a record has #6's three outcomes
(`io`, `truncated`, `source_mismatch`), and only evidence about the stored
bytes quarantines a version:

- **A failed read is not evidence.** `io`, and every transport failure the
  response check finds (a short or shifted response, a wrong version ID, a
  failed `If-Match`, a 5xx, a timeout), fail the export with
  `source_read_failed` and the cause. Nothing is published, nothing is
  quarantined, and a retry may succeed.
- **Different bytes quarantine.** Bytes read from the named version and range
  that hash differently from the range index are `source_mismatch`.
- **A shorter object quarantines.** #6's `truncated` is a source that ends
  before a block the index names. Over a range read, a short response alone is
  a transport failure. The contradiction is established only when the store
  reports the object's total length and it differs from the source length in
  the range index; that quarantines with `source_length_mismatch`.

A quarantined version is marked in the adapter's store with the failing record
and the reason. Every later export or link resolution into that version is
refused with `source_quarantined` until an audit and an operator decision
clear it. A successful record verification never upgrades a version to
"audited".

What none of these covers: an adversary who can rewrite both the sealed
artifacts and the receipt. The receipt's storage is the trust anchor, and the
product docs must say so.

## Output rules

- PCAPNG is the default. Each source interface (per member, with its link type,
  snap length, resolution and offset) becomes one **physical export
  interface**, so clocks are written exactly as captured. Physical export
  interfaces are about bytes and clocks only; they never decide which packets
  are analyzed together.
- Classic PCAP is written only when it loses nothing: one link type and
  timestamps representable in the chosen magic. Otherwise the export is refused,
  not converted.
- A packet with no timestamp is refused with a named error that lists the
  frames. No timestamp is invented, and the Simple Packet Block is not copied:
  its meaning depends on interface 0 and the snap length of its source section,
  which an export with several interfaces does not preserve. Copying it
  faithfully is a follow-up if a pilot feed needs it.
- Packets are written in chain-member order, then record order. The manifest
  (`session-export-manifest.v1`) lists each output packet's origin: object
  identity with version, source SHA-256, member, member-local section,
  interface and frame, record offset, data offset and record hash. It also
  names the output file's SHA-256 and length, the logical observation scope
  map and the coverage boundaries (below).
- **Pinned inputs.** The manifest names its inputs explicitly: for each chain,
  the capture point, epoch, revision, the `cursor_sequence` it resolved at and
  the receipt digests used. A bare revision number is never enough, because a
  multi-chain query has one per chain. Next to that receipt subset, the
  manifest records the digest of the #18 **investigation snapshot** the export
  was made under (null for an export made directly from a receipt or revision,
  outside a workspace). The subset alone does not name the snapshot: two
  snapshots can differ in a committed gap or member the session never touches.
  A manifest presented under another snapshot is refused with #18's
  `snapshot_mismatch`. The manifest also lists the sealed artifacts it read,
  so retention (#9) can keep what it depends on.
- **Linked export, on request.** `--with-predecessors` also exports the
  session's `possible_predecessor` sessions (after a `chain_gap` or a ledger
  cut), predecessors first, as Arkime's `segments` does. The link between two
  sessions is always a `reconstruction-limiting` boundary.
- **Several sessions, on request.** An export may name several sessions of one
  chain revision. Their packets go into one file and one manifest, in capture
  order, and one replay sees them together. This is what a negative control
  needs: interfaces the declaration keeps apart must be fed into one replay,
  because two single-session exports would pass even if replay merged every
  interface it received. The manifest names each packet's session.
- IP fragments and tunnel outer packets are written as captured. Packets whose
  session assignment is ambiguous are listed in the manifest and left out unless
  an explicit flag includes them. An included one is marked `candidate_only`
  (see coverage boundary kinds below).
- **One committed result.** The PCAPNG and its manifest are published together
  through `Staged`, with the manifest staged last as the commit marker. A PCAPNG
  without its manifest is not an export. A failed export publishes nothing.

## Replay: the analysis path

Replay is how a selected session gets deep analysis. It runs the existing
engines over a committed export, with three inputs the manifest supplies
**before** reconstruction, then translates the evidence back:

1. export the session (above);
2. run the existing analyzer over the export file, given the manifest's
   logical observation scope map, its coverage boundaries and its
   `candidate_only` packets;
3. translate every evidence span through the manifest: the export's frame and
   data offset map to the origin object version, member, member-local section,
   interface and frame, record offset and data offset. The byte range within
   the packet does not change.

Translating events after the analysis cannot recover a field that was never
reassembled, so none of these inputs is applied afterwards.

### Logical observation scope

A packet's **logical observation scope** is the capture point and the logical
interface the chain declaration (#7) maps its (member, section, interface) to.
For a lone capture with no declaration, each (section, interface) is its own
scope. The manifest maps each physical export interface to one logical
observation scope. `core::pipeline` takes that map as configuration and uses
the scope in place of the physical (section, interface) where it builds a
packet's `Scope`, so flows, reassembly and pairing key on the logical scope.
VLANs, tunnel paths and endpoints still come from the packet bytes. Without a
map, every interface is its own scope, which is today's behaviour.

A packet's **packet scope** is its logical observation scope together with
what the packet bytes add: the SLL2 link interface, the VLAN path and the
tunnel path. It is #6's scope key with the logical observation scope in place
of the member-local section and interface. Coverage boundaries apply per
packet scope, and other notes that mean this combined scope (device
selection, for example) use this term.

So two members whose interface ordinals or clock metadata differ, but which
the declaration maps to one logical interface, are written as separate
physical export interfaces with exact clocks and are reconstructed as one
scope. Interfaces the declaration keeps apart stay apart, even when their
traffic looks identical; the test that shows this feeds both into one replay
(several sessions, above). Evidence references then name the original source
coordinates: object version, member, member-local section, interface and
frame, never the export's.

### Coverage boundary kinds

Every coverage boundary has one of three kinds, and the kind applies while the
engines run, not as an annotation added afterwards:

| Kind | During analysis | Missing bytes |
|---|---|---|
| `informational` | nothing changes; the boundary is reported at its position | none implied |
| `pairing-limiting` | reconstruction may continue across it; no request, response or other pairing joins a unit before it with one after it, and an open request at the boundary ends unpaired, naming the boundary | none implied |
| `reconstruction-limiting` | every reassembly and pairing context of the boundary's packet scope ends at the boundary as at the end of a capture, and restarts after it as at a midstream start; no stream range, message, field or pair spans it | `unknown`, even when sequence numbers on both sides look contiguous |

A reconstruction-limiting boundary is also pairing-limiting. The boundary
types and their kinds:

| Boundary | Kind |
|---|---|
| `member_boundary`: consecutive members of one chain, no gap | `informational` |
| `midstream_start`: the session's birth is midstream, so earlier requests were not observed | `pairing-limiting` |
| `chain_gap`, or another chain boundary from #7 | `reconstruction-limiting` |
| `cut_by_budget`: #6's `ledger_cut` under the opt-in `cut` policy | `reconstruction-limiting` |
| `fragment_unassigned`: an unassigned fragment whose packet scope, addresses and IP protocol match the session's, or one that cannot be decoded, which may hold its bytes | `reconstruction-limiting` |
| `ambiguous_excluded`: a packet left out as ambiguous | `reconstruction-limiting` |
| `session_link`: between a predecessor and its successor in a linked export | `reconstruction-limiting` |

**Fragment candidates.** #6's unassigned rows carry a frame, a reason and a
detail, but no scope or addresses. So the export reads each candidate: every
unassigned frame whose reason is a fragment diagnostic (a retired set's, or
`fragment_set_open_at_member_end`) within the session's frame span, which runs
from its first frame to its last in every member it spans (to the end of a
member it continues past, from the start of a member it continues into). Each
candidate's record is in the range index; the export reads and verifies it like
the session's records, without writing it, and decodes its link, VLAN, tunnel
and IP headers. The boundary applies only when the fragment's packet scope,
addresses and IP protocol match the session's. A candidate that cannot be
decoded as far as the session's headers (an outer fragment of a tunnelled
packet whose inner headers are in another fragment, for example) applies the
boundary, conservatively, unless the headers it does decode already differ
from the session's. At most `--fragment-candidates`
are read (one default next to its struct); more refuses the export with
`export_fragment_candidates`.

**Included ambiguous packets.** A packet excluded as ambiguous is an
`ambiguous_excluded` boundary. One included by the flag is not a boundary: it
is marked `candidate_only`, since another session may own it. Replay reports
every field, message and pair whose evidence spans include its bytes, or that
is built on such a field or message, as `conditional_on` that packet, never as
unconditional.

A missing length is stated only between two observed edges of the same
direction with no reconstruction-limiting boundary between them; otherwise it
is `unknown`. Replay output records each boundary where it was applied, so a
missing member is never mistaken for an idle period.

**What the export and replay preserve, by construction:**

- **Logical observation scope,** as above.
- **Packet scope.** The link interface, VLANs, tunnel paths and endpoints are
  in the packet bytes, which are unchanged.
- **Order.** Member order, then record order within each member: the capture
  order of the session's packets.
- **Coverage boundaries,** applied by kind during the analysis.
- **Provenance.** Every translated span names the origin object version,
  member-local coordinates, record offset and record hash. The object version
  is a locator; the source SHA-256 and record hash are the identity, and a
  copy of the evidence in another store resolves through a verified locator
  mapping without changing either.

**What replay does not reproduce.** An export holds one session's packets and
nothing else, so a replay is a fresh analysis of those packets, not a slice of a
full-capture run:

- the stream engine's windows close after a number of packets or payload
  bytes, and in the full capture other traffic shares those windows, so window
  boundaries fall elsewhere;
- frame-based idle rules count frames, and the export has fewer frames between
  the session's packets;
- packets left out as ambiguous are absent from replay, although the full run
  saw them;
- a full run's transaction pairing and correlators may see neighbouring
  sessions that replay does not.

Replay output therefore states `analysis_scope: session_replay` and names the
manifest digest and its analysis identity: the engine build and format
revision, the analyzer profile digest, and the digests of the scope map,
boundary list and `candidate_only` list it was given. Where agreement with a
full run is claimed, a differential test pins it, and every known difference
has a test that shows it. A field straddling two rotated members decodes once,
with spans naming both objects, and no payload is carried in the index path.

## Input contract

The first slice accepts versioned, uncompressed PCAP or PCAPNG originals only.
A compressed object is refused with a named error, not read wrongly. Arkime's
S3 writer compresses with zstd by default, so the actual pilot feed is
investigated first: its compression setting, block layout and how its packet
positions are encoded. Only then is one of two ways chosen, each a separate
decision:

- **A block-aware read path**, qualified against the writer's actual format:
  how packet positions are encoded, block boundaries, and a test proving that
  every packet is recovered exactly.
- **A decoded derivative**: decompress the exact original version once, store it
  as its own versioned object, and bind it with a derivation record (original
  identity, version and SHA-256, decoder and version, derivative SHA-256).
  Indexing and export then use the derivative's offsets. Original offsets and
  decoded offsets are separate coordinates, and every manifest says which one
  it uses.

## Range reads against an object store

- S3 GetObject takes one range per request: "Amazon S3 doesn't support
  retrieving multiple ranges of data per `GET` request"
  ([GetObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html)).
  A session of N packets scattered through an object can cost N requests. The
  plan therefore coalesces records whose distance is below a bound into one
  range, and reports the request count and the bytes over-read.
- Reads go through the locator mapping that #9's migration writes
  (`locator-mapping.v1`, #29). Each read names the current location's version
  ID and sends `If-Match` with the validator recorded for that location: the
  ETag recorded at index time for an object never migrated, or the copy's own
  for a migrated one. A replaced object fails with 412 before any byte is used.
  The response's version ID and content range are checked as well.
- Bytes are verified against the original range index, whatever location they
  were read from, and evidence keeps the original coordinates. The retrieval
  plan records the location each range was read from; the manifest names only
  original coordinates, so a migration does not change an export.
- S3's stored checksums do not replace the per-record hash. Multipart objects
  carry composite or full-object CRC checksums, not the object's SHA-256, and the
  GetObject page does not state checksums for range reads.
- A zstd-compressed object (Arkime's S3 writer default) has no record offsets to
  range-read; see the input contract.

## How others expose export

Arkime exports one session or many as PCAP or PCAPNG, optionally with all linked
segments (`/api/session/entire/:nodeName/:id/pcap`, `/api/sessions/pcap`,
`segments`) ([API](https://arkime.com/apiv3)). Corelight's Smart PCAP links each
`conn.log` row to its packets (`spcap.url`, Community ID) and requires
authentication and allow/deny lists for every download
([Smart PCAP](https://corelight.com/platform/smart-pcap)). Access control and an
audit trail for exports belong to the deployment; this feature makes the export
exact and checkable.
