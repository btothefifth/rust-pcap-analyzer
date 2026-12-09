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
2. reads the interface metadata blocks and the listed records by byte range,
   naming the object version;
3. checks the response before using any byte: the returned version ID equals
   the requested one, the returned range equals the requested range, and the
   length matches;
4. hashes each metadata block and each full record against the range index.

## Three kinds of verification

They answer different questions and are never reported as one another:

| Kind | What it establishes | What it does not |
|---|---|---|
| **Record verification** (every export and link resolution) | the bytes actually read: the interface blocks and each exported record match the hashes in the range index, from the named version and range | anything about bytes outside the ranges read |
| **Source-version binding** (once, at index time) | the whole object version hashed to the bound SHA-256 when it was indexed, and the receipt, range index and version binding agree | that the stored bytes are still intact today |
| **Full-source audit** (an explicit command) | re-reading the whole version today reproduces the bound SHA-256 | nothing more; it costs a full read |

A wrong version, a short or shifted range, a changed timestamp with unchanged
payload, and a changed interface resolution inside the records read each fail
record verification. A change elsewhere in the object does not: an export that
never reads those bytes succeeds, and only an audit finds the change.

**Quarantine.** When record verification fails, the version is marked
quarantined in the adapter's store, with the failing record and the reason.
Every later export or link resolution into that version is refused with
`source_quarantined` until an audit and an operator decision clear it. A
successful record verification never upgrades a version to "audited".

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
  multi-chain query has one per chain. This is the input set #18's
  **investigation snapshot** pins, and the manifest also lists the sealed
  artifacts it read, so retention (#9) can keep what it depends on.
- **Linked export, on request.** `--with-predecessors` also exports the
  session's `possible_predecessor` sessions (after a `chain_gap` or a ledger
  cut), predecessors first, as Arkime's `segments` does. The link between two
  sessions is always a `reconstruction-limiting` boundary.
- IP fragments and tunnel outer packets are written as captured. Packets whose
  session assignment is ambiguous are listed in the manifest and left out unless
  an explicit flag includes them.
- **One committed result.** The PCAPNG and its manifest are published together
  through `Staged`, with the manifest staged last as the commit marker. A PCAPNG
  without its manifest is not an export. A failed export publishes nothing.

## Replay: the analysis path

Replay is how a selected session gets deep analysis. It runs the existing
engines over a committed export, with two inputs the manifest supplies
**before** reconstruction, then translates the evidence back:

1. export the session (above);
2. run the existing analyzer over the export file, given the manifest's
   logical observation scope map and coverage boundaries;
3. translate every evidence span through the manifest: the export's frame and
   data offset map to the origin object version, member, member-local section,
   interface and frame, record offset and data offset. The byte range within
   the packet does not change.

Translating events after the analysis cannot recover a field that was never
reassembled, so neither input is applied afterwards.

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

So two members whose interface ordinals or clock metadata differ, but which
the declaration maps to one logical interface, are written as separate
physical export interfaces with exact clocks and are reconstructed as one
scope. Interfaces the declaration keeps apart stay apart, even when their
traffic looks identical. Evidence references then name the original source
coordinates: object version, member, member-local section, interface and
frame, never the export's.

### Coverage boundary kinds

Every coverage boundary has one of three kinds, and the kind applies while the
engines run, not as an annotation added afterwards:

| Kind | During analysis | Missing bytes |
|---|---|---|
| `informational` | nothing changes; the boundary is reported at its position | none implied |
| `pairing-limiting` | reconstruction may continue across it; no request, response or other pairing joins a unit before it with one after it, and an open request at the boundary ends unpaired, naming the boundary | none implied |
| `reconstruction-limiting` | every reassembly and pairing context of the scope ends at the boundary as at the end of a capture, and restarts after it as at a midstream start; no stream range, message, field or pair spans it | `unknown`, even when sequence numbers on both sides look contiguous |

A reconstruction-limiting boundary is also pairing-limiting. The boundary
types and their kinds:

| Boundary | Kind |
|---|---|
| `member_boundary`: consecutive members of one chain, no gap | `informational` |
| `midstream_start`: the session's birth is midstream, so earlier requests were not observed | `pairing-limiting` |
| `chain_gap`, or another chain boundary from #7 | `reconstruction-limiting` |
| `cut_by_budget`: #6's `ledger_cut` under the opt-in `cut` policy | `reconstruction-limiting` |
| `fragment_unassigned`: an unassigned fragment with the session's addresses and IP protocol, which may hold its bytes | `reconstruction-limiting` |
| `ambiguous_excluded`: a packet left out as ambiguous | `reconstruction-limiting` |
| `session_link`: between a predecessor and its successor in a linked export | `reconstruction-limiting` |

A missing length is stated only between two observed edges of the same
direction with no reconstruction-limiting boundary between them; otherwise it
is `unknown`. Replay output records each boundary where it was applied, so a
missing member is never mistaken for an idle period.

**What the export and replay preserve, by construction:**

- **Logical observation scope,** as above.
- **Scope.** VLANs, tunnel paths and endpoints are in the packet bytes, which
  are unchanged.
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
revision, the analyzer profile digest, and the digests of the scope map and
boundary list it was given. Where agreement with a full run is claimed, a differential test
pins it, and every known difference has a test that shows it. A field straddling
two rotated members decodes once, with spans naming both objects, and no
payload is carried in the index path.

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
- Each read names the version ID and sends `If-Match` with the ETag recorded at
  index time, so a replaced object fails with 412 before any byte is used. The
  response's version ID and content range are checked as well.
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
