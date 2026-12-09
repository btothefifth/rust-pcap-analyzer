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

So a changed object, a wrong version, a short or shifted range, a changed
timestamp with unchanged payload, and a changed interface resolution each fail
the export. What this does not cover: an adversary who can rewrite both the
sealed artifacts and the receipt. The receipt's own storage is the trust anchor,
and the product docs must say so.

## Output rules

- PCAPNG is the default. Each source interface (per member, with its link type,
  snap length, resolution and offset) becomes one output interface, so clocks
  are written exactly as captured.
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
  identity with version, source SHA-256, frame, record offset, data offset and
  record hash. It also names the output file's SHA-256 and length.
- IP fragments and tunnel outer packets are written as captured. Packets whose
  session assignment is ambiguous are listed in the manifest and left out unless
  an explicit flag includes them.
- **One committed result.** The PCAPNG and its manifest are published together
  through `Staged`, with the manifest staged last as the commit marker. A PCAPNG
  without its manifest is not an export. A failed export publishes nothing.

## Replay: the analysis path

Replay is how a selected session gets deep analysis. It runs the existing
engines over a committed export:

1. export the session (above);
2. run the existing analyzer over the export file, unchanged;
3. translate every evidence span through the manifest: the export's frame and
   data offset map to the origin object version, record offset and data offset.
   The byte range within the packet does not change.

A field whose bytes straddle two rotated members therefore decodes once, with
spans naming both objects. This needs no carried payload in the index path.
Replay inherits each engine's budgets and coverage statements; a session larger
than the chosen engine's window is analyzed with that engine's stated boundary.
The replay output names the export's manifest digest, so it is reproducible.

## Input contract

The first slice accepts versioned, uncompressed PCAP or PCAPNG originals only.
A compressed object is refused with a named error, not read wrongly. Two ways to
support a compressed pilot feed, each a separate decision:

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
