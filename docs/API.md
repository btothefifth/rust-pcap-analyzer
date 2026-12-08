# API and command-line guide

## Library map

The workspace crates, from the bottom up ([ARCHITECTURE](../ARCHITECTURE.md)
has the dependency graph and the pipeline):

| Crate | Package | Holds |
| --- | --- | --- |
| `crates/core` | `pcap-evidence-core` | errors, limits, JSON, provenance (`EvidenceBytes`, `Evidence`), capture containers, link/IP/tunnel layers, fragments, TCP tracking and reassembly, publication |
| `crates/protocols` | `pcap-evidence-protocols` | DNP3, Modbus/TCP and IEC 60870-5-104 semantics, the transaction correlator, the DNP3 confirmation correlator, the depth decoders and the product framers |
| `crates/snapshot` | `pcap-evidence` | `engine::analyze` over a whole capture, the JSON report, the packet index |
| `crates/stream` | `pcap-evidence-stream` | the bounded streaming runner, plugins and the hash-chained event log |
| `crates/history` | `pcap-evidence-history` | the on-disk TCP journal, range queries and history-app continuation |
| `crates/bgp` | `pcap-evidence-bgp` | BGP wire decoding, sessions, RIB candidates, MRT/BMP import, sealed stores, replay, policy and association |
| `crates/product` | `pcap-evidence-product` | `pcap-product` and `pcap-depth`: the protocol registry, the depth sink and the BGP glue |
| `crates/ffi` | `pcap-evidence-ffi` | the C ABI over snapshot analysis |

### BGP modules

The BGP contracts in `product/` describe each surface; the code is in
`pcap_evidence_bgp`:

- `wire` and `session::decode::decode_pcap`: one already-framed message under a
  bounded `SessionState` ([BGP_WIRE](product/BGP_WIRE.md#producer)).
- `pipeline::captured::CapturedSessionPipeline`: one captured TCP session
  applied atomically to the decoder, the session observer and the Adj-RIB-In
  candidates, with explicit EOR, reset, gap and generation boundaries
  ([BGP_WIRE](product/BGP_WIRE.md#captured-pipeline)).
- `store::{captured, mrt_blob, bmp_blob, mrt_stream}`: sealed source journals
  that replay exact bytes in a fresh process
  ([BGP_SOURCES](product/BGP_SOURCES.md#stores-and-fresh-replay)).
- `import`: MRT and BMP containers and imported context
  (`import::context::{normalize_with_context, normalize_imported}`,
  [BGP_SOURCES](product/BGP_SOURCES.md)).
- `rib`: the two route reducers: the versioned Adj-RIB-In (`rib::adj_rib_in`,
  [BGP_STATE](product/BGP_STATE.md#adj-rib-in)) and the candidate state
  (`rib::candidate_state`, [BGP_STATE](product/BGP_STATE.md#candidate-state)),
  the reducer of MRT and BMP replay, feed replay and association selection.
- `analysis::{replay, policy, association}` and `persisted`: replay of
  normalized feeds, explainable policy, evidence association and the persisted
  consumers ([BGP_SOURCES](product/BGP_SOURCES.md#ordered-feed-replay),
  [BGP_STATE](product/BGP_STATE.md), [BGP_ANALYSIS](product/BGP_ANALYSIS.md)).

No BGP output claims RIB installation, best-path selection, endpoint behavior,
reachability, causality or complete conformance. Captured and imported
observations share one normalized shape with explicit `captured` and `imported`
source kinds; imported observations are not wire-verified. Malformed known
attributes follow their offline discard, treat-as-withdraw or session-reset
disposition. The [BGP completion contract](product/BGP_COMPLETION.md) holds the
support matrix.

### DNP3 confirmation candidates

`correlate::dnp3_confirmation_candidates(&applications, &limits, boundaries)`
in the snapshot crate, and the stream's `dnp3.confirmation_candidate` events,
come from one correlator (`pcap_evidence_protocols::dnp3::confirm`). Each
verified side carries application and fragment references, addresses, captured
direction, link DIR, raw application flags, function and sequence, exact header
spans, packet ids and CRC-checked link-header dependencies
(`dnp3::workflow::fragment_witness`). A candidate is a fragment-identifier
observation, not a request/response transaction, and does not establish
receipt, causality, acceptance, device effect, authentication or conformance.
`Analysis::dnp3_confirmation_candidates` and `dnp3_confirmation_error` hold the
result; [DNP3_WORKFLOWS](DNP3_WORKFLOWS.md) and
[streaming/CONTRACT](streaming/CONTRACT.md) have the rules and the verdict
vocabulary.

### Bounded DNP3 Group 0 attributes

`pcap_evidence_protocols::dnp3::objects::decode` accepts bounded Group 0 attribute object regions
when called with `Context::ResponseValues`. Each `attribute_value` record retains
the exact envelope range and exposes `data_type`, the encoded `length`, and a
source-bound `value`. Unsigned and signed integers use only 1/2/4-byte widths;
floats retain IEEE bit patterns at 4/8 bytes; DNP3 time is a raw 6-byte value;
known boolean variations are decoded from the signed-integer wire type. Visible
strings, octets, bit strings, unknown data types, and attribute-list payloads are
hash-only; even-width list payloads additionally emit exact `attribute_list_entry`
records. Group 0 variation 254 read requests are retained as header-only evidence
under `Context::ReadHeaders`. Invalid widths, odd list payloads, and truncation
stop at the earliest untrusted byte without resynchronizing. No attribute name,
vendor meaning, security meaning, endpoint state, or write effect is inferred.

### Bounded DNP3 Group 70 file objects

Under `Context::ResponseValues` and `Context::FileValues`, the same decoder
accepts DNP3 Group 70 free-format
qualifier `0x5B` object envelopes for variations 3--8. Each `file_object` record
retains its exact length-prefixed object span. Variations 3 and 4 expose bounded
command metadata/status; variations 5 and 6 expose file handles and full-width
block numbers; variation 7 exposes validated descriptor metadata; and variation 8
retains the specification length. Status fields and optional status text are
bounded. Filename, file specification, authentication-key, status text, and
transport content bytes are represented only by length plus SHA-256 digest.
Variation 2 authentication objects stop with an explicit unsupported result. The
opt-in product depth observer additionally correlates complete assembled Group 70
observations into bounded file-transfer candidates keyed by capture session,
endpoint pair, and file handle. It retains block hashes, gaps, duplicates,
metadata conflicts, and packet witnesses, but never exposes raw sensitive bytes,
claims endpoint acceptance/write/close effects, or treats a candidate source
coverage match as successful device behavior. Full endpoint-authoritative
transfer semantics and secure authentication remain open.

The examples below use the included API, not `pcap-parser` or libpcap APIs.
They are not compiled by the gates; the crate tests and doctests are the
checked usage.

## Borrowed container parsing

```rust
use pcap_evidence_core::capture::{CaptureIter, ParseMode};
use pcap_evidence_core::{Limits, Result};

fn inspect(bytes: &[u8]) -> Result<()> {
    for item in CaptureIter::new(bytes, Limits::default(), ParseMode::Strict)? {
        let record = item?;
        if let Some((meta, data)) = record.packet() {
            println!("frame={} interface={} bytes={} time={:?}",
                     meta.frame, meta.interface, data.len(), meta.timestamp);
        }
        // record.raw() preserves the entire original record/block.
        // record.offset() is the source byte offset.
    }
    Ok(())
}
```

`CaptureIter` borrows packet and raw-block bytes from its input. Section/interface
state and option metadata still need bookkeeping. A returned raw record is not an
owned packet and cannot outlive the input snapshot. Errors fuse the iterator.

## Streaming record reader

```rust
use std::fs::File;
use pcap_evidence_core::capture::{CaptureReader, ParseMode};
use pcap_evidence_core::{Limits, Result};

fn stream(path: &str) -> Result<()> {
    let input = File::open(path)?;
    let reader = CaptureReader::new(input, Limits::default(), ParseMode::Strict)?;
    for item in reader {
        let record = item?; // owns this record's bytes
        if let Some((meta, bytes)) = record.packet() {
            println!("{} {}", meta.frame, bytes.len());
        }
    }
    Ok(())
}
```

Short reads and interrupted reads are handled explicitly. The reader's configured
input/record/packet limits still apply; streaming does not disable budgets. It is
synchronous `std::io::Read`. There is no Tokio/mmap adapter advertised in this version.
The common incremental `Decoder` is the extension seam, not a duplicate parser.

## Streaming events

An `EventSink` receives `pcap_evidence_stream::Event` values. `event.data` is a
typed `events::Payload` (`Packet(PacketObserved)`, `FlowStart`, `Message`,
`Transaction`, `Dnp3Confirmation` and so on) and `event.kind()` is derived from
it. Construct an event with `Event::new(status, payload)`; `Event::open(kind,
status, json)` carries data a caller builds as JSON. `Output::message` takes
`impl Into<Message>`, so a plugin may still pass its own `Json`, which is emitted
as given. Sinks add fields with `Event::extend(name, value)`, which refuses names
outside `depth_`/`product_`, a name already present and non-object data, and read
them back with `extension`/`extensions`. `event.data_json()` renders the payload
followed by its extensions, and `event.json(run_id, sequence)` the whole
`pcap-evidence.event.v2` event. See [streaming/CONTRACT.md](streaming/CONTRACT.md).

## Full offline analysis and labels

```rust
use pcap_evidence::{correlate, engine::{analyze, Config}, report};
use pcap_evidence_core::Result;

fn analyze_json(bytes: &[u8], labels: Option<&str>) -> Result<String> {
    let mut analysis = analyze(bytes, Config::default())?;
    if let Some(tsv) = labels {
        correlate::apply_labels(&mut analysis, tsv)?;
    }
    report::analysis(&analysis, false).encode_bounded(64 * 1024 * 1024)
}
```

The engine consumes an immutable snapshot. It retains bounded reconstructed payload
and source spans. Reports are derived values, not authenticated declarations.
`has_diagnostics()` detects supported-path degradation; `false` does not prove the
capture includes every wire packet or that an attack was benign.

Configuration fields include limits, capture parse mode, overlap policy, checksum
policy, idle timeout in integer nanoseconds and explicit DNP3, Modbus and IEC 104
port lists.
Protocol service-role configuration is not inferred from which side sent the SYN.

Network `Scope` keeps the capture `section` and `interface` separately from
`link_interface`, the optional interface index in a Linux SLL2 header. Fragment
and TCP reconstruction use all three plus the VLAN stack; reports and streaming
flow keys preserve `link_interface` as a number or `null`. Linux SLL has no such
index. A shared capture interface does not combine traffic from distinct SLL2
interfaces.

`Datagram::checksum_context` records whether the supported pseudo-header uses
the base IP addresses. IPv6 Routing headers, IPv6 Home Address options, and IPv4
loose/strict source-route options currently produce `ChecksumContext::Unsupported`.
Under `Observe`, their TCP checksums and nonzero UDP checksums are
`Checksum::NotChecked`;
`RequireValid` returns `UnsupportedNetwork` with field
`transport_checksum_operands`. The parser does not infer a final destination or
home source from unsupported option semantics. Ordinary checksums retain their
valid/invalid result, IPv4 UDP zero remains optional, and IPv6 UDP zero remains
invalid. The context survives fragment reconstruction and extension headers
following a Fragment header. This is a bounded checksum limitation, not support
for the routing or mobility profiles.
The checksum operand boundary follows
[RFC 8200 section 8.1](https://www.rfc-editor.org/rfc/rfc8200#section-8.1),
[RFC 6275 sections 6.3 and 11.3.1](https://www.rfc-editor.org/rfc/rfc6275#section-6.3),
and [RFC 9293 section 3.9.2.1](https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.1).

### Configured UDP DNP3 and advisory probes

When either endpoint of a decoded UDP datagram uses a configured DNP3 port,
`engine::analyze` creates one `datagram::DatagramAnalysis` entry. Its payload and
packet IDs retain the original source spans, and its DNP3 result is decoded with
fresh state for that datagram only. A UDP datagram is not treated as an ordered,
reliable stream: separate datagrams are never concatenated, retransmitted, or used
to complete one another. The JSON projection exposes these entries as
`udp_applications` and includes `reconstruction_scope` to make that boundary
machine-readable.

DNP3 frames retain their raw link-control byte and decoded direction/PRM/FCB/FCV/
DFC fields. A reserved secondary control bit or an unknown link function is
retained as evidence but adds `dnp3_reserved_link_control_bit` or
`unsupported_dnp3_link_function` to the result issues; it never authorizes a
transport or application reconstruction.

`protocol::ProbeRegistry` is an explicit extension point for bounded, read-only
prefix probes. Built-in DNP3, Modbus and IEC 104 probes report a structural observation and
their examined extent; they do not select the engine protocol, assign probability,
authenticate a peer, or authorize transaction correlation. A caller must provide a
contiguous prefix and inspect all returned observations when multiple probes match.
The engine's own dispatch table is `ProbeRegistry::applications()`, whose entries
(`protocol::Application`) pair each protocol's probe with its decoder; the
selection it makes for each flow is kept in `Analysis::selections()`.

## Sidecar index

```rust
use pcap_evidence::index::{Index, VerifiedIndex};
use pcap_evidence_core::{Limits, Result};

fn first_packet(bytes: &[u8]) -> Result<Vec<u8>> {
    let sidecar = Index::build(bytes, Limits::default())?.encode()?;
    let verified = VerifiedIndex::load(bytes, &sidecar, Limits::default())?;
    Ok(verified.packet(1)?.to_vec())
}
```

Build/load scans source bytes. Load checks the sidecar structure and hashes, then
reconstructs canonical metadata from the exact source borrow. Only after that gate
can repeated `packet(frame)` accesses be direct indexed slices. `time_range(start_ns,
end_ns)` scans entries without assuming capture order is timestamp order; missing or
inexact times appear in `unresolved_frames` rather than disappearing.

## Writers

```rust
use pcap_evidence_core::capture::Endian;
use pcap_evidence_core::time::{Resolution, Timestamp};
use pcap_evidence_core::writer::PcapNgWriter;
use pcap_evidence_core::{Limits, Result};

fn wrap_packet(packet: &[u8]) -> Result<Vec<u8>> {
    let mut writer = PcapNgWriter::new(Vec::new(), Endian::Little, Limits::default())?;
    let interface = writer.interface(1, 65535, Resolution::Decimal(9), 0)?;
    let original = u32::try_from(packet.len())
        .map_err(|_| pcap_evidence_core::Error::limit("packet_bytes"))?;
    writer.packet(interface,
        Timestamp { ticks: 1_000_000_000, resolution: Resolution::Decimal(9), offset_seconds: 0 },
        original, packet)?;
    writer.finish()
}
```

This writer records bytes with caller-declared link type; it does not validate that
those bytes actually encode an Ethernet packet. Classical `PcapWriter` requires an
exactly representable timestamp; it refuses implicit sub-microsecond loss.
`copy_exact` validates an entire source before archival byte copying. It is not a
semantic edit operation that transplants do-not-copy custom extensions.

A generic `Write` failure can leave a partial output. After that failure, discard the
writer and the incomplete result. Prevalidation rejection occurs before the write
and permits a subsequent valid packet. Use `publish::write_new` to create a new
filesystem result without clobbering an existing output.

## CLI options and behavior

Use `--help` for the exact schema. Paths and arguments must be UTF-8 in the CLI;
library callers can use normal Rust path/read APIs. Flags with values accept one
occurrence, except `--dnp3-port`, `--modbus-port` and `--iec104-port`, which take
comma lists and may repeat: the first occurrence replaces the protocol's default
ports, later ones add distinct values, and a list holds at most 128 ports
(`cli_options::extend_ports`). `--tunnel-depth N` (0-16, default 4) sets
`Config::tunnels`: the snapshot decodes link extensions and up to N tunnels as the stream
engine does, reports tunnelled TCP flows with a `tunnel_path` in their scope and packets,
and echoes `tunnels` in its configuration; a UDP datagram whose tunnel candidate was
rejected keeps the rejection as a packet warning (`tunnel_candidate_rejected:<reason>`).
The context with no tunnel path keeps the whole fragment budget; tunnel contexts share it,
so the walk retains less than twice `max_retained_payload` in fragments. With tunnels on,
`max_fragment_sets` and `max_retained_payload` must each be at least `Tunnels::max_contexts`.
`--tunnel-depth 0` decodes the capture link straight to IP and reports a tunnel protocol
as an unsupported transport. No environment variable silently changes analysis.

The external label format is strict UTF-8 TSV with this header (tab separators):

```text
attempt_id	start_ns	end_ns	src_ip	src_port	dst_ip	dst_port	transport
```

Each row has a distinct ID, signed integer nanosecond start/end with `start <= end`,
exact IP addresses and ports, and `tcp` or `udp`. Bounds are inclusive; matching is
bidirectional. Wildcards, duplicate IDs, invented epoch defaults and float timestamps
are not accepted. `tests/fixtures/attempts.tsv` is an executable example.

Every tool (`pcap-evidence`, `pcap-stream`, `pcap-product`, `pcap-depth`,
`pcap-history` and `pcap-evidence-history-app`) shares one exit table: **0**
completed; **2** usage/label error; **3** I/O/publication failure; **4**
malformed/unsupported input, an exceeded budget, or a `--require-clean`
diagnostic result. A failure writes one line to standard error,
`{"error":{"code":...,"offset":"...","field":...,"detail":...}}`.
For `--require-clean`, the analysis report is still emitted before exit 4. An ordinary
`analyze` may complete with nonempty diagnostics and exit 0; consumers must inspect
report status, not infer clean evidence from successful process exit.

## Opt-in protocol depth and history

The product crate exposes pcap_evidence_product::deep for an already-framed,
source-bound EvidenceBytes unit. The caller supplies the protocol hypothesis,
Context and Limits. Reports are partial observations with exact message-relative
field ranges and explicit unsupported/incomplete/ambiguous notes.

The pcap-depth command provides deliberately separate decode, capture, and BGP
journal workflows:

```sh
pcap-depth decode opcua_tcp unit.bin --ua-security-none
pcap-depth analyze capture.pcap --workspace NEW_DIRECTORY --format ndjson
pcap-depth bgp import-mrt dump.mrt --workspace NEW_DIRECTORY --source-id ID --checkpoint ID
pcap-depth bgp replay NEW_DIRECTORY/bgp.journal --output NEW_FILE
pcap-depth bgp state NEW_DIRECTORY/bgp.journal --output NEW_FILE
pcap-depth bgp query NEW_DIRECTORY/bgp.journal --session N --output NEW_FILE
pcap-depth bgp export NEW_DIRECTORY/bgp.journal --output NEW_FILE
```

The first command reads one standalone protocol unit and does not parse a PCAP.
The second augments the existing event pipeline after independently hashing the
complete capture. It decodes each packet from the bytes the stream read, re-reads
the capture only to materialise a span (checked against that packet's hash), and
refuses the run unless the analysed bytes and the capture before and after the
run have the same SHA-256. It writes a no-clobber
receipt, packet map, hash-chained event output, and sealed BGP source journal.
The BGP replay/state/query/export commands accept a sealed, internally consistent
captured journal or MRT source store and create new outputs atomically. Captured
`query` returns every retained occurrence of a reused numeric analysis-session
ID; MRT query accepts the adapter session label such as `mrt:0:0`. `export` is NDJSON; the
other commands produce one JSON document. All state remains an offline
Adj-RIB-In candidate, not endpoint truth. See
[product/BGP_SOURCES.md](product/BGP_SOURCES.md#stores-and-fresh-replay).
See docs/product/DEPTH_CONTRACT.md for the supported protocol subsets and their
security, provenance and endpoint-effect boundaries.

No size budget defaults above 1 GiB. `pcap-stream` (`--source-bytes`),
`pcap-product` and `pcap-depth analyze` (`--max-source-bytes`) refuse a capture
larger than 1 GiB; `pcap-product` and `pcap-depth` limit output to 1 GiB
(`--max-output-bytes`); `pcap-depth` limits the BGP journal it writes
(`--max-bgp-journal-bytes`) and the BGP commands limit the journal they read
(`--max-journal-bytes`) to 1 GiB. A larger budget is always an explicit flag;
a run that exceeds its budget fails rather than truncating.

The history-app executable consumes a sealed history workspace, verifies source
and index identities through History::evidence_range, and carries application
state across selected pages. A gap, conflict, sequence discontinuity or range
end emits an explicit boundary/incomplete event. A complete event means only
that the selected source-verified range was consumed; no endpoint history or
wall-clock replay claim is made.
Its output is limited to 1 GiB unless `--max-output-bytes N` sets another
budget; output beyond the budget fails the run rather than truncating it.

## JSON representation

Every output names its schema (`pcap-evidence.analysis.v2`, `inspect.v2`,
`packet.v2`, `index-verification.v2`, `event.v2`, `semantic-subset.v2`,
`modbus-alternatives.v2`, `depth.v2`, `history-app.v2`, `history-summary.v2`,
`history-generations.v2`, `history-range.v2`, and the BGP ids such as
`bgp.route-evidence.v2`). The schema files are in [schemas/](schemas/README.md)
and the `schemas` gate validates every golden output against them.

One integer rule: a value whose Rust type is 32 bits wide or narrower is a JSON
number; a 64-bit or wider value (`u64`, `i64`, `usize`, `i128`) is a decimal
string, small `usize` indexes included; do not round them through JSON
floating-point numbers. The rule follows the type, so a wire field that a decoder
widens to `u64` (product framing numbers, depth `wire_unsigned` values, semantic
`unsigned` values) is a string, while a decoder that reads a field at its wire
width (a `u32` CIP connection id, a DNP3 file handle in a depth report) renders
a number. A signed value of any width is a decimal string: `Json` numbers are
unsigned. Directions (0 or 1) are numbers. In Rust,
`Json` has no `From<u64>` or `From<usize>`: a wide value renders through `Json::int`
(a decimal string). BGP outputs follow the same rule: wire fields render at wire
width (an AFI, a capability length, a NOTIFICATION code), while byte offsets,
ordinals and counters are decimal strings. The BGP evidence rows
(`bgp.evidence-row.v3`, `.v4` and `.v5`) render the MRT `seconds` and `microseconds`
(u32) as numbers.

One packet reference `{"frame", "record_offset"}` (packet ordinal and record
offset are distinct), one span `{"frame", "record_offset", "packet_start",
"start", "end"}`, one evidence object `{"byte_length", "reconstructed_sha256",
"packets", "spans"}` (the snapshot adds `hex` with `--include-payload`) and one
timestamp `{"unix_ns", "raw": {"ticks", "resolution_code", "offset_seconds"}}`
in every v2 output. An interface clock is `{"resolution_code", "offset_seconds"}`.
Errors are `{"code", "field"}`: the code from the core error table and the stable
field label, never error text. Enumerations (`parse_mode`, `checksum_policy`,
`overlap_policy`, record kinds, detector strength, endian) are their `as_str`
names. Claims that an output does not establish are present and `false`.
Payload hex is opt-in except the explicit `packet` extraction command.

Every provenance span names the original packet ID, a byte interval in the derived
object, and a starting byte offset **inside the captured packet**, not inside its
PCAP record. DNP3 CRC removal and reconstruction preserve that distinction.
`check_cli.py` reconstructs these objects from source packet slices and checks their
hashes independently. Correlation rows are named candidates, with reasons for orphan,
ambiguous, incomplete, unsupported or missing-time states.
